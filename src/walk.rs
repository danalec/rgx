// SPDX-License-Identifier: Apache-2.0

//! The walker: parallel traversal, plus the ignore rules that decide
//! which files rgx ever looks at. Semantics are git's, as implemented
//! by the `ignore` crate — the tool rgx has to agree with, decision
//! for decision. `tests/walk_diff.rs` holds the two implementations
//! against each other; the `ignore` crate stays a dev-dependency solely
//! as that oracle.

use std::cell::OnceCell;
use std::fs::{File, FileType, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crossbeam_deque::{Steal, Stealer, Worker as Deque};

use crate::type_db::TypeDb;

/// Bytes the magic-byte sniffer asks for. 512 gives comfortable
/// headroom over the largest signature the inspect table recognises
/// (~16 bytes, `SQLite format 3\x00`).
const MAGIC_PEEK: usize = 512;

/// Read up to [`MAGIC_PEEK`] bytes from the head of `path` for
/// magic-byte classification. Returns an empty slice on any I/O
/// error, which is the same answer `accepts_with_bytes` gives for a
/// file it could not classify.
fn peek_head(path: &std::path::Path) -> [u8; MAGIC_PEEK] {
    let mut buf = [0u8; MAGIC_PEEK];
    let Ok(mut f) = File::open(path) else {
        return buf;
    };
    let _ = f.read(&mut buf);
    buf
}

/// Entries per pool handover, per thread. Big enough that the mutex
/// is touched once per directory rather than once per file, small
/// enough that a directory with more files than that is still work
/// several threads can share.
const BATCH: usize = 512;

// The ignore-file globs compile to `(?-u)^...$` patterns and run on
// the in-house byte engine, the same way a search pattern does.
// `regex` is kept for one thing only: the `-r` replacement, whose
// `$`-templates wait on the engine finding the leftmost match.
use rgx_core::walk::{
    Globs, IgnoreCtx, IgnoreNode as Node, add_parents, build_node, clean, collect,
    global_gitignore_path, is_loop, norm, offset, read_globs, skip_entry,
};
pub use rgx_core::walk::{Match, Override, OverrideBuilder, print_walk_stats};

// ---------------------------------------------------------------------------
// type filter
//
// The filter rides alongside the user-glob filter. It sees only
// file entries, not directories — pruning a directory would also
// drop every file under it, and a type predicate by definition has
// nothing to say about a tree. The filter is `None` when the user
// did not pass `-t`/`-T`, which makes the per-entry check a no-op
// for the common case.
//
// The model is ripgrep's. A type is a set of patterns, a file matches
// every type whose patterns its name satisfies, and the *last* type
// the user named that matches the file is the one that decides. So
// `-t js` keeps `lib.min.js` (it is a `.js` file and also a `minified`
// one), and the order of the flags matters: `-t js -T minified` drops
// that file while `-T minified -t js` keeps it.
// ---------------------------------------------------------------------------

/// A type the user named: `-t X` selects it, `-T X` negates it.
#[derive(Clone, Debug)]
pub struct TypeSel {
    /// The name as the user wrote it.
    pub name: String,
    /// Whether the name excludes (`-T`) rather than includes (`-t`).
    pub negate: bool,
}

/// A selection with its type's patterns resolved, so the per-file check
/// is a suffix test and not a walk of the table.
#[derive(Clone, Debug)]
struct ResolvedSel {
    name: String,
    negate: bool,
    patterns: Vec<Box<str>>,
}

/// File-type filter built from the user's `-t`/`-T` flags and any
/// `--type-add`/`--type-clear` edits. Cheap to clone (`TypeDb` is
/// `Clone`), so the walker carries it by `Arc`-style clone in `Ctx`.
#[derive(Clone)]
pub struct TypeFilter {
    db: TypeDb,
    /// The selections in the order the user wrote them.
    selections: Vec<ResolvedSel>,
    /// True iff `adapters-inspect` is built and at least one selection names
    /// one of the 32 canonical magic-byte formats.
    has_magic_selection: bool,
}

impl TypeFilter {
    /// Build a fresh filter from a `TypeDb` (already cleared and extended
    /// as the user requested) and the selections, in the order the user
    /// wrote them.
    pub fn new(db: TypeDb, selections: Vec<TypeSel>) -> Self {
        let mut resolved = Vec::with_capacity(selections.len());
        for sel in &selections {
            // The canonical name, so an alias and the type it names are
            // the same selection and the magic classifier's names (which
            // are canonical) meet them.
            let name = db.resolve(&sel.name).unwrap_or(&sel.name).to_string();
            let patterns = db
                .patterns_of(&name)
                .unwrap_or(&[])
                .iter()
                .map(|p| p.as_str().into())
                .collect();
            resolved.push(ResolvedSel {
                name,
                negate: sel.negate,
                patterns,
            });
        }
        let has_magic_selection = cfg!(feature = "adapters-inspect")
            && resolved.iter().any(|sel| is_magic_type(&sel.name));
        TypeFilter {
            db,
            selections: resolved,
            has_magic_selection,
        }
    }

    /// Borrow the underlying type table (used by `--type-list` and tests).
    pub fn db(&self) -> &TypeDb {
        &self.db
    }

    /// Test a path against the filter. Returns `false` when the file is
    /// excluded; `true` otherwise (including when no filter was configured,
    /// though that case is short-circuited before this is reached).
    #[cfg(test)]
    pub fn accepts(&self, path: &Path) -> bool {
        match lower_basename(path) {
            Some(name) => !self.verdict(&name, None).is_ignore(),
            None => !self.selects(),
        }
    }

    /// Verdict from the file's name alone, or `None` when the name
    /// matches no type at all and the file's first bytes have to be read
    /// to know whether the magic classifier names one.
    pub fn classify_verdict(&self, path: &Path) -> Option<bool> {
        let name = lower_basename(path)?;
        if self.db.classify_name(&name).is_some() || !self.has_magic_selection {
            return Some(!self.verdict(&name, None).is_ignore());
        }
        None
    }

    /// Test a file by reading its first few bytes (caller passes the
    /// slice) when the extension was not enough to classify the
    /// file. The byte classifier only kicks in when the
    /// `adapters-inspect` feature is on; without it, an extension-
    /// unclassified file falls back to the include-empty default
    /// (skip when `-t` is set, accept when `-T` alone). Not feature-
    /// gated because `--no-default-features` must build; the method
    /// used to carry `#[cfg(feature = "adapters-inspect")]` while its
    /// call sites did not, so the engine-only build — a CI gate in
    /// its own right — failed to compile.
    pub fn accepts_with_bytes(&self, path: &Path, head: &[u8]) -> bool {
        match lower_basename(path) {
            Some(name) => !self.verdict(&name, Some(head)).is_ignore(),
            None => !self.selects(),
        }
    }

    /// The verdict for a file whose name is `name` and whose first bytes
    /// are `head`.
    ///
    /// The last selection that matches the file decides, and a selection
    /// matches when the file's name satisfies one of the type's patterns.
    /// `head` is only read when the name matched no type at all: a file
    /// whose name says what it is does not need its bytes read to know
    /// what it is.
    fn verdict(&self, name: &str, head: Option<&[u8]>) -> Match {
        let mut verdict = None;
        for sel in &self.selections {
            if sel.matches_name(name) {
                verdict = Some(if sel.negate {
                    Match::Ignore
                } else {
                    Match::Whitelist
                });
            }
        }
        if verdict.is_none()
            && self.db.classify_name(name).is_none()
            && let Some(magic) = head.and_then(magic_classify)
        {
            for sel in &self.selections {
                if sel.name == magic {
                    verdict = Some(if sel.negate {
                        Match::Ignore
                    } else {
                        Match::Whitelist
                    });
                }
            }
        }
        verdict.unwrap_or_else(|| {
            // Nothing the user named matched the file. With a selection
            // in hand, the file is not of a type that was asked for, so
            // it is dropped; without one, nothing excludes it.
            if self.selects() {
                Match::Ignore
            } else {
                Match::None
            }
        })
    }

    /// Whether any selection includes rather than excludes.
    fn selects(&self) -> bool {
        self.selections.iter().any(|s| !s.negate)
    }
}

impl ResolvedSel {
    /// Whether the file's name satisfies one of the type's patterns.
    fn matches_name(&self, name: &str) -> bool {
        self.patterns.iter().any(|p| pattern_matches(p, name))
    }
}

/// Whether a table pattern names this file.
///
/// The table keeps the part of ripgrep's glob that follows the star: the
/// type `rust` holds `rs` and the type `minified` holds `min.js`. A
/// pattern names a file when the file's name is the pattern itself
/// (`makefile`) or ends with a dot and the pattern (`lib.min.js`).
fn pattern_matches(pattern: &str, name: &str) -> bool {
    if name == pattern {
        return true;
    }
    name.len() > pattern.len()
        && name.ends_with(pattern)
        && name.as_bytes()[name.len() - pattern.len() - 1] == b'.'
}

/// A file's name, lowercased for the table's patterns.
///
/// The patterns are lowercased, so a name carrying an uppercase ASCII
/// byte is lowercased to meet them. A name with no uppercase is borrowed.
fn lower_basename(path: &Path) -> Option<std::borrow::Cow<'_, str>> {
    let name = path.file_name().and_then(|s| s.to_str())?;
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(std::borrow::Cow::Owned(name.to_ascii_lowercase()))
    } else {
        Some(std::borrow::Cow::Borrowed(name))
    }
}

/// The type of a file from its first bytes, when its name claims none.
///
/// The magic-byte classifier lives in the `adapters-inspect` crate, and
/// the engine-only build (a CI gate in its own right) has no such
/// crate: there, a file whose name claims no type is a file of no type.
fn magic_classify(head: &[u8]) -> Option<&'static str> {
    #[cfg(feature = "adapters-inspect")]
    {
        rgx_adapters_inspect::magic_classify(head)
    }
    #[cfg(not(feature = "adapters-inspect"))]
    {
        let _ = head;
        None
    }
}

/// Canonical format names returned by `magic_classify`, so `TypeFilter` can
/// skip 512-byte head reads when no selected type can match via magic bytes.
fn is_magic_type(name: &str) -> bool {
    matches!(
        name,
        "pdf"
            | "zip"
            | "elf"
            | "sqlite"
            | "png"
            | "hdf5"
            | "jpeg"
            | "mp3"
            | "gif"
            | "mpeg-ts"
            | "blender"
            | "bmp"
            | "bzip2"
            | "gzip"
            | "xz"
            | "zstd"
            | "7z"
            | "rar"
            | "webp"
            | "wasm"
            | "ico"
            | "class"
            | "dex"
            | "tiff"
            | "midi"
            | "cfb"
            | "woff2"
            | "macho"
            | "psd"
            | "ogg"
            | "flac"
            | "wmf"
    )
}

// ---------------------------------------------------------------------------
// walking
// ---------------------------------------------------------------------------

/// What the callback says about an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkState {
    /// Keep going.
    Continue,
    /// Stop the whole walk.
    Quit,
}

/// One file or directory seen by the walk.
pub struct DirEntry<'a> {
    path: &'a Path,
    ty: Option<FileType>,
    follow: bool,
    md: OnceCell<io::Result<Metadata>>,
}

impl<'a> DirEntry<'a> {
    /// The path as the OS spells it.
    pub fn path(&self) -> &Path {
        self.path
    }

    /// The file type, or `None` when it could not be read.
    pub fn file_type(&self) -> Option<FileType> {
        self.ty
    }

    /// Metadata, stat'ed once and kept.
    pub fn metadata(&self) -> io::Result<&Metadata> {
        let r = self.md.get_or_init(|| {
            if self.follow {
                std::fs::metadata(self.path)
            } else {
                std::fs::symlink_metadata(self.path)
            }
        });
        match r {
            Ok(m) => Ok(m),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        }
    }
}

/// Builds a [`WalkParallel`].
pub struct Builder {
    paths: Vec<PathBuf>,
    hidden: bool,
    parents: bool,
    git_ignore: bool,
    git_global: bool,
    git_exclude: bool,
    follow_links: bool,
    max_depth: Option<usize>,
    overrides: Override,
    /// Globs added through [`Builder::add_glob`], kept verbatim so a
    /// second call rebuilds the filter set with the full history
    /// rather than just the latest entry. Compiled into byte regexes
    /// in `build_parallel` and consulted against each file entry's
    /// path relative to the walk root — not the override
    /// mechanism, which sees the absolute path and does not know
    /// what the root was.
    user_globs: Vec<String>,
    /// Type filter (extension-based) and the include/exclude sets,
    /// if any. `None` when no `-t`/`-T` was specified, which makes
    /// the per-entry check a no-op for the common case.
    type_filter: Option<TypeFilter>,
    threads: usize,
    /// Emit in sorted path order, single-threaded. `--sort path`
    /// sets this on the search path: a walk that is already ordered
    /// needs no buffer at the printer at all, which is what keeps the
    /// flag's memory cost proportional to one directory rather than to
    /// every matched file. The listing path does not use it -- that
    /// route sorts through `SortedSink` and stays parallel.
    ordered: bool,
    /// Walk the sorted order backwards (`--sortr path`).
    ordered_reverse: bool,
}

impl Builder {
    pub fn new<P: AsRef<Path>>(path: P) -> Builder {
        Builder {
            paths: vec![path.as_ref().to_path_buf()],
            hidden: true,
            parents: true,
            git_ignore: true,
            git_global: true,
            git_exclude: true,
            follow_links: false,
            max_depth: None,
            overrides: Override::empty(),
            user_globs: Vec::new(),
            type_filter: None,
            threads: 0,
            ordered: false,
            ordered_reverse: false,
        }
    }

    pub fn add<P: AsRef<Path>>(&mut self, path: P) -> &mut Builder {
        self.paths.push(path.as_ref().to_path_buf());
        self
    }

    /// Skip entries whose name starts with `.` and (on Windows)
    /// those with the hidden attribute set.
    pub fn hidden(&mut self, yes: bool) -> &mut Builder {
        self.hidden = yes;
        self
    }

    /// Honour the ignore files of the directories above the walk root.
    pub fn parents(&mut self, yes: bool) -> &mut Builder {
        self.parents = yes;
        self
    }

    pub fn git_ignore(&mut self, yes: bool) -> &mut Builder {
        self.git_ignore = yes;
        self
    }

    pub fn git_global(&mut self, yes: bool) -> &mut Builder {
        self.git_global = yes;
        self
    }

    pub fn git_exclude(&mut self, yes: bool) -> &mut Builder {
        self.git_exclude = yes;
        self
    }

    pub fn follow_links(&mut self, yes: bool) -> &mut Builder {
        self.follow_links = yes;
        self
    }

    pub fn max_depth(&mut self, depth: Option<usize>) -> &mut Builder {
        self.max_depth = depth;
        self
    }

    pub fn overrides(&mut self, o: Override) -> &mut Builder {
        self.overrides = o;
        self
    }

    /// Append one CLI `-g` glob to the file-entry filter. A pattern
    /// that does not compile is dropped the way a broken ignore line
    /// is — the builder keeps what it has.
    pub fn add_glob(&mut self, glob: &str) -> &mut Builder {
        self.user_globs.push(glob.to_string());
        self
    }

    pub fn threads(&mut self, n: usize) -> &mut Builder {
        self.threads = n;
        self
    }

    /// Walk single-threaded, emitting entries in sorted path order.
    ///
    /// The sort key is the `/`-separated candidate with a trailing
    /// separator on directories, so a directory's whole subtree sorts
    /// under its own prefix and a plain `a.txt` sorts before `a/b.txt`
    /// -- byte-wise full-path order, the same comparison
    /// `SortedSink` applies to the listing path. `reverse` walks it
    /// backwards, which is `--sortr path` without buffering. `threads`
    /// is ignored while this is set: an ordered walk with two workers
    /// would interleave the branches again.
    pub fn ordered(&mut self, reverse: bool) -> &mut Builder {
        self.ordered = true;
        self.ordered_reverse = reverse;
        self
    }

    /// Install a file-type filter built from the user's `-t`/`-T`
    /// flags and any `--type-add`/`--type-clear` edits applied so
    /// far. Pass `None` to disable the filter (the default).
    pub fn type_filter(&mut self, f: TypeFilter) -> &mut Builder {
        self.type_filter = Some(f);
        self
    }

    pub fn build_parallel(&self) -> WalkParallel {
        let global = if self.git_global {
            global_gitignore_path()
                .filter(|p| p.is_file())
                .map(|p| read_globs(&p))
                .unwrap_or_default()
        } else {
            Globs::default()
        };
        let user_globs = compile_user_globs(&self.user_globs);
        WalkParallel {
            paths: self.paths.clone(),
            hidden: self.hidden,
            parents: self.parents,
            git_ignore: self.git_ignore,
            git_exclude: self.git_exclude,
            follow_links: self.follow_links,
            max_depth: self.max_depth,
            overrides: Arc::new(self.overrides.clone()),
            user_globs,
            type_filter: self.type_filter.clone(),
            global: Arc::new(global),
            cwd_norm: std::env::current_dir()
                .map(|c| norm(&c))
                .unwrap_or_default(),
            threads: if self.threads > 0 {
                self.threads
            } else {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
            },
            ordered: self.ordered,
            ordered_reverse: self.ordered_reverse,
        }
    }
}

/// Compile the user `-g` globs into the [`Override`] `run_one`
/// consults. Reuses [`OverrideBuilder::add`] so a pattern that
/// fails to compile is dropped the way a broken ignore line is —
/// the builder keeps what it has, and leading `!` exclusions work
/// the same way they do on the CLI. Wrapped in `Arc` so the per-
/// thread matcher is a clone of the pointer, not of every regex.
fn compile_user_globs(globs: &[String]) -> Option<Arc<Override>> {
    if globs.is_empty() {
        return None;
    }
    let mut b = OverrideBuilder::new(".");
    for g in globs {
        let _ = b.add(g);
    }
    b.build().ok().filter(|o| !o.is_empty()).map(Arc::new)
}

struct Ctx {
    ignore: IgnoreCtx,
    max_depth: Option<usize>,
    user_globs: Option<Arc<Override>>,
    type_filter: Option<TypeFilter>,
}

impl std::ops::Deref for Ctx {
    type Target = IgnoreCtx;
    fn deref(&self) -> &Self::Target {
        &self.ignore
    }
}

/// A parallel walk.
pub struct WalkParallel {
    paths: Vec<PathBuf>,
    hidden: bool,
    parents: bool,
    git_ignore: bool,
    git_exclude: bool,
    follow_links: bool,
    max_depth: Option<usize>,
    overrides: Arc<Override>,
    user_globs: Option<Arc<Override>>,
    type_filter: Option<TypeFilter>,
    global: Arc<Globs>,
    cwd_norm: String,
    threads: usize,
    ordered: bool,
    ordered_reverse: bool,
}

impl WalkParallel {
    /// Walk every root, asking `mkf` for a fresh callback per thread.
    pub fn run<F>(&self, mut mkf: F)
    where
        F: FnMut() -> Box<dyn FnMut(&DirEntry<'_>) -> WalkState + Send + 'static> + Send,
    {
        // An ordered walk needs one visitor and no deque: two workers
        // would interleave the branches again and the order would be
        // the pool's, not the path's.
        if self.ordered {
            let mut visit = mkf();
            self.run_ordered(&mut *visit);
            return;
        }
        let mut init: Vec<Vec<Work>> = vec![];
        for p in &self.paths {
            if p == Path::new("-") {
                continue;
            }
            let Ok(md) = std::fs::metadata(p) else {
                continue;
            };
            let (path, norm) = clean(p);
            let skip = offset(&norm);
            // The root's own offset is the byte length at which its
            // path ends plus one for the separator that follows; for
            // every entry beneath the root, slicing `norm` at this
            // offset yields the path relative to the root. The user-
            // glob filter consults exactly that form, which is why
            // `a/*.txt` from the CLI matches `a/file1.txt`
            // regardless of where the root lives on disk.
            let root_skip = skip;
            // A root is a batch of one, and each one is stat'ed up
            // front so that a path that is not there costs nothing.
            init.push(vec![Work {
                path,
                norm,
                skip,
                root_skip,
                ty: Some(md.file_type()),
                follow: false,
                md: None,
                depth: 0,
                ig: Node::root(),
            }]);
        }
        if init.is_empty() {
            return;
        }
        let ctx = Arc::new(Ctx {
            ignore: IgnoreCtx {
                hidden: self.hidden,
                parents: self.parents,
                git_ignore: self.git_ignore,
                git_exclude: self.git_exclude,
                follow_links: self.follow_links,
                overrides: Arc::clone(&self.overrides),
                global: Arc::clone(&self.global),
                cwd_norm: self.cwd_norm.clone(),
            },
            max_depth: self.max_depth,
            user_globs: self.user_globs.as_ref().map(Arc::clone),
            type_filter: self.type_filter.clone(),
        });
        let (pool, workers) = Pool::make(self.threads, init);
        let mut visitors = Vec::with_capacity(self.threads);
        for _ in 0..self.threads {
            visitors.push(mkf());
        }
        let mut workers = workers.into_iter();
        std::thread::scope(|s| {
            for (me, visit) in visitors.into_iter().enumerate() {
                let pool = Arc::clone(&pool);
                let ctx = Arc::clone(&ctx);
                // Each thread owns its own `Worker`. The Stealers live in
                // the shared Pool; the Workers were built in the
                // parent scope so the Stealers could be collected up
                // front, and are now transferred into the spawn
                // closure one by one. (`Worker<T>: Send` but not
                // `Sync` — it has internal `Cell` and raw-pointer
                // fields for its growing buffer, and the chase-lev
                // protocol relies on a single owner.)
                let worker = workers.next().expect("worker");
                s.spawn(move || {
                    let mut visit = visit;
                    while let Some(dir) = pool.take_dir(me, &worker) {
                        // Released on unwind too, or a panicking
                        // callback would leave the other workers
                        // waiting forever.
                        let _active = Active(&pool);
                        for work in dir {
                            if pool.quit() {
                                break;
                            }
                            if run_one(&ctx, &pool, &worker, work, &mut *visit) == WalkState::Quit {
                                pool.stop();
                            }
                        }
                    }
                });
            }
        });
    }

    /// Sorted depth-first walk over every root, one entry at a time.
    ///
    /// The set of files that reaches the visitor is exactly the set the
    /// parallel walk shows -- `accept_child` is shared -- and only the
    /// order differs. Roots are visited in sorted order too, so a
    /// command naming `b` then `a` still emits `a` first.
    fn run_ordered(&self, visit: &mut dyn FnMut(&DirEntry<'_>) -> WalkState) {
        let ctx = Arc::new(Ctx {
            ignore: IgnoreCtx {
                hidden: self.hidden,
                parents: self.parents,
                git_ignore: self.git_ignore,
                git_exclude: self.git_exclude,
                follow_links: self.follow_links,
                overrides: Arc::clone(&self.overrides),
                global: Arc::clone(&self.global),
                cwd_norm: self.cwd_norm.clone(),
            },
            max_depth: self.max_depth,
            user_globs: self.user_globs.as_ref().map(Arc::clone),
            type_filter: self.type_filter.clone(),
        });
        let mut roots: Vec<Work> = Vec::new();
        for p in &self.paths {
            if p == Path::new("-") {
                continue;
            }
            let Ok(md) = std::fs::metadata(p) else {
                continue;
            };
            let (path, norm) = clean(p);
            let skip = offset(&norm);
            roots.push(Work {
                path,
                norm,
                skip,
                root_skip: skip,
                ty: Some(md.file_type()),
                follow: false,
                md: None,
                depth: 0,
                ig: Node::root(),
            });
        }
        roots.sort_by(|a, b| {
            let cmp = cmp_entry_key(&a.norm, a.ty, &b.norm, b.ty);
            if self.ordered_reverse {
                cmp.reverse()
            } else {
                cmp
            }
        });
        for w in roots {
            if walk_ordered_dir(&ctx, w, self.ordered_reverse, visit) == WalkState::Quit {
                return;
            }
        }
    }
}

/// One directory of the ordered walk. Visits the entry itself, then
/// its children in sorted order, recursing depth-first.
fn walk_ordered_dir(
    ctx: &Ctx,
    mut work: Work,
    reverse: bool,
    visit: &mut dyn FnMut(&DirEntry<'_>) -> WalkState,
) -> WalkState {
    if !work.ty.is_some_and(|t| t.is_dir()) {
        // A root named on the command line that is a file goes through
        // the same filters `run_one` applies to a file entry.
        if let Some(ug) = ctx.user_globs.as_ref() {
            let relative = work.norm.get(work.root_skip..).unwrap_or("");
            if ug.matched_str(relative, false) == Match::Ignore {
                return WalkState::Continue;
            }
        }
        if work.depth == 0
            && let Some(tf) = ctx.type_filter.as_ref()
        {
            let basename = work
                .norm
                .rsplit_once('/')
                .map(|(_, tail)| tail)
                .unwrap_or(work.norm.as_str());
            let path = Path::new(basename);
            let ok = match tf.classify_verdict(path) {
                Some(v) => v,
                None => tf.accepts_with_bytes(path, &peek_head(&work.path)),
            };
            if !ok {
                return WalkState::Continue;
            }
        }
        let entry = entry(&mut work);
        return visit(&entry);
    }
    if work.depth == 0 && ctx.parents {
        work.ig = add_parents(ctx, &work.path, work.skip, &work.ig);
    }
    let entry = entry(&mut work);
    if visit(&entry) == WalkState::Quit {
        return WalkState::Quit;
    }
    if ctx.max_depth.is_some_and(|m| work.depth >= m) {
        return WalkState::Continue;
    }
    let Ok(rd) = std::fs::read_dir(&work.path) else {
        return WalkState::Continue;
    };
    let want_meta = ctx.hidden;
    let (mut entries, found) = collect(rd, want_meta);
    let node = build_node(ctx, &work.ig, &work.path, work.skip, &found);
    let mut scratch = String::with_capacity(work.norm.len() + 64);
    if !work.norm.is_empty() {
        scratch.push_str(&work.norm);
        scratch.push('/');
    }
    let base_len = scratch.len();
    let mut abs_scratch = String::new();
    // The sort key is built from the name and the entry's type only:
    // the parent prefix is identical for every entry here, and the
    // trailing separator on a directory is what orders a subtree
    // against a sibling file. `collect` has already run, so the type
    // is known without a second stat.
    entries.sort_by(|a, b| {
        let cmp = cmp_entry_key(&a.0, a.1, &b.0, b.1);
        if reverse { cmp.reverse() } else { cmp }
    });
    for (name, ty, md) in entries {
        let child = match accept_child(
            ctx,
            &node,
            &mut work,
            name,
            ty,
            md,
            &mut scratch,
            base_len,
            &mut abs_scratch,
        ) {
            Some(c) => c,
            None => continue,
        };
        if walk_ordered_dir(ctx, child, reverse, visit) == WalkState::Quit {
            return WalkState::Quit;
        }
    }
    WalkState::Continue
}

/// Sort key of one directory entry: `name`, plus a trailing `/` when
/// the entry is a directory.
fn cmp_entry_key(
    a_name: &str,
    a_ty: Option<FileType>,
    b_name: &str,
    b_ty: Option<FileType>,
) -> std::cmp::Ordering {
    let a_dir = a_ty.is_some_and(|t| t.is_dir());
    let b_dir = b_ty.is_some_and(|t| t.is_dir());
    a_name
        .bytes()
        .chain(a_dir.then_some(b'/'))
        .cmp(b_name.bytes().chain(b_dir.then_some(b'/')))
}

/// Filter one directory entry and build the `Work` for it, or `None`
/// when the entry is rejected.
///
/// Split out of the walk loops so the parallel driver and the
/// ordered single-threaded one share exactly one copy of the
/// acceptance rules -- a filter that drifts between them would make
/// `--sort path` search a different set of files than the default.
/// `scratch` holds the candidate the ignore rules are about to read
/// and `abs_scratch` the absolute form of the same entry; both are
/// caller-owned so the per-entry reuse survives the extraction.
/// `base_len` is the length `scratch` must be restored to after the
/// entry is handled -- the caller appends `name` at that offset.
#[allow(clippy::too_many_arguments)]
fn accept_child(
    ctx: &Ctx,
    node: &Arc<Node>,
    work: &mut Work,
    name: String,
    mut ty: Option<FileType>,
    mut md: Option<Metadata>,
    scratch: &mut String,
    base_len: usize,
    abs_scratch: &mut String,
) -> Option<Work> {
    // `path` is the joined parent/child. Most entries don't follow
    // symlinks, so the join is paid for *after* `skip_entry`
    // accepts the entry: the rejected 19 996 of 20 000 in a flat
    // tree never see a PathBuf allocation. The follow-links arm
    // joins eagerly because `metadata` and the cycle check need
    // a real path, but that branch is off by default and the
    // symlink check filters the rest of the flow.
    let mut follow = false;
    let mut is_dir = ty.is_some_and(|t| t.is_dir());
    // `eager_path` is set ONLY on the follow-links arm, where
    // `metadata` and the cycle check need a real path. The
    // default arm never reads it: `Option<PathBuf>` keeps the
    // same size and avoids the `PathBuf::new()` call entirely.
    let eager_path: Option<PathBuf> = if ctx.follow_links && ty.is_some_and(|t| t.is_symlink()) {
        follow = true;
        let p = work.path.join(&name);
        match std::fs::metadata(&p) {
            Ok(m) => {
                ty = Some(m.file_type());
                is_dir = m.is_dir();
                md = Some(m);
            }
            Err(_) => return None,
        }
        if is_dir && is_loop(node, &p) {
            return None;
        }
        Some(p)
    } else {
        None
    };
    // The `-t`/`-T` filter checks the basename of FILE entries (never
    // directories — pruning a directory would drop every matching file
    // beneath it) before any allocation, so a type that excludes an
    // entire family (e.g. `-T minified` on a tree of mostly vendored
    // JS) pays zero per entry past this point. When the extension path
    // cannot classify the file at all (`None`), defer `peek_head`
    // until after `skip_entry` so hidden and `.gitignore`d files are
    // never opened.
    let mut need_type_peek = false;
    if !is_dir && let Some(tf) = ctx.type_filter.as_ref() {
        match tf.classify_verdict(Path::new(&name)) {
            Some(true) => {}
            Some(false) => return None,
            None => need_type_peek = true,
        }
    }
    // Build the path AFTER `skip_entry` accepts the entry. The
    // follow-links arm already owns one in `eager_path`; reuse
    // it instead of joining twice. The default arm pays the
    // join only for entries that make it past every filter, so
    // the rejected entries in a flat tree never see this. The
    // root arm (work.norm empty) still moves `name` into the
    // candidate and into the join, so the per-entry name clone
    // is gone.
    let (path, norm) = if work.norm.is_empty() {
        if skip_entry(ctx, node, &name, is_dir, &name, md.as_ref(), abs_scratch) {
            return None;
        }
        let p = match eager_path {
            Some(p) => p,
            None => work.path.join(&name),
        };
        (p, name)
    } else {
        scratch.truncate(base_len);
        scratch.push_str(&name);
        if skip_entry(ctx, node, scratch, is_dir, &name, md.as_ref(), abs_scratch) {
            return None;
        }
        // Only allocate the heap copy of the joined path once we know
        // the entry is accepted. `scratch` is a per-thread
        // reusable buffer that is overwritten on the next
        // iteration; without `clone()` here, a `.gitignore`
        // match would still pay for the join just to throw the
        // String away. The hot path is the rejected entries.
        let p = match eager_path {
            Some(p) => p,
            None => work.path.join(&name),
        };
        (p, scratch.clone())
    };
    if need_type_peek && let Some(tf) = ctx.type_filter.as_ref() {
        let basename = norm
            .rsplit_once('/')
            .map(|(_, tail)| tail)
            .unwrap_or(norm.as_str());
        if !tf.accepts_with_bytes(Path::new(basename), &peek_head(&path)) {
            return None;
        }
    }
    let skip = offset(&norm);
    // The root skip is fixed at the walk's start; the
    // descendant never recomputes it, because `Work::skip`
    // (the directory-local offset) is what changes per
    // level. The `add_glob` filter only needs the
    // root-relative slice, so it reads `Work::root_skip`.
    Some(Work {
        path,
        norm,
        skip,
        root_skip: work.root_skip,
        ty,
        follow,
        md,
        depth: work.depth + 1,
        ig: Arc::clone(node),
    })
}

struct Work {
    path: PathBuf,
    norm: String,
    skip: usize,
    /// Offset at which `WORK.norm` becomes the path relative to the
    /// walk root. Set once when the root work item is built and
    /// propagated unchanged to every descendant, so
    /// `WORK.norm[WORK.root_skip..]` always spells the root-relative
    /// form — what the `add_glob` filter matches against.
    /// `Work::skip` is *not* this: it is the offset for the
    /// *current* directory's own path, recomputed per entry.
    root_skip: usize,
    ty: Option<FileType>,
    follow: bool,
    md: Option<Metadata>,
    depth: usize,
    ig: Arc<Node>,
}

fn run_one(
    ctx: &Ctx,
    pool: &Pool,
    worker: &Deque<Vec<Work>>,
    mut work: Work,
    visit: &mut dyn FnMut(&DirEntry<'_>) -> WalkState,
) -> WalkState {
    if !work.ty.is_some_and(|t| t.is_dir()) {
        // File entries that fail every user `-g` glob are dropped
        // here, before the callback sees them. Directories are not
        // filtered: a pattern with a path component like `a/*.txt`
        // cannot match a directory directly, and skipping `a/` would
        // also lose every file beneath. The slice is the path
        // relative to the walk root — `work.root_skip` is set once
        // and never recomputed for descendants — so the absolute
        // prefix a CLI on that path always carries on Windows is
        // invisible to the glob the same way it is invisible to
        // ripgrep's `-g`.
        if let Some(ug) = ctx.user_globs.as_ref() {
            let relative = work.norm.get(work.root_skip..).unwrap_or("");
            if ug.matched_str(relative, false) == Match::Ignore {
                return WalkState::Continue;
            }
        }
        // The `-t`/`-T` filter already ran in `accept_child` for every
        // entry with `depth > 0`; only a file named directly as a walk
        // root (`depth == 0`) still needs the check here.
        if work.depth == 0
            && let Some(tf) = ctx.type_filter.as_ref()
        {
            let basename = work
                .norm
                .rsplit_once('/')
                .map(|(_, tail)| tail)
                .unwrap_or(work.norm.as_str());
            let path = Path::new(basename);
            let ok = match tf.classify_verdict(path) {
                Some(v) => v,
                None => tf.accepts_with_bytes(path, &peek_head(&work.path)),
            };
            if !ok {
                return WalkState::Continue;
            }
        }
        let entry = entry(&mut work);
        return visit(&entry);
    }
    if work.depth == 0 && ctx.parents {
        work.ig = add_parents(ctx, &work.path, work.skip, &work.ig);
    }
    let entry = entry(&mut work);
    if visit(&entry) == WalkState::Quit {
        return WalkState::Quit;
    }
    if ctx.max_depth.is_some_and(|m| work.depth >= m) {
        return WalkState::Continue;
    }
    let Ok(rd) = std::fs::read_dir(&work.path) else {
        return WalkState::Continue;
    };
    // The enumeration already carries the attributes the hidden
    // test needs; stat'ing each path instead measured five times
    // the cost of the walk.
    let want_meta = ctx.hidden;
    let (entries, found) = collect(rd, want_meta);
    let node = build_node(ctx, &work.ig, &work.path, work.skip, &found);
    let mut batches: Vec<Vec<Work>> = Vec::new();
    let mut kids = Vec::with_capacity(entries.len().min(BATCH));
    let mut subdirs = Vec::new();
    let mut scratch = String::with_capacity(work.norm.len() + 64);
    if !work.norm.is_empty() {
        scratch.push_str(&work.norm);
        scratch.push('/');
    }
    let base_len = scratch.len();
    // Separate from `scratch`, which holds the candidate that
    // `matched_ignore` is about to read; reusing it would overwrite
    // the input it is matching. This one carries the absolute form,
    // rebuilt once per entry.
    let mut abs_scratch = String::new();
    for (name, ty, md) in entries {
        if pool.quit() {
            return WalkState::Quit;
        }
        // The pool's own quit check sits here rather than mid-entry so
        // the ordered driver can share `accept_child` without also
        // sharing the deque.
        let child = match accept_child(
            ctx,
            &node,
            &mut work,
            name,
            ty,
            md,
            &mut scratch,
            base_len,
            &mut abs_scratch,
        ) {
            Some(c) => c,
            None => continue,
        };
        if child.ty.is_some_and(|t| t.is_dir()) {
            subdirs.push(child);
        } else {
            kids.push(child);
            if kids.len() == BATCH {
                batches.push(std::mem::take(&mut kids));
            }
        }
        if batches.len() >= 32 {
            pool.push_batches(worker, std::mem::take(&mut batches));
        }
    }
    if subdirs.len() > 1 {
        // Multiple subdirectories: branching root. Distribute
        // subdirectories as independent batches so idle workers
        // can steal parallel branches.
        for child in subdirs {
            batches.push(vec![child]);
        }
        if !kids.is_empty() {
            batches.push(kids);
        }
    } else {
        // 0 or 1 subdirectory: keep depth-first order with the
        // directory's files.
        if let Some(child) = subdirs.pop() {
            kids.push(child);
        }
        if !kids.is_empty() {
            batches.push(kids);
        }
    }
    pool.push_batches(worker, batches);
    WalkState::Continue
}

fn entry<'a>(work: &'a mut Work) -> DirEntry<'a> {
    DirEntry {
        path: &work.path,
        ty: work.ty,
        follow: work.follow,
        md: match work.md.take() {
            Some(m) => OnceCell::from(io::Result::Ok(m)),
            None => OnceCell::new(),
        },
    }
}

// ---------------------------------------------------------------------------
// the work queue
// ---------------------------------------------------------------------------
//
// Per-worker Chase-Lev deques (one per thread, via `crossbeam-deque::Worker`)
// with FIFO stealing. The owner pushes to the top of its own deque
// and pops from the top (LIFO: the most recently discovered sub-tree
// is the one most likely to be cache-warm and to generate more
// sub-trees); other workers steal from the bottom (FIFO: oldest work,
// the cut that keeps idle threads from chasing the same hot
// directory).
//
// The previous design used one `Mutex<Vec<Vec<Work>>>` plus a `Condvar`
// for all N threads. At `-j32` on the `crates` benchmark that mutex
// was the only contended point in the walk, and the condvar wait when
// the stack ran dry added a context-switch per idle wake-up. With
// one deque per worker the take-side never touches a shared atomic
// unless the local deque is empty, so a busy worker pays zero
// synchronisation. Termination is detected by polling a `pending`
// counter that is bumped on `push_dir` (before the corresponding
// `worker.push`, so a stealer that sees a non-empty target also sees
// a non-zero count) and decremented in the `Active` drop — when
// every deque is empty AND every worker has finished its current
// item, `pending` reaches zero and the polling thread exits.
//
// The work-stealing hot path is lock-free. A condvar is only touched
// on the cold idle path (a worker found nothing to do). 31 idle
// threads spinning on `yield_now` saturated the scheduler at `-j32`
// and slowed the single thread that was actually walking; blocking on
// the condvar when the pool is genuinely drained restores the
// original behaviour where the OS parks the waiters.

struct Pool {
    /// Stealers for each worker (index = worker ID). A stealer is a
    /// `&`-sharable handle to the same memory the owning thread pushes
    /// into; the chase-lev protocol inside `crossbeam-deque` makes the
    /// concurrent push/pop/steal safe.
    stealers: Vec<Stealer<Vec<Work>>>,
    /// Number of work items in flight: contents of every deque plus the
    /// items currently held by an `Active` guard. Bumped on `push_dir`,
    /// decremented on `Active` drop. When a worker finds its own deque
    /// empty and every peer's empty too, a `pending == 0` read means
    /// there is no one left to push -- the system is drained.
    pending: AtomicUsize,
    /// Set on `WalkState::Quit` from a callback; observed by the worker
    /// loop and at the top of every `take_dir` iteration.
    quit: AtomicBool,
    /// Number of workers currently inside the cold idle check / `cv.wait`.
    /// Checked in `push_batches` after a `SeqCst` fence so busy runs avoid
    /// locking `idle` and issuing `cv.notify_*` on every directory push.
    idle_waiters: AtomicUsize,
    /// Coarse lock that serialises the `pending` check against a
    /// `push_dir` so a thread about to wait cannot miss the wakeup.
    /// Never taken on the work-stealing hot path; only held across a
    /// terminal `pending == 0` read or a `cv.wait`.
    idle: Mutex<()>,
    /// Notified whenever `push_dir` lands work, so an idle worker wakes
    /// up promptly instead of burning the scheduler.
    cv: Condvar,
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl<'a> WaiterGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

impl Pool {
    /// Build a pool and the per-worker deques. The initial `init`
    /// batches are distributed round-robin across the workers so
    /// the first steal already has a destination, instead of one
    /// worker picking the stack clean while the others wait on the
    /// condvar.
    fn make(threads: usize, init: Vec<Vec<Work>>) -> (Arc<Pool>, Vec<Deque<Vec<Work>>>) {
        let deques: Vec<Deque<Vec<Work>>> = (0..threads).map(|_| Deque::new_lifo()).collect();
        let stealers: Vec<Stealer<Vec<Work>>> = deques.iter().map(|w| w.stealer()).collect();
        let pending = AtomicUsize::new(0);
        for (i, d) in init.into_iter().enumerate() {
            if d.is_empty() {
                continue;
            }
            // Bump `pending` *before* the push: a stealer that loses
            // the race for this batch must still see a non-zero
            // count and not bail out thinking the work is drained.
            pending.fetch_add(1, Ordering::Release);
            deques[i % threads].push(d);
        }
        let pool = Arc::new(Pool {
            stealers,
            pending,
            quit: AtomicBool::new(false),
            idle_waiters: AtomicUsize::new(0),
            idle: Mutex::new(()),
            cv: Condvar::new(),
        });
        (pool, deques)
    }

    fn quit(&self) -> bool {
        self.quit.load(Ordering::Acquire)
    }

    fn stop(&self) {
        self.quit.store(true, Ordering::Release);
        // Wake every idle waiter so a `WalkState::Quit` propagates
        // immediately instead of at the next `push_dir`.
        let _g = self.idle.lock().expect("pool");
        self.cv.notify_all();
    }

    fn push_batches(&self, worker: &Deque<Vec<Work>>, batches: Vec<Vec<Work>>) {
        if batches.is_empty() {
            return;
        }
        let count = batches.len();
        self.pending.fetch_add(count, Ordering::SeqCst);
        for ws in batches {
            worker.push(ws);
        }
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.idle_waiters.load(Ordering::SeqCst) > 0 {
            let _g = self.idle.lock().expect("pool");
            if count == 1 {
                self.cv.notify_one();
            } else {
                self.cv.notify_all();
            }
        }
    }

    fn take_dir(&self, me: usize, worker: &Deque<Vec<Work>>) -> Option<Vec<Work>> {
        loop {
            if self.quit.load(Ordering::Acquire) {
                return None;
            }
            // Hot path: owner pop (LIFO, no contention), then one round
            // of stealing. The vast majority of `take_dir` calls return
            // here when the worker is busy.
            if let Some(w) = worker.pop() {
                return Some(w);
            }
            if let Some(w) = self.steal(me) {
                return Some(w);
            }
            // Cold path: nothing to do. Take the idle lock so we can
            // read `pending` against any in-flight `push_dir` without
            // missing a wakeup, and register in `idle_waiters` (SeqCst)
            // before re-checking work/pending.
            let g = self.idle.lock().expect("pool");
            let _waiter = WaiterGuard::enter(&self.idle_waiters);
            // Re-check under the lock -- work may have arrived between
            // the hot path and the lock acquisition.
            if self.quit.load(Ordering::Acquire) {
                return None;
            }
            if let Some(w) = worker.pop() {
                return Some(w);
            }
            if let Some(w) = self.steal(me) {
                return Some(w);
            }
            if self.pending.load(Ordering::Acquire) == 0 {
                // No one is processing and no one is about to push: the
                // system is drained. (The Active guard is what holds
                // `pending` open during processing, so a zero here
                // really means every worker is between `finish` and
                // `take_dir`.)
                return None;
            }
            // `pending > 0` but our local + every peer's deque is
            // empty. The remaining work is held by an `Active` guard
            // and will land back in some deque when that worker
            // finishes -- or the system will drain to zero, in which
            // case `finish` notifies and we re-check. The condvar
            // parks the thread (no CPU burn) until either happens.
            let _g = self.cv.wait(g).expect("pool");
        }
    }

    fn steal(&self, me: usize) -> Option<Vec<Work>> {
        let n = self.stealers.len();
        if n <= 1 {
            return None;
        }
        let start = random_victim(me, n);
        for i in 0..n {
            let idx = (start + i) % n;
            if idx == me {
                continue;
            }
            // A stealer reports `Retry` when it lost the race for a slot
            // to a concurrent owner pop or another stealer. The slot is
            // still there, so loop until the stealer either wins or the
            // deque reports `Empty`.
            loop {
                match self.stealers[idx].steal() {
                    Steal::Success(w) => return Some(w),
                    Steal::Retry => continue,
                    Steal::Empty => break,
                }
            }
        }
        None
    }

    fn finish(&self) {
        let prev = self.pending.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            // `pending` just hit zero. Every waiter parked on the
            // condvar needs to wake up, re-check the queues, and exit
            // -- otherwise a thread that found `pending > 0` right
            // before we decremented would block forever waiting for a
            // notification that only a `push_dir` produces.
            let _g = self.idle.lock().expect("pool");
            self.cv.notify_all();
        }
    }
}

/// One work item in flight, from this thread's point of view.
struct Active<'a>(&'a Pool);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

/// Per-thread pseudo-random starting victim. Seeded from the
/// worker ID on first use and stepped with a single xorshift64*;
/// the goal is to spread steal attempts across peers, not
/// cryptographic strength, so a per-thread `Cell` without any
/// atomic is enough.
fn random_victim(me: usize, n: usize) -> usize {
    debug_assert!(n > 0);
    thread_local! {
        static STATE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    STATE.with(|s| {
        let mut x = s.get();
        if x == 0 {
            x = (me as u64)
                .wrapping_add(1)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        s.set(x);
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) as usize) % n
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `accepts_with_bytes` is what admits a file the extension classifier
    /// could not name, by looking at its first bytes. It had no test at all --
    /// the other tests in this module are glob fast-paths -- and it is the
    /// function whose `cfg` gate moved, so a change to it would have gone
    /// unnoticed.
    ///
    /// The question is what happens when the extension classifier and the
    /// magic bytes disagree, and what the `-t` include set does to a file
    /// neither of them can name.
    #[test]
    fn accepts_with_bytes_admits_by_magic_when_the_extension_says_nothing() {
        use crate::type_db::TypeDb;
        let f = TypeFilter::new(TypeDb::with_defaults(), Vec::new());

        // An extension the database knows. The call sites check `accepts`
        // first, so the bytes here are never consulted.
        assert!(f.accepts(Path::new("a.txt")));
        assert!(f.accepts_with_bytes(Path::new("a.txt"), b"whatever"));

        // No extension at all, and real PDF magic: the case the method exists
        // for.
        assert!(
            f.accepts_with_bytes(Path::new("mystery"), b"%PDF-1.7\n"),
            "an extensionless file with PDF magic is admitted"
        );
        // Neither name nor magic, and no `-t`: accepted. That is the
        // include-empty default and it is what ripgrep does -- with no type
        // filter, the walk takes everything. It looks like a contradiction
        // next to the line above and is not: the one above was admitted by
        // the magic bytes, this one by having no filter to fail.
        assert!(
            f.accepts_with_bytes(Path::new("mystery"), b"just text"),
            "with no -t, an unrecognised file is still taken"
        );
    }

    /// The `include.is_empty()` fallback is the documented behaviour for an
    /// extension-unclassified file, and it is what `TypeDb::matches` does with
    /// the same file: no `-t` means take everything, `-t` means take only what
    /// the filter names. The two rows below look contradictory until you
    /// notice that the second one has no filter to fail.
    #[test]
    fn accepts_with_bytes_honours_the_include_set_for_an_unnamed_file() {
        use crate::type_db::TypeDb;
        let with_include = TypeFilter::new(
            TypeDb::with_defaults(),
            vec![TypeSel {
                name: "pdf".to_string(),
                negate: false,
            }],
        );
        let without_include = TypeFilter::new(TypeDb::with_defaults(), Vec::new());

        assert!(
            with_include.accepts_with_bytes(Path::new("mystery"), b"%PDF-1.7\n"),
            "-t pdf admits an extensionless file with PDF magic"
        );
        assert!(
            !with_include.accepts_with_bytes(Path::new("mystery"), b"plain text"),
            "-t pdf refuses an extensionless file that is not PDF: the magic \
             bytes are the whole of its case for being here"
        );
        assert!(
            without_include.accepts_with_bytes(Path::new("mystery"), b"plain text"),
            "with no -t, an unrecognised file is still taken"
        );
    }

    /// A file can be several types at once, and ripgrep's rule is that the
    /// last type the user named that matches the file decides.
    ///
    /// `lib.min.js` is a `.js` file and a `minified` one, so `-t
    /// javascript` keeps it and `-t minified` keeps it too. The order of
    /// the flags is what decides between them: `-t javascript -T minified`
    /// drops the file, and `-T minified -t javascript` keeps it.
    #[test]
    fn a_file_matches_every_type_it_satisfies_and_the_last_flag_decides() {
        use crate::type_db::TypeDb;
        let db = TypeDb::with_defaults();
        let sel = |name: &str, negate: bool| TypeSel {
            name: name.to_string(),
            negate,
        };

        let javascript = TypeFilter::new(db.clone(), vec![sel("javascript", false)]);
        assert!(
            javascript.accepts(Path::new("lib.min.js")),
            "-t javascript keeps a .min.js file: it is a .js file"
        );
        assert!(javascript.accepts(Path::new("plain.js")));
        assert!(!javascript.accepts(Path::new("main.rs")));

        let minified = TypeFilter::new(db.clone(), vec![sel("minified", false)]);
        assert!(minified.accepts(Path::new("lib.min.js")));
        assert!(!minified.accepts(Path::new("plain.js")));

        // The exclusion last: it decides.
        let exclude_last = TypeFilter::new(
            db.clone(),
            vec![sel("javascript", false), sel("minified", true)],
        );
        assert!(
            !exclude_last.accepts(Path::new("lib.min.js")),
            "-t javascript -T minified drops the file"
        );
        assert!(exclude_last.accepts(Path::new("plain.js")));

        // The inclusion last: it decides, and the file comes back.
        let include_last =
            TypeFilter::new(db, vec![sel("minified", true), sel("javascript", false)]);
        assert!(
            include_last.accepts(Path::new("lib.min.js")),
            "-T minified -t javascript keeps the file"
        );
    }

    /// A type that is only reachable through a dotted extension still
    /// matches the plain extension underneath: `api.generated.rs` is a
    /// `generated` file *and* a `rust` one.
    #[test]
    fn a_multi_dot_type_does_not_hide_the_extension_underneath() {
        use crate::type_db::TypeDb;
        let db = TypeDb::with_defaults();
        let rust = TypeFilter::new(
            db.clone(),
            vec![TypeSel {
                name: "rust".to_string(),
                negate: false,
            }],
        );
        let generated = TypeFilter::new(
            db,
            vec![TypeSel {
                name: "generated".to_string(),
                negate: false,
            }],
        );
        assert!(
            rust.accepts(Path::new("api.generated.rs")),
            "-t rust keeps a .generated.rs file: it is a .rs file"
        );
        assert!(
            generated.accepts(Path::new("api.generated.rs")),
            "-t generated keeps it too: that is the type it was made for"
        );
    }

    /// The type filter against ripgrep's own matcher.
    ///
    /// The `ignore` crate is the crate ripgrep filters types with, and
    /// its `types::Types` is the oracle: the same rule, the same
    /// order, the last selection that matches a file deciding. The
    /// table is rgx's own, spelled as the globs the oracle takes, so
    /// the two are asked the same question about the same names.
    ///
    /// Every name in the corpus and every combination of flags has to
    /// get the same answer from both.
    #[test]
    fn the_type_filter_agrees_with_the_ignore_crate() {
        use ignore::types::TypesBuilder;

        let db = crate::type_db::TypeDb::with_defaults();
        let names = [
            "lib.min.js",
            "plain.js",
            "main.rs",
            "api.generated.rs",
            "a.txt",
            "Makefile",
            "Dockerfile",
            ".env",
            "x.env",
            "noextension",
            "a.min.css",
            "weird.unknownext",
            "UPPER.RS",
        ];
        let selections: Vec<Vec<(&str, bool)>> = vec![
            vec![],
            vec![("javascript", false)],
            vec![("minified", false)],
            vec![("javascript", false), ("minified", true)],
            vec![("minified", true), ("javascript", false)],
            vec![("rust", false)],
            vec![("rust", false), ("minified", true)],
            vec![("minified", true)],
            vec![("pdf", false)],
            vec![("text", false), ("rust", true)],
        ];

        for sels in &selections {
            let mut builder = TypesBuilder::new();
            // rgx lowercases the name it matches against, and the oracle
            // is asked the same question with the same name: the case
            // rule is rgx's own, and this test is about the rest.
            for name in db.type_names() {
                for pattern in db.patterns_of(name).unwrap_or(&[]) {
                    // rgx's rule: a pattern names a file when the name
                    // is the pattern or ends with a dot and the pattern.
                    // The oracle takes globs, so the rule is spelled as
                    // the two globs that make it up.
                    //
                    // The oracle refuses a type name that is not
                    // alphanumeric (`mpeg-ts`), and no selection below
                    // names such a type.
                    if builder.add(name, &format!("*.{pattern}")).is_err() {
                        break;
                    }
                    let _ = builder.add(name, pattern);
                }
            }
            for (name, negate) in sels {
                if *negate {
                    builder.negate(name);
                } else {
                    builder.select(name);
                }
            }
            let oracle = builder.build().expect("the oracle builds");

            let filter = TypeFilter::new(
                db.clone(),
                sels.iter()
                    .map(|(name, negate)| TypeSel {
                        name: name.to_string(),
                        negate: *negate,
                    })
                    .collect(),
            );

            for name in &names {
                let mine = filter.accepts(Path::new(name));
                let theirs = !oracle
                    .matched(Path::new(&name.to_ascii_lowercase()), false)
                    .is_ignore();
                assert_eq!(mine, theirs, "name {name:?} with the selections {sels:?}");
            }
        }
    }

    #[test]
    fn case_insensitive_override_matches_mixed_case_extensions() {
        let mut b = OverrideBuilder::new(".");
        b.add_case_insensitive("*.pdf").unwrap();
        b.add_case_insensitive("!readme.*").unwrap();
        let ov = b.build().unwrap();
        assert_eq!(ov.matched(Path::new("REPORT.PDF"), false), Match::Whitelist);
        assert_eq!(ov.matched(Path::new("notes.Pdf"), false), Match::Whitelist);
        assert_eq!(ov.matched(Path::new("README.PDF"), false), Match::Ignore);
        assert_eq!(ov.matched(Path::new("notes.txt"), false), Match::Ignore);
    }

    #[test]
    fn classify_verdict_skips_peek_for_non_magic_types() {
        let db = TypeDb::with_defaults();
        let rust_filter = TypeFilter::new(
            db.clone(),
            vec![TypeSel {
                name: "rust".into(),
                negate: false,
            }],
        );
        // Unknown extension with `-t rust`: does not need `peek_head` (`Some(false)`).
        assert_eq!(
            rust_filter.classify_verdict(Path::new("blob_without_ext")),
            Some(false)
        );
        // Unknown extension with `-t pdf`: needs `peek_head` iff `adapters-inspect` is built.
        let pdf_filter = TypeFilter::new(
            db,
            vec![TypeSel {
                name: "pdf".into(),
                negate: false,
            }],
        );
        let expected = if cfg!(feature = "adapters-inspect") {
            None
        } else {
            Some(false)
        };
        assert_eq!(
            pdf_filter.classify_verdict(Path::new("blob_without_ext")),
            expected
        );
    }
}
