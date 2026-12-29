// SPDX-License-Identifier: AGPL-3.0-only

//! Parallel directory traversal, gitignore matching, user glob filtering, and `-t`/`-T` file-type filters.

use std::cell::OnceCell;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

/// Compact 1-byte file-type tag populated from directory enumeration (`d_type` on Linux).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileType(u8);

impl FileType {
    const FILE: u8 = 1;
    const DIR: u8 = 2;
    const SYMLINK: u8 = 3;
    const OTHER: u8 = 4;

    #[inline]
    pub fn is_file(self) -> bool {
        self.0 == Self::FILE
    }

    #[inline]
    pub fn is_dir(self) -> bool {
        self.0 == Self::DIR
    }

    #[inline]
    pub fn is_symlink(self) -> bool {
        self.0 == Self::SYMLINK
    }
}

impl From<std::fs::FileType> for FileType {
    #[inline]
    fn from(ft: std::fs::FileType) -> Self {
        if ft.is_dir() {
            Self(Self::DIR)
        } else if ft.is_file() {
            Self(Self::FILE)
        } else if ft.is_symlink() {
            Self(Self::SYMLINK)
        } else {
            Self(Self::OTHER)
        }
    }
}

use crate::deque::{Steal, Stealer, Worker as Deque};

use crate::type_db::TypeDb;

const MAGIC_PEEK: usize = 512;

fn peek_head(path: &std::path::Path) -> [u8; MAGIC_PEEK] {
    let mut buf = [0u8; MAGIC_PEEK];
    let Ok(mut f) = File::open(path) else {
        return buf;
    };
    let _ = f.read(&mut buf);
    buf
}

const BATCH: usize = 512;

use rgx_core::walk::{
    Globs, IgnoreCtx, IgnoreNode as Node, add_parents, build_node, clean, collect,
    global_gitignore_path, is_loop, norm, offset, read_globs, skip_entry,
};
pub use rgx_core::walk::{Match, Override, OverrideBuilder, print_walk_stats};

/// CLI file-type selection (`-t` when `negate == false`, `-T` when `negate == true`).
#[derive(Clone, Debug)]
pub struct TypeSel {
    pub name: String,
    pub negate: bool,
}

#[derive(Clone, Debug)]
struct ResolvedSel {
    name: String,
    negate: bool,
    patterns: Vec<Box<str>>,
}

/// File-type filter matching files against `-t`/`-T` rules in CLI order (last match wins).
#[derive(Clone)]
pub struct TypeFilter {
    db: TypeDb,
    selections: Vec<ResolvedSel>,
    has_magic_selection: bool,
}

impl TypeFilter {
    pub fn new(db: TypeDb, selections: Vec<TypeSel>) -> Self {
        let mut resolved = Vec::with_capacity(selections.len());
        for sel in &selections {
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

    pub fn db(&self) -> &TypeDb {
        &self.db
    }

    #[cfg(test)]
    pub fn accepts(&self, path: &Path) -> bool {
        match lower_basename(path) {
            Some(name) => !self.verdict(&name, None).is_ignore(),
            None => !self.selects(),
        }
    }

    /// Classify `path` by filename alone, returning `None` if magic-byte inspection is required.
    pub fn classify_verdict(&self, path: &Path) -> Option<bool> {
        let name = lower_basename(path)?;
        if self.db.classify_name(&name).is_some() || !self.has_magic_selection {
            return Some(!self.verdict(&name, None).is_ignore());
        }
        None
    }

    /// Classify `path` using `head` magic bytes when the filename matches no registered type.
    pub fn accepts_with_bytes(&self, path: &Path, head: &[u8]) -> bool {
        match lower_basename(path) {
            Some(name) => !self.verdict(&name, Some(head)).is_ignore(),
            None => !self.selects(),
        }
    }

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
            if self.selects() {
                Match::Ignore
            } else {
                Match::None
            }
        })
    }

    fn selects(&self) -> bool {
        self.selections.iter().any(|s| !s.negate)
    }
}

impl ResolvedSel {
    fn matches_name(&self, name: &str) -> bool {
        self.patterns.iter().any(|p| pattern_matches(p, name))
    }
}

/// Match an exact filename (`makefile`) or dotted suffix (`lib.min.js`).
fn pattern_matches(pattern: &str, name: &str) -> bool {
    if name == pattern {
        return true;
    }
    name.len() > pattern.len()
        && name.ends_with(pattern)
        && name.as_bytes()[name.len() - pattern.len() - 1] == b'.'
}

fn lower_basename(path: &Path) -> Option<std::borrow::Cow<'_, str>> {
    let name = path.file_name().and_then(|s| s.to_str())?;
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(std::borrow::Cow::Owned(name.to_ascii_lowercase()))
    } else {
        Some(std::borrow::Cow::Borrowed(name))
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkState {
    Continue,
    Quit,
}

pub struct DirEntry<'a> {
    path: &'a Path,
    ty: Option<FileType>,
    follow: bool,
    md: OnceCell<io::Result<Metadata>>,
}

impl<'a> DirEntry<'a> {
    pub fn path(&self) -> &Path {
        self.path
    }

    pub fn file_type(&self) -> Option<FileType> {
        self.ty
    }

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
    user_globs: Vec<String>,
    type_filter: Option<TypeFilter>,
    threads: usize,
    ordered: bool,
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

    pub fn add_glob(&mut self, glob: &str) -> &mut Builder {
        self.user_globs.push(glob.to_string());
        self
    }

    pub fn threads(&mut self, n: usize) -> &mut Builder {
        self.threads = n;
        self
    }

    /// Walk single-threaded in lexicographic path order (`reverse` for `--sortr path`).
    pub fn ordered(&mut self, reverse: bool) -> &mut Builder {
        self.ordered = true;
        self.ordered_reverse = reverse;
        self
    }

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
    pub fn run<F>(&self, mut mkf: F)
    where
        F: FnMut() -> Box<dyn FnMut(&DirEntry<'_>) -> WalkState + Send + 'static> + Send,
    {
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
            let root_skip = skip;
            init.push(vec![Work {
                path,
                norm,
                skip,
                root_skip,
                ty: Some(FileType::from(md.file_type())),
                follow: false,
                md: None,
                depth: 0,
                ig: md.file_type().is_dir().then(Node::root),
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
                let worker = workers.next().expect("worker");
                s.spawn(move || {
                    let mut visit = visit;
                    while let Some(dir) = pool.take_dir(me, &worker) {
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
                ty: Some(FileType::from(md.file_type())),
                follow: false,
                md: None,
                depth: 0,
                ig: md.file_type().is_dir().then(Node::root),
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
        if work.depth == 0
            && let Some(ug) = ctx.user_globs.as_ref()
        {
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
    let ig = work.ig.take().unwrap_or_else(Node::root);
    let ig = if work.depth == 0 && ctx.parents {
        add_parents(ctx, &work.path, work.skip, &ig)
    } else {
        ig
    };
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
    let node = build_node(ctx, &ig, &work.path, work.skip, &found);
    let mut scratch = String::with_capacity(work.norm.len() + 64);
    if !work.norm.is_empty() {
        scratch.push_str(&work.norm);
        scratch.push('/');
    }
    let base_len = scratch.len();
    let mut abs_scratch = String::new();
    entries.sort_by(|a, b| {
        let cmp = cmp_entry_key(&a.0, a.1.map(FileType::from), &b.0, b.1.map(FileType::from));
        if reverse { cmp.reverse() } else { cmp }
    });
    for (name, ty, md) in entries {
        let child = match accept_child(
            ctx,
            &node,
            &mut work,
            name,
            ty.map(FileType::from),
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

/// Apply ignore, glob, symlink-cycle, and file-type filters to a directory child.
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
    let mut follow = false;
    let mut is_dir = ty.is_some_and(|t| t.is_dir());
    let eager_path: Option<PathBuf> = if ctx.follow_links && ty.is_some_and(|t| t.is_symlink()) {
        follow = true;
        let p = work.path.join(&name);
        match std::fs::metadata(&p) {
            Ok(m) => {
                ty = Some(FileType::from(m.file_type()));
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
    // Defer magic-byte reads until after `skip_entry` rejects hidden/ignored files.
    let mut need_type_peek = false;
    if !is_dir && let Some(tf) = ctx.type_filter.as_ref() {
        match tf.classify_verdict(Path::new(&name)) {
            Some(true) => {}
            Some(false) => return None,
            None => need_type_peek = true,
        }
    }
    let (path, norm) = if work.norm.is_empty() {
        if skip_entry(ctx, node, &name, is_dir, &name, md.as_ref(), abs_scratch) {
            return None;
        }
        if !is_dir && let Some(ug) = ctx.user_globs.as_ref() {
            let relative = name.get(work.root_skip..).unwrap_or("");
            if ug.matched_str(relative, false) == Match::Ignore {
                return None;
            }
        }
        let p = match eager_path {
            Some(p) => p,
            None => work.path.join(&name),
        };
        let n = if is_dir { name } else { String::new() };
        (p, n)
    } else {
        scratch.truncate(base_len);
        scratch.push_str(&name);
        if skip_entry(ctx, node, scratch, is_dir, &name, md.as_ref(), abs_scratch) {
            return None;
        }
        if !is_dir && let Some(ug) = ctx.user_globs.as_ref() {
            let relative = scratch.get(work.root_skip..).unwrap_or("");
            if ug.matched_str(relative, false) == Match::Ignore {
                return None;
            }
        }
        let p = match eager_path {
            Some(p) => p,
            None => work.path.join(&name),
        };
        let n = if is_dir {
            scratch.clone()
        } else {
            String::new()
        };
        (p, n)
    };
    if need_type_peek && let Some(tf) = ctx.type_filter.as_ref() {
        let basename = path
            .file_name()
            .map(Path::new)
            .unwrap_or_else(|| Path::new(""));
        if !tf.accepts_with_bytes(basename, &peek_head(&path)) {
            return None;
        }
    }
    let skip = if is_dir { offset(&norm) } else { 0 };
    Some(Work {
        path,
        norm,
        skip,
        root_skip: work.root_skip,
        ty,
        follow,
        md,
        depth: work.depth + 1,
        ig: is_dir.then(|| Arc::clone(node)),
    })
}

struct Work {
    path: PathBuf,
    norm: String,
    skip: usize,
    /// Byte offset into `norm` where the walk-root-relative path begins.
    root_skip: usize,
    ty: Option<FileType>,
    follow: bool,
    md: Option<Metadata>,
    depth: usize,
    ig: Option<Arc<Node>>,
}

fn run_one(
    ctx: &Ctx,
    pool: &Pool,
    worker: &Deque<Vec<Work>>,
    mut work: Work,
    visit: &mut dyn FnMut(&DirEntry<'_>) -> WalkState,
) -> WalkState {
    if !work.ty.is_some_and(|t| t.is_dir()) {
        // User `-g` globs already ran in `accept_child` for `depth > 0`; only
        // a file named directly as a walk root (`depth == 0`) still checks here.
        if work.depth == 0
            && let Some(ug) = ctx.user_globs.as_ref()
        {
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
    let ig = work.ig.take().unwrap_or_else(Node::root);
    let ig = if work.depth == 0 && ctx.parents {
        add_parents(ctx, &work.path, work.skip, &ig)
    } else {
        ig
    };
    let entry = entry(&mut work);
    if visit(&entry) == WalkState::Quit {
        return WalkState::Quit;
    }
    if ctx.max_depth.is_some_and(|m| work.depth >= m) {
        return WalkState::Continue;
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        run_one_dir_linux(ctx, pool, worker, work, ig, visit)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let Ok(rd) = std::fs::read_dir(&work.path) else {
            return WalkState::Continue;
        };
        // The enumeration already carries the attributes the hidden
        // test needs; stat'ing each path instead measured five times
        // the cost of the walk.
        let want_meta = ctx.hidden;
        let (entries, found) = collect(rd, want_meta);
        let node = build_node(ctx, &ig, &work.path, work.skip, &found);
        let mut batches: Vec<Vec<Work>> = Vec::new();
        let mut kids: Vec<Work> = Vec::new();
        let mut subdirs = Vec::new();
        let mut scratch = if work.norm.is_empty() {
            String::new()
        } else {
            let mut s = String::with_capacity(work.norm.len() + 64);
            s.push_str(&work.norm);
            s.push('/');
            s
        };
        let base_len = scratch.len();
        let mut abs_scratch = String::new();
        let mut no_idle = work.depth > 0 && pool.idle_waiters.load(Ordering::Relaxed) == 0;
        for (idx, (name, raw_ty, md)) in entries.into_iter().enumerate() {
            let ty = raw_ty.map(FileType::from);
            if pool.quit() {
                return WalkState::Quit;
            }
            if work.depth > 0 && (idx & 31) == 0 && idx > 0 {
                no_idle = pool.idle_waiters.load(Ordering::Relaxed) == 0;
            }
            let is_plain_file =
                ty.is_some_and(|t| !t.is_dir() && (!ctx.follow_links || !t.is_symlink()));
            if is_plain_file && no_idle {
                let mut need_type_peek = false;
                if let Some(tf) = ctx.type_filter.as_ref() {
                    match tf.classify_verdict(Path::new(&name)) {
                        Some(true) => {}
                        Some(false) => continue,
                        None => need_type_peek = true,
                    }
                }
                let cand: &str = if work.norm.is_empty() {
                    name.as_str()
                } else {
                    scratch.truncate(base_len);
                    scratch.push_str(&name);
                    scratch.as_str()
                };
                if skip_entry(
                    ctx,
                    &node,
                    cand,
                    false,
                    &name,
                    md.as_ref(),
                    &mut abs_scratch,
                ) {
                    continue;
                }
                if let Some(ug) = ctx.user_globs.as_ref() {
                    let relative = cand.get(work.root_skip..).unwrap_or("");
                    if ug.matched_str(relative, false) == Match::Ignore {
                        continue;
                    }
                }
                work.path.push(&name);
                let accepted = if need_type_peek && let Some(tf) = ctx.type_filter.as_ref() {
                    tf.accepts_with_bytes(Path::new(&name), &peek_head(&work.path))
                } else {
                    true
                };
                let state = if accepted {
                    let de = DirEntry {
                        path: &work.path,
                        ty,
                        follow: false,
                        md: match md {
                            Some(m) => OnceCell::from(io::Result::Ok(m)),
                            None => OnceCell::new(),
                        },
                    };
                    visit(&de)
                } else {
                    WalkState::Continue
                };
                work.path.pop();
                if state == WalkState::Quit {
                    return WalkState::Quit;
                }
                continue;
            }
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
        let n_threads = pool.threads();
        let idle = pool.idle_waiters.load(Ordering::Relaxed);
        if subdirs.len() > 1 {
            for child in subdirs {
                batches.push(vec![child]);
            }
        } else if let Some(child) = subdirs.pop() {
            kids.push(child);
        }
        if kids.len() > 1 && n_threads > 1 && (work.depth == 0 || idle > 0) {
            let parts = if work.depth == 0 {
                (n_threads * 2).min(kids.len())
            } else {
                (idle + 1).max(2).min(n_threads).min(kids.len())
            };
            let chunk = kids.len().div_ceil(parts);
            let mut drain = kids.into_iter();
            while drain.len() > 0 {
                batches.push(drain.by_ref().take(chunk).collect());
            }
        } else if !kids.is_empty() {
            batches.push(kids);
        }
        pool.push_batches(worker, batches);
        WalkState::Continue
    }
}

/// Zero-allocation Linux `getdents64` directory reader for `run_one`.
///
/// Reads raw `linux_dirent64` records directly into a thread-local buffer,
/// eliminating `opendir`/`readdir` heap allocations and per-file `String`
/// allocations for inline-visited files.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run_one_dir_linux(
    ctx: &Ctx,
    pool: &Pool,
    worker: &Deque<Vec<Work>>,
    mut work: Work,
    ig: Arc<Node>,
    visit: &mut dyn FnMut(&DirEntry<'_>) -> WalkState,
) -> WalkState {
    use std::cell::Cell;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::AsRawFd as _;

    #[cfg(target_arch = "x86_64")]
    const SYS_GETDENTS64: isize = 217;
    #[cfg(target_arch = "aarch64")]
    const SYS_GETDENTS64: isize = 61;

    const DT_UNKNOWN: u8 = 0;
    const DT_DIR: u8 = 4;
    const DT_REG: u8 = 8;
    const DT_LNK: u8 = 10;

    unsafe extern "C" {
        fn syscall(num: isize, ...) -> isize;
    }

    type DirBufs = (Vec<u8>, Vec<(u32, u32, u8)>);
    std::thread_local! {
        static DIR_BUFS: Cell<DirBufs> = const { Cell::new((Vec::new(), Vec::new())) };
    }

    let Ok(dir_file) = File::open(&work.path) else {
        return WalkState::Continue;
    };
    let fd = dir_file.as_raw_fd();

    let (mut raw_buf, mut idx_buf) = DIR_BUFS.with(|c| c.take());
    raw_buf.clear();
    idx_buf.clear();
    if raw_buf.capacity() < 32 * 1024 {
        raw_buf.reserve(32 * 1024);
    }

    let mut f_ignore = false;
    let mut f_git_ignore = false;
    let mut f_dot_git = false;
    let mut f_jj = false;
    let mut read_ok = true;

    loop {
        let start_len = raw_buf.len();
        if raw_buf.capacity() - start_len < 32 * 1024 {
            raw_buf.reserve(32 * 1024);
        }
        let avail = raw_buf.capacity() - start_len;
        // SAFETY: `fd` is an open directory fd owned by `dir_file`; `raw_buf`
        // has `avail` spare writable bytes starting at `start_len`.
        let n = unsafe {
            syscall(
                SYS_GETDENTS64,
                fd as isize,
                raw_buf.as_mut_ptr().add(start_len) as isize,
                avail as isize,
            )
        };
        if n < 0 {
            read_ok = false;
            break;
        }
        if n == 0 {
            break;
        }
        let chunk_len = n as usize;
        // SAFETY: `getdents64` initialized `chunk_len` bytes at `start_len`.
        unsafe { raw_buf.set_len(start_len + chunk_len) };

        let mut off = start_len;
        let chunk_end = start_len + chunk_len;
        while off + 19 <= chunk_end {
            let reclen = u16::from_ne_bytes([raw_buf[off + 16], raw_buf[off + 17]]) as usize;
            if reclen < 19 || off + reclen > chunk_end {
                break;
            }
            let d_type = raw_buf[off + 18];
            let name_start = off + 19;
            let name_max = off + reclen;
            let name_len = rgx_core::memchr::memchr(0, &raw_buf[name_start..name_max])
                .unwrap_or(name_max - name_start);
            let name = &raw_buf[name_start..name_start + name_len];
            if name != b"." && name != b".." {
                if name == b".ignore" {
                    f_ignore = true;
                } else if name == b".gitignore" {
                    f_git_ignore = true;
                } else if name == b".git" {
                    f_dot_git = true;
                } else if name == b".jj" {
                    f_jj = true;
                }
                idx_buf.push((name_start as u32, name_len as u32, d_type));
            }
            off += reclen;
        }
    }
    drop(dir_file);

    if !read_ok {
        DIR_BUFS.with(|c| c.set((raw_buf, idx_buf)));
        return WalkState::Continue;
    }

    let found = rgx_core::walk::Found::from_flags(f_ignore, f_git_ignore, f_dot_git, f_jj);
    let node = build_node(ctx, &ig, &work.path, work.skip, &found);
    let mut batches: Vec<Vec<Work>> = Vec::new();
    let mut kids: Vec<Work> = Vec::new();
    let mut subdirs = Vec::new();
    let mut scratch = if work.norm.is_empty() {
        String::new()
    } else {
        let mut s = String::with_capacity(work.norm.len() + 64);
        s.push_str(&work.norm);
        s.push('/');
        s
    };
    let base_len = scratch.len();
    let mut abs_scratch = String::new();
    let single_thread = pool.threads() == 1;
    let mut no_idle =
        (work.depth > 0 || single_thread) && pool.idle_waiters.load(Ordering::Relaxed) == 0;
    let mut quit = false;

    for (idx, &(ns, nl, d_type)) in idx_buf.iter().enumerate() {
        if pool.quit() {
            quit = true;
            break;
        }
        if !single_thread && work.depth > 0 && (idx & 31) == 0 && idx > 0 {
            no_idle = pool.idle_waiters.load(Ordering::Relaxed) == 0;
        }
        let name_bytes = &raw_buf[ns as usize..(ns + nl) as usize];
        let ty = match d_type {
            DT_REG => Some(FileType(FileType::FILE)),
            DT_DIR => Some(FileType(FileType::DIR)),
            DT_LNK => Some(FileType(FileType::SYMLINK)),
            DT_UNKNOWN => {
                work.path.push(OsStr::from_bytes(name_bytes));
                let t = std::fs::symlink_metadata(&work.path)
                    .ok()
                    .map(|m| FileType::from(m.file_type()));
                work.path.pop();
                t
            }
            _ => Some(FileType(FileType::OTHER)),
        };
        let is_plain_file =
            ty.is_some_and(|t| !t.is_dir() && (!ctx.follow_links || !t.is_symlink()));
        if is_plain_file && no_idle {
            let name_cow = String::from_utf8_lossy(name_bytes);
            let name_str: &str = name_cow.as_ref();
            let mut need_type_peek = false;
            if let Some(tf) = ctx.type_filter.as_ref() {
                match tf.classify_verdict(Path::new(name_str)) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => need_type_peek = true,
                }
            }
            let cand: &str = if work.norm.is_empty() {
                name_str
            } else {
                scratch.truncate(base_len);
                scratch.push_str(name_str);
                scratch.as_str()
            };
            if skip_entry(ctx, &node, cand, false, name_str, None, &mut abs_scratch) {
                continue;
            }
            if let Some(ug) = ctx.user_globs.as_ref() {
                let relative = cand.get(work.root_skip..).unwrap_or("");
                if ug.matched_str(relative, false) == Match::Ignore {
                    continue;
                }
            }
            work.path.push(OsStr::from_bytes(name_bytes));
            let accepted = if need_type_peek && let Some(tf) = ctx.type_filter.as_ref() {
                tf.accepts_with_bytes(Path::new(name_str), &peek_head(&work.path))
            } else {
                true
            };
            let state = if accepted {
                let de = DirEntry {
                    path: &work.path,
                    ty,
                    follow: false,
                    md: OnceCell::new(),
                };
                visit(&de)
            } else {
                WalkState::Continue
            };
            work.path.pop();
            if state == WalkState::Quit {
                quit = true;
                break;
            }
            continue;
        }
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let child = match accept_child(
            ctx,
            &node,
            &mut work,
            name,
            ty,
            None,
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

    DIR_BUFS.with(|c| c.set((raw_buf, idx_buf)));
    if quit {
        return WalkState::Quit;
    }

    let n_threads = pool.threads();
    let idle = pool.idle_waiters.load(Ordering::Relaxed);
    if subdirs.len() > 1 {
        for child in subdirs {
            batches.push(vec![child]);
        }
    } else if let Some(child) = subdirs.pop() {
        kids.push(child);
    }
    if kids.len() > 1 && n_threads > 1 && (work.depth == 0 || idle > 0) {
        let parts = if work.depth == 0 {
            (n_threads * 2).min(kids.len())
        } else {
            (idle + 1).max(2).min(n_threads).min(kids.len())
        };
        let chunk = kids.len().div_ceil(parts);
        let mut drain = kids.into_iter();
        while drain.len() > 0 {
            batches.push(drain.by_ref().take(chunk).collect());
        }
    } else if !kids.is_empty() {
        batches.push(kids);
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

/// Work-stealing pool backed by per-worker Chase-Lev deques (`crate::deque::Worker`)
/// and a condvar fallback when all queues drain.
struct Pool {
    stealers: Vec<Stealer<Vec<Work>>>,
    pending: AtomicUsize,
    quit: AtomicBool,
    idle_waiters: AtomicUsize,
    idle: Mutex<()>,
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
    fn make(threads: usize, init: Vec<Vec<Work>>) -> (Arc<Pool>, Vec<Deque<Vec<Work>>>) {
        let deques: Vec<Deque<Vec<Work>>> = (0..threads).map(|_| Deque::new_lifo()).collect();
        let stealers: Vec<Stealer<Vec<Work>>> = deques.iter().map(|w| w.stealer()).collect();
        let pending = AtomicUsize::new(0);
        for (i, d) in init.into_iter().enumerate() {
            if d.is_empty() {
                continue;
            }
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

    #[inline]
    fn threads(&self) -> usize {
        self.stealers.len()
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
        worker.push_batch(batches);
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
            if let Some(w) = worker.pop() {
                return Some(w);
            }
            if let Some(w) = self.steal(me) {
                return Some(w);
            }
            let g = self.idle.lock().expect("pool");
            let _waiter = WaiterGuard::enter(&self.idle_waiters);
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
                return None;
            }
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
            loop {
                match self.stealers[idx].steal() {
                    Steal::Success(w) => return Some(w),
                    Steal::Retry => std::hint::spin_loop(),
                    Steal::Empty => break,
                }
            }
        }
        None
    }

    fn finish(&self) {
        let prev = self.pending.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            let _g = self.idle.lock().expect("pool");
            self.cv.notify_all();
        }
    }
}

struct Active<'a>(&'a Pool);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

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

    #[test]
    fn accepts_with_bytes_admits_by_magic_when_the_extension_says_nothing() {
        use crate::type_db::TypeDb;
        let f = TypeFilter::new(TypeDb::with_defaults(), Vec::new());

        assert!(f.accepts(Path::new("a.txt")));
        assert!(f.accepts_with_bytes(Path::new("a.txt"), b"whatever"));

        assert!(
            f.accepts_with_bytes(Path::new("mystery"), b"%PDF-1.7\n"),
            "an extensionless file with PDF magic is admitted"
        );
        assert!(
            f.accepts_with_bytes(Path::new("mystery"), b"just text"),
            "with no -t, an unrecognised file is still taken"
        );
    }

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

        let exclude_last = TypeFilter::new(
            db.clone(),
            vec![sel("javascript", false), sel("minified", true)],
        );
        assert!(
            !exclude_last.accepts(Path::new("lib.min.js")),
            "-t javascript -T minified drops the file"
        );
        assert!(exclude_last.accepts(Path::new("plain.js")));

        let include_last =
            TypeFilter::new(db, vec![sel("minified", true), sel("javascript", false)]);
        assert!(
            include_last.accepts(Path::new("lib.min.js")),
            "-T minified -t javascript keeps the file"
        );
    }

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
            for name in db.type_names() {
                for pattern in db.patterns_of(name).unwrap_or(&[]) {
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
