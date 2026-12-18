// SPDX-License-Identifier: Apache-2.0

use rgx_core::Result;

use crate::cli::{self, App, Arg, ArgMatches, ErrorKind, Shell};
use crate::walk;
use crate::{rc, type_db};

/// True when stdin is something to search: a pipe, or a redirected file.
///
/// `IsTerminal` answers the wrong question here. It says "no" for the NUL
/// device and for an inherited console handle as well as for a pipe, and
/// those first two mean "there is no stdin here", not "search this". With
/// `!is_terminal()` as the test, `rgx PATTERN` in a script or a CI step --
/// where stdin is NUL or a dangling handle -- read that empty input and
/// reported no matches, while `rg PATTERN` searched the current directory.
/// rg asks whether the handle is a pipe or a file; so does this.
pub(crate) fn readable_stdin() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileType(h_file: *mut core::ffi::c_void) -> u32;
        }

        // FILE_TYPE_PIPE (3) is a pipe and FILE_TYPE_DISK (1) is a
        // redirected file: both are input. FILE_TYPE_CHAR (2) is a console
        // or the NUL device, FILE_TYPE_UNKNOWN (0) a closed or invalid
        // handle: neither is. FFI is inlined rather than pulled from
        // windows-sys, the same choice `mmap::file_len` makes and
        // `memmap2/platform/windows.rs` documents.
        const FILE_TYPE_UNKNOWN: u32 = 0;
        const FILE_TYPE_CHAR: u32 = 2;
        // SAFETY: the handle is the process's own standard input and stays
        // open for the call; `GetFileType` only inspects it and cannot
        // invalidate it. A failure answers UNKNOWN, which is "no stdin".
        let kind = unsafe { GetFileType(std::io::stdin().as_raw_handle().cast()) };
        kind != FILE_TYPE_UNKNOWN && kind != FILE_TYPE_CHAR
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::FileTypeExt;
        use std::os::unix::io::{AsRawFd, BorrowedFd};

        // The same question asked with fstat: a pipe, a socket or a regular
        // file is input, a character device (a terminal, /dev/null) is not.
        let fd = std::io::stdin().as_raw_fd();
        // SAFETY: fd 0 is open for the process lifetime; `borrow_raw` only
        // ties a `BorrowedFd` to it, and the clone below duplicates it so
        // the `File` owns its own descriptor.
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        match borrowed.try_clone_to_owned() {
            Ok(owned) => match std::fs::File::from(owned).metadata() {
                Ok(md) => {
                    let ft = md.file_type();
                    ft.is_fifo() || ft.is_socket() || ft.is_file()
                }
                Err(_) => false,
            },
            Err(_) => false,
        }
    }
}

/// Search inside everything.
///
/// The fields and their defaults are the contract; `app()` below is the
/// only place that knows how they are spelled on the command line, and
/// `from_matches` is the only place that turns parsed text back into
/// them. Everything else in this file reads `args.field` and does not
/// care which parser produced it.
pub(crate) struct ParsedPatternArgs {
    pub(crate) pattern: Option<String>,
    pub(crate) patterns: Vec<String>,
    pub(crate) paths: Vec<String>,
    pub(crate) empty_pattern_file: bool,
}

#[derive(Clone)]
pub(crate) struct Args {
    pub(crate) pattern: Option<String>,
    pub(crate) patterns: Vec<String>,
    pub(crate) empty_pattern_file: bool,
    pub(crate) paths: Vec<String>,
    pub(crate) ignore_case: bool,
    pub(crate) smart_case: bool,
    pub(crate) fixed_strings: bool,
    pub(crate) word_regexp: bool,
    pub(crate) invert_match: bool,
    pub(crate) multiline: bool,
    /// `--multiline-dotall`: implies `-U` and also makes `.` match a newline.
    /// Kept separate because that is how ripgrep splits them — `-U` alone does
    /// NOT let `.` cross a line, and conflating the two would make `rgx -U`
    /// answer differently from `rg -U` on the same pattern.
    pub(crate) multiline_dotall: bool,
    pub(crate) max_count: Option<usize>,
    pub(crate) threads: Option<usize>,
    pub(crate) only_matching: bool,
    pub(crate) replace: Option<String>,
    pub(crate) files_with_matches: bool,
    pub(crate) files_without_match: bool,
    pub(crate) list_files: bool,
    pub(crate) count: bool,
    /// `--sort <key>` — emit the file list in deterministic order.
    /// `path` sorts lexicographically and `modified` sorts by file
    /// modification time, oldest first; both are honoured on the file
    /// listing (`--files`), which is the route [`crate::sinks::SortedSink`] serves.
    pub(crate) sort: Option<String>,
    /// `--sortr <key>` — same as `--sort` but in reverse direction.
    /// When both are present, `--sortr` wins, matching rg.
    pub(crate) sort_reversed: bool,
    pub(crate) quiet: bool,
    pub(crate) json: bool,
    pub(crate) serve: bool,
    /// `--mcp`: speak the Model Context Protocol on stdio.
    ///
    /// JSON-RPC 2.0, one object per line, the same framing `--serve`
    /// uses. Offers `search`, `facts`, `inspect`, `formats`, and
    /// `artifact_query`, plus `prompts` and `resources`, hardened with
    /// workspace path confinement and bounded framing.
    pub(crate) mcp: bool,
    /// Restrict `--mcp` file access to these root directories (repeatable).
    pub(crate) mcp_root: Vec<String>,
    /// Disable workspace confinement under `--mcp` (allow any path).
    pub(crate) mcp_allow_any_path: bool,
    /// Emit ready-to-paste MCP client configuration snippets and exit.
    pub(crate) mcp_config: Option<String>,
    /// `rgx -0` / `rgx --null`: terminate file-list output with a NUL
    /// instead of `\n`, the shape `xargs -0` and the `find -print0`
    /// pipeline expect. The default of `\n` is what rg and rgx have
    /// always done; the flag is the change.
    pub(crate) null_data: bool,
    pub(crate) after_context: usize,
    pub(crate) before_context: usize,
    #[allow(dead_code)]
    pub(crate) context: Option<usize>,
    pub(crate) chunk: Option<usize>,
    /// Total estimated token budget across returned chunks (implies `--chunk`).
    pub(crate) max_tokens: Option<usize>,
    /// Text-output line byte limit (`--max-columns NUM`); `None` or `Some(0)` disables.
    pub(crate) max_columns: Option<usize>,
    pub(crate) glob: Vec<String>,
    pub(crate) iglob: Vec<String>,
    /// Ordered `(glob, case_insensitive)` specs preserved from CLI order.
    pub(crate) glob_specs: Vec<(String, bool)>,
    /// Skip all built-in file adapters and search raw bytes only.
    pub(crate) no_adapters: bool,
    /// Restrict adapters to the named list (lowercase).
    pub(crate) adapters: Vec<String>,
    /// Skip the hidden files. The hidden files are READ by default: a
    /// format that keeps its own metadata in a dotfile -- a Zarr array's
    /// `.zarray`, a `.zattrs`, a `.gitignore` -- is invisible otherwise,
    /// and a search tool that cannot see the metadata cannot read the
    /// format. This flag puts ripgrep's behaviour back.
    pub(crate) no_hidden: bool,
    pub(crate) no_ignore: bool,
    pub(crate) follow: bool,
    pub(crate) text: bool,
    pub(crate) max_depth: Option<usize>,
    pub(crate) max_filesize: String,
    pub(crate) no_filename: bool,
    pub(crate) line_number: bool,
    pub(crate) no_line_number: bool,
    /// `None` ⇒ auto: heading when stdout is a TTY (rg's default),
    /// `Some(true)` / `Some(false)` when `--heading` / `--no-heading`
    /// is on the command line. When heading=true and multi=true, the
    /// path is printed only on the first match line of a file;
    /// subsequent lines use the single-file `{line}:` shape.
    pub(crate) heading: Option<bool>,
    /// `rgx --column` / `rgx --vimgrep`: print the 1-based column of
    /// the leftmost match in each line as `{path}:{line}:{col}:{text}`.
    /// The shape editors (Neovim, VS Code, Emacs) read to jump
    /// directly to the column of the match. `--vimgrep` is the
    /// same flag with a different name; consumers wire whichever
    /// they want.
    pub(crate) column: bool,
    /// `-E / --encoding <name>`: declare the file encoding, bypassing
    /// BOM detection. Only UTF-8, UTF-16LE and UTF-16BE are wired up
    /// today; other names are accepted as a no-op so downstream
    /// tooling sees the same shape `rg` does.
    pub(crate) encoding: Option<String>,
    pub(crate) max_adapter_depth: usize,
    /// `--filter <expr>`: a structured query over what is known about a
    /// file. `None` when the flag was not given.
    pub(crate) filter: Option<String>,
    /// Extraction cache: directory when the flag is given, `None` when it is
    /// not. Off unless asked for — a wrong default serves stale bytes.
    pub(crate) cache: Option<String>,
    pub(crate) cache_clear: bool,
    pub(crate) cache_prune: bool,
    pub(crate) cache_max_age: usize,
    /// Hand the results to an external picker; see [`crate::pick`].
    pub(crate) pick: bool,
    pub(crate) fzf_binary: Option<String>,
    pub(crate) fzf_args: Vec<String>,
    /// Generator outputs rather than query inputs: handled before any of
    /// the search state is built, because neither takes a pattern.
    pub(crate) completions: Option<String>,
    pub(crate) cpu_tier: bool,
    pub(crate) formats: bool,
    pub(crate) inspect: Option<String>,
    pub(crate) outline: Option<String>,
    pub(crate) extract: Option<String>,
    pub(crate) doctor: bool,
    /// Search engine selection: auto, tesla-venturi, rgx (legacy aliases: tv, venturi, venturi-t1, venturi-t2).
    pub(crate) engine: Option<String>,
    /// Unified tesla-venturi engine flag (supersedes --tv; automates pack store,
    /// Venturi Tier 1/2, and SIMD-accelerated paths).
    pub(crate) tesla_venturi: bool,
    /// Structural JSON pointer projection paths (`--json-path`).
    pub(crate) json_path: Vec<String>,
    /// Legacy alias for pack-store mode (superseded by --tesla-venturi / --engine tesla-venturi).
    pub(crate) tv: bool,
    /// Custom pack store directory.
    pub(crate) tv_store: Option<String>,
    /// Build or update pack store from target directory and exit.
    pub(crate) tv_build: bool,
    /// Pre-extract adapter text during pack build.
    pub(crate) tv_pre_extract: bool,
    /// Build a token index for the target directory and exit.
    ///
    /// Writes a single `.ugi` file into the directory named by
    /// `--index-store` (default `<root>/.rgx-idx.ugi`). The next run
    /// with `--index <root>` loads it and uses the candidates it
    /// returns to skip the work the byte engine would have done
    /// scanning every line of every file. The format is rgx's own;
    /// the flag is ugrep-compatible.
    pub(crate) index_build: Option<String>,
    /// Load a token index from the named directory and use it to
    /// answer queries. Without this, rgx walks the corpus every run.
    pub(crate) index_dir: Option<String>,
    /// Where `--index-build` writes its `.ugi` file. Defaults to
    /// `<index-dir>/.rgx-idx.ugi`, then to `<root>/.rgx-idx.ugi`
    /// when `--index-dir` is not set.
    pub(crate) index_store: Option<String>,
    /// Build a persistent index of the facts of every file under the named
    /// directory, and exit.
    ///
    /// The facts are what the pipeline knows about a file: the path, the
    /// extension, the format, the MIME type, and whatever the adapter that
    /// answered for it reported. The filter asks the same question of
    /// every file, every run; the index asks it once and keeps the answer.
    ///
    /// The index is written to `--facts-store` (default
    /// `<root>/.rgx-facts.jsonl`) as JSON Lines: one object per path, one
    /// line per object, so the index can be read with `rg` itself.
    pub(crate) facts_build: Option<String>,
    /// Answer `--filter` from the persistent facts index in the named
    /// directory, instead of walking the corpus.
    ///
    /// This is the query language over the index: the same `--filter`
    /// expression the walk applies per file, applied here to the facts
    /// that were kept. A corpus that changes once is walked once.
    pub(crate) facts_index: Option<String>,
    /// Write the facts index to the named file as JSON Lines, and exit.
    pub(crate) facts_export: Option<String>,
    /// Where `--facts-build` writes the index. Defaults to
    /// `<root>/.rgx-facts.jsonl` when `--facts-store` is not set.
    pub(crate) facts_store: Option<String>,
    /// Measure both pack engines on one pattern and report which one won.
    pub(crate) tv_verify: Option<String>,
    /// Explain the automatic engine detector's decision and rationale on stderr.
    pub(crate) explain_engine: bool,
    /// Print the in-process stage decomposition of a pack-store query on
    /// stderr. Opt-in like `--explain-engine`: a tool that speaks on stderr
    /// when nobody asked is a tool whose stderr nobody reads.
    pub(crate) stats: bool,
    /// Skip the per-record freshness walk and answer wholly from the store.
    /// The caller asserts the corpus has not moved since the store was built;
    /// the store is then not asked and does not guess. See
    /// `benchmark/ladder-findings.md` 25: on a 20,000-record store the walk
    /// is 20,000 `stat` calls and about 40 ms of every query.
    pub(crate) tv_assume_fresh: bool,
    /// The type selections, in the order the command line gave them.
    ///
    /// `-t X` selects a type and `-T X` negates one, and ripgrep's rule
    /// is that the last one that matches a file decides — so the two
    /// kinds have to keep their places relative to each other, not just
    /// their own.
    pub(crate) types: Vec<walk::TypeSel>,
    /// Extend the type table (repeatable `--type-add 'name:ext,ext'`).
    pub(crate) type_add: Vec<String>,
    /// Wipe every entry from the type table (`--type-clear`).
    pub(crate) type_clear: bool,
    /// Print the registered type table and exit (`--type-list`).
    pub(crate) type_list: bool,
    /// `--color when`: wrap match spans, line numbers and paths in
    /// ANSI SGR sequences. `None` means auto (TTY -> colour, pipe ->
    /// off); `Some("never")` suppresses; `Some("always")` or
    /// `Some("ansi")` forces colour regardless of TTY. The string is
    /// stored verbatim so the struct stays trivially Clone-able
    /// without a hand-rolled enum that has to live above the struct
    /// definition (Rust has no forward declarations).
    pub(crate) color: Option<String>,
}

/// The formats this build carries, in the order of the `format-*` features.
///
/// One entry per feature, so the list is the build's own truth: a binary
/// built without `format-zip` does not claim to read zip. The name of each
/// entry is the name the adapter itself reports, which is the string `--json`
/// prints in the `format` field.
// The list is built with a push per feature because a `vec!` cannot hold
// elements that are individually `#[cfg]`-ed out.
/// Categorized formats this build actually carries, derived from Cargo features.
#[allow(clippy::vec_init_then_push)]
pub(crate) fn built_format_groups() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut groups: Vec<(&'static str, Vec<&'static str>)> = Vec::new();

    #[allow(unused_mut)]
    let mut docs: Vec<&'static str> = Vec::new();
    #[cfg(feature = "format-pdf")]
    docs.push("pdf");
    #[cfg(feature = "format-office")]
    docs.push("office");
    #[cfg(feature = "format-doc")]
    docs.push("doc");
    #[cfg(feature = "format-ppt")]
    docs.push("ppt");
    #[cfg(feature = "format-xls")]
    docs.push("xls");
    #[cfg(feature = "format-rtf")]
    docs.push("rtf");
    #[cfg(feature = "format-tex")]
    docs.push("tex");
    #[cfg(feature = "format-visio")]
    docs.push("visio");
    #[cfg(feature = "format-markup")]
    docs.push("markup");
    #[cfg(feature = "format-abiword")]
    docs.push("abiword");
    #[cfg(feature = "format-hwp-raw")]
    docs.push("hwp-raw");
    #[cfg(feature = "format-wordperfect")]
    docs.push("wordperfect");
    #[cfg(feature = "format-mobi")]
    docs.push("mobi");
    #[cfg(feature = "format-djvu")]
    docs.push("djvu");
    #[cfg(feature = "format-tiff-pages")]
    docs.push("tiff-pages");
    #[cfg(feature = "format-soffice")]
    docs.push("soffice");
    #[cfg(feature = "format-ocr")]
    docs.push("ocr");
    if !docs.is_empty() {
        groups.push(("Documents & Office", docs));
    }

    #[allow(unused_mut)]
    let mut archives: Vec<&'static str> = Vec::new();
    #[cfg(feature = "format-zip")]
    archives.push("zip");
    #[cfg(feature = "format-7z")]
    archives.push("7z");
    #[cfg(feature = "format-tar")]
    archives.push("tar");
    #[cfg(feature = "format-rar")]
    archives.push("rar");
    #[cfg(feature = "format-cpio")]
    archives.push("cpio");
    #[cfg(feature = "format-ar")]
    archives.push("ar");
    #[cfg(feature = "format-decompress")]
    archives.push("decompress");
    #[cfg(feature = "format-iso9660")]
    archives.push("iso9660");
    #[cfg(feature = "format-img")]
    archives.push("img");
    #[cfg(feature = "format-applefs")]
    archives.push("applefs");
    #[cfg(feature = "format-vhd")]
    archives.push("vhd");
    #[cfg(feature = "format-vhdx")]
    archives.push("vhdx");
    #[cfg(feature = "format-qcow2")]
    archives.push("qcow2");
    #[cfg(feature = "format-vmdk")]
    archives.push("vmdk");
    #[cfg(feature = "format-vdi")]
    archives.push("vdi");
    #[cfg(feature = "format-wim")]
    archives.push("wim");
    #[cfg(feature = "format-erofs")]
    archives.push("erofs");
    #[cfg(feature = "format-squashfs")]
    archives.push("squashfs");
    #[cfg(feature = "format-borg")]
    archives.push("borg");
    #[cfg(feature = "format-git-pack")]
    archives.push("git-pack");
    #[cfg(feature = "format-git-bundle")]
    archives.push("git-bundle");
    #[cfg(feature = "format-svn-dump")]
    archives.push("svn-dump");
    if !archives.is_empty() {
        groups.push(("Archives & Disk Images", archives));
    }

    #[allow(unused_mut)]
    let mut mail: Vec<&'static str> = Vec::new();
    #[cfg(feature = "format-eml")]
    mail.push("eml");
    #[cfg(feature = "format-emlx")]
    mail.push("emlx");
    #[cfg(feature = "format-mbox")]
    mail.push("mbox");
    #[cfg(feature = "format-msg")]
    mail.push("msg");
    #[cfg(feature = "format-pst")]
    mail.push("pst");
    #[cfg(feature = "format-wab")]
    mail.push("wab");
    #[cfg(feature = "format-mmdf")]
    mail.push("mmdf");
    #[cfg(feature = "format-msf")]
    mail.push("msf");
    #[cfg(feature = "format-mailbox-index")]
    mail.push("mailbox-index");
    if !mail.is_empty() {
        groups.push(("E-mail & Messaging", mail));
    }

    #[allow(unused_mut)]
    let mut db: Vec<&'static str> = Vec::new();
    #[cfg(feature = "format-sqlite")]
    db.push("sqlite");
    #[cfg(feature = "format-duckdb")]
    db.push("duckdb");
    #[cfg(feature = "format-pgdump")]
    db.push("pgdump");
    #[cfg(feature = "format-firebird")]
    db.push("firebird");
    #[cfg(feature = "format-mdb")]
    db.push("mdb");
    #[cfg(feature = "format-lmdb")]
    db.push("lmdb");
    #[cfg(feature = "format-dbf")]
    db.push("dbf");
    #[cfg(feature = "format-foxpro")]
    db.push("foxpro");
    #[cfg(feature = "format-parquet")]
    db.push("parquet");
    #[cfg(feature = "format-arrow")]
    db.push("arrow");
    #[cfg(feature = "format-bson")]
    db.push("bson");
    #[cfg(feature = "format-redis-rdb")]
    db.push("redis-rdb");
    #[cfg(feature = "format-redis-aof")]
    db.push("redis-aof");
    #[cfg(feature = "format-leveldb")]
    db.push("leveldb");
    #[cfg(feature = "format-slk")]
    db.push("slk");
    #[cfg(feature = "format-dif")]
    db.push("dif");
    #[cfg(feature = "format-lotus123")]
    db.push("lotus123");
    #[cfg(feature = "format-shp")]
    db.push("shp");
    #[cfg(feature = "format-flatgeobuf")]
    db.push("flatgeobuf");
    #[cfg(feature = "format-cbor")]
    db.push("cbor");
    #[cfg(feature = "format-msgpack")]
    db.push("msgpack");
    #[cfg(feature = "format-sourcemap")]
    db.push("sourcemap");
    #[cfg(feature = "format-har")]
    db.push("har");
    #[cfg(feature = "format-sarif")]
    db.push("sarif");
    #[cfg(feature = "format-geojson")]
    db.push("geojson");
    if !db.is_empty() {
        groups.push(("Databases & Tabular Data", db));
    }

    #[allow(unused_mut)]
    let mut sci: Vec<&'static str> = Vec::new();
    #[cfg(feature = "format-gguf")]
    sci.push("gguf");
    #[cfg(feature = "format-safetensors")]
    sci.push("safetensors");
    #[cfg(feature = "format-onnx")]
    sci.push("onnx");
    #[cfg(feature = "format-tflite")]
    sci.push("tflite");
    #[cfg(feature = "format-coreml")]
    sci.push("coreml");
    #[cfg(feature = "format-sentencepiece")]
    sci.push("sentencepiece");
    #[cfg(feature = "format-torch")]
    sci.push("torch");
    #[cfg(feature = "format-keras")]
    sci.push("keras");
    #[cfg(feature = "format-pickle")]
    sci.push("pickle");
    #[cfg(feature = "format-npy")]
    sci.push("npy");
    #[cfg(feature = "format-protobuf")]
    sci.push("protobuf");
    #[cfg(feature = "format-tiktoken")]
    sci.push("tiktoken");
    #[cfg(feature = "format-hdf5")]
    sci.push("hdf5");
    #[cfg(feature = "format-netcdf")]
    sci.push("netcdf");
    #[cfg(feature = "format-mat")]
    sci.push("mat");
    #[cfg(feature = "format-zarr")]
    sci.push("zarr");
    #[cfg(feature = "format-n5")]
    sci.push("n5");
    #[cfg(feature = "format-grib")]
    sci.push("grib");
    #[cfg(feature = "format-bufr")]
    sci.push("bufr");
    #[cfg(feature = "format-segy")]
    sci.push("segy");
    #[cfg(feature = "format-root")]
    sci.push("root");
    #[cfg(feature = "format-eri")]
    sci.push("eri");
    #[cfg(feature = "format-fits")]
    sci.push("fits");
    #[cfg(feature = "format-dicom")]
    sci.push("dicom");
    #[cfg(feature = "format-nifti")]
    sci.push("nifti");
    #[cfg(feature = "format-mrc")]
    sci.push("mrc");
    #[cfg(feature = "format-bam")]
    sci.push("bam");
    #[cfg(feature = "format-bcf")]
    sci.push("bcf");
    #[cfg(feature = "format-cram")]
    sci.push("cram");
    #[cfg(feature = "format-sam")]
    sci.push("sam");
    #[cfg(feature = "format-fasta")]
    sci.push("fasta");
    #[cfg(feature = "format-fastq")]
    sci.push("fastq");
    #[cfg(feature = "format-vcf")]
    sci.push("vcf");
    #[cfg(feature = "format-gff")]
    sci.push("gff");
    #[cfg(feature = "format-pdb")]
    sci.push("pdb");
    #[cfg(feature = "format-mmcif")]
    sci.push("mmcif");
    if !sci.is_empty() {
        groups.push(("ML, Scientific & Genomics", sci));
    }

    #[allow(unused_mut)]
    let mut media: Vec<&'static str> = Vec::new();
    #[cfg(feature = "format-exif")]
    media.push("exif");
    #[cfg(feature = "format-tiff")]
    media.push("tiff");
    #[cfg(feature = "format-gif")]
    media.push("gif");
    #[cfg(feature = "format-bmp")]
    media.push("bmp");
    #[cfg(feature = "format-psd")]
    media.push("psd");
    #[cfg(feature = "format-jpeg2000")]
    media.push("jpeg2000");
    #[cfg(feature = "format-jpegxl")]
    media.push("jpegxl");
    #[cfg(feature = "format-openexr")]
    media.push("openexr");
    #[cfg(feature = "format-isobmff")]
    media.push("isobmff");
    #[cfg(feature = "format-avi")]
    media.push("avi");
    #[cfg(feature = "format-asf")]
    media.push("asf");
    #[cfg(feature = "format-flv")]
    media.push("flv");
    #[cfg(feature = "format-mpeg")]
    media.push("mpeg");
    #[cfg(feature = "format-audiotags")]
    media.push("audiotags");
    #[cfg(feature = "format-videotags")]
    media.push("videotags");
    #[cfg(feature = "format-font")]
    media.push("font");
    #[cfg(feature = "format-woff")]
    media.push("woff");
    if !media.is_empty() {
        groups.push(("Media, Images & Fonts", media));
    }

    #[allow(unused_mut)]
    let mut cad: Vec<&'static str> = Vec::new();
    #[cfg(feature = "format-glb")]
    cad.push("glb");
    #[cfg(feature = "format-stl")]
    cad.push("stl");
    #[cfg(feature = "format-stl-ascii")]
    cad.push("stl-ascii");
    #[cfg(feature = "format-ply")]
    cad.push("ply");
    #[cfg(feature = "format-fbx")]
    cad.push("fbx");
    #[cfg(feature = "format-pcd")]
    cad.push("pcd");
    #[cfg(feature = "format-las")]
    cad.push("las");
    #[cfg(feature = "format-vtk")]
    cad.push("vtk");
    #[cfg(feature = "format-blend")]
    cad.push("blend");
    #[cfg(feature = "format-3ds")]
    cad.push("3ds");
    #[cfg(feature = "format-usd")]
    cad.push("usd");
    #[cfg(feature = "format-dwg")]
    cad.push("dwg");
    #[cfg(feature = "format-dxf")]
    cad.push("dxf");
    #[cfg(feature = "format-dgn")]
    cad.push("dgn");
    #[cfg(feature = "format-step")]
    cad.push("step");
    #[cfg(feature = "format-iges")]
    cad.push("iges");
    #[cfg(feature = "format-rvt")]
    cad.push("rvt");
    #[cfg(feature = "format-parasolid-xt")]
    cad.push("parasolid-xt");
    #[cfg(feature = "format-acis-sab")]
    cad.push("acis-sab");
    #[cfg(feature = "format-acis-sat")]
    cad.push("acis-sat");
    #[cfg(feature = "format-cgm")]
    cad.push("cgm");
    #[cfg(feature = "format-cals")]
    cad.push("cals");
    #[cfg(feature = "format-edmics-c4")]
    cad.push("edmics-c4");
    #[cfg(feature = "format-plt")]
    cad.push("plt");
    if !cad.is_empty() {
        groups.push(("3D & CAD", cad));
    }

    #[allow(unused_mut)]
    let mut bins: Vec<&'static str> = Vec::new();
    #[cfg(feature = "format-inspect")]
    bins.push("inspect");
    #[cfg(feature = "format-pe-resources")]
    bins.push("pe-resources");
    #[cfg(feature = "format-elf-provenance")]
    bins.push("elf-provenance");
    #[cfg(feature = "format-macho-strings")]
    bins.push("macho-strings");
    #[cfg(feature = "format-dex-strings")]
    bins.push("dex-strings");
    #[cfg(feature = "format-wasm")]
    bins.push("wasm");
    #[cfg(feature = "format-wasm-meta")]
    bins.push("wasm-meta");
    #[cfg(feature = "format-lnk")]
    bins.push("lnk");
    #[cfg(feature = "format-x509")]
    bins.push("x509");
    #[cfg(feature = "format-ole2-compound")]
    bins.push("ole2-compound");
    #[cfg(feature = "format-bplist")]
    bins.push("bplist");
    #[cfg(feature = "format-class")]
    bins.push("class");
    #[cfg(feature = "format-pyc")]
    bins.push("pyc");
    #[cfg(feature = "format-pcap")]
    bins.push("pcap");
    #[cfg(feature = "format-evtx")]
    bins.push("evtx");
    #[cfg(feature = "format-journal")]
    bins.push("journal");
    #[cfg(feature = "format-dot")]
    bins.push("dot");
    if !bins.is_empty() {
        groups.push(("Binaries, System & Metadata", bins));
    }

    groups
}

pub(crate) fn built_formats() -> Vec<&'static str> {
    built_format_groups()
        .into_iter()
        .flat_map(|(_, mut items)| {
            items.sort_unstable();
            items
        })
        .collect()
}

/// The version string: the version, and the formats this build carries.
///
/// A build with no adapter at all -- the engine alone -- prints the version
/// alone, because there is nothing to list.
pub(crate) fn version_string() -> String {
    let mut formats = built_formats();
    if formats.is_empty() {
        return env!("CARGO_PKG_VERSION").to_string();
    }
    // Sorted: the order the features are written in is the order the crates
    // are listed in, not the order a reader wants.
    formats.sort_unstable();
    format!(
        "{}\nformats: {}",
        env!("CARGO_PKG_VERSION"),
        formats.join(", ")
    )
}

/// The command line, as an argument grammar.
///
/// Order matters in one place only: the two positionals, which fill in
/// declaration order.
struct FlagSpec {
    name: &'static str,
    short: Option<char>,
    long: Option<&'static str>,
    takes_value: Option<bool>,
    optional_value: Option<&'static str>,
    default: Option<&'static str>,
    multiple: bool,
    short_help: bool,
    positional: bool,
    group: Option<&'static str>,
    possible_values: &'static [&'static str],
    help: &'static str,
}

#[inline(never)]
fn build_arg(spec: &FlagSpec) -> Arg {
    let mut a = Arg::new(spec.name).help(spec.help);
    if let Some(c) = spec.short {
        a = a.short(c);
    }
    if let Some(l) = spec.long {
        a = a.long(l);
    }
    if spec.multiple {
        a = a.multiple(true);
    }
    if let Some(tv) = spec.takes_value {
        a = a.takes_value(tv);
    }
    if let Some(ov) = spec.optional_value {
        a = a.optional_value(ov);
    }
    if spec.name == "chunk" {
        a = a.optional_numeric();
    }
    if let Some(d) = spec.default {
        a = a.default(d);
    }
    if spec.short_help {
        a = a.short_help(true);
    }
    if spec.positional {
        a = a.positional(true);
    }
    if let Some(g) = spec.group {
        a = a.group(g);
    }
    if spec.name == "completions" {
        a = a.possible_values(Shell::ALL.iter().map(|s| s.name().to_string()).collect());
    } else if !spec.possible_values.is_empty() {
        a = a.possible_values(
            spec.possible_values
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        );
    }
    a
}

const FLAGS: &[FlagSpec] = &[
    FlagSpec {
        name: "pattern",
        short: None,
        long: None,
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: true,
        group: None,
        possible_values: &[],
        help: "pattern (regex); optional when --files is given",
    },
    FlagSpec {
        name: "paths",
        short: None,
        long: None,
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: true,
        group: None,
        possible_values: &[],
        help: "files or directories ('-' = stdin; default: stdin when piped, else .)",
    },
    FlagSpec {
        name: "regexp",
        short: Some('e'),
        long: Some("regexp"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "pattern to search for (repeatable; the positional pattern is one more)",
    },
    FlagSpec {
        name: "file",
        short: Some('f'),
        long: Some("file"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "read patterns from FILE, one per line (repeatable; '-' reads stdin)",
    },
    FlagSpec {
        name: "no_config",
        short: None,
        long: Some("no-config"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Configuration & Protocols"),
        possible_values: &[],
        help: "do not read .rgxrc or $RGX_CONFIG_PATH; argv is the whole configuration",
    },
    FlagSpec {
        name: "ignore_case",
        short: Some('i'),
        long: Some("ignore-case"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "case-insensitive",
    },
    FlagSpec {
        name: "smart_case",
        short: Some('S'),
        long: Some("smart-case"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "smart case: case-insensitive when pattern is all lowercase",
    },
    FlagSpec {
        name: "fixed_strings",
        short: Some('F'),
        long: Some("fixed-strings"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "treat pattern as a literal string",
    },
    FlagSpec {
        name: "word_regexp",
        short: Some('w'),
        long: Some("word-regexp"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "match whole words only",
    },
    FlagSpec {
        name: "invert_match",
        short: Some('v'),
        long: Some("invert-match"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "invert match: select non-matching lines",
    },
    FlagSpec {
        name: "multiline",
        short: Some('U'),
        long: Some("multiline"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "permit matches to span multiple lines; a multi-line match is reported on \
                   the line it ends on. `.` still does not match a newline — that is \
                   --multiline-dotall, as in ripgrep",
    },
    FlagSpec {
        name: "multiline_dotall",
        short: None,
        long: Some("multiline-dotall"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "like --multiline, and also make `.` match a newline",
    },
    FlagSpec {
        name: "threads",
        short: Some('j'),
        long: Some("threads"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &[],
        help: "threads to use; a number, or `auto` for every available one (the default)",
    },
    FlagSpec {
        name: "max_count",
        short: Some('m'),
        long: Some("max-count"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "stop after NUM matching lines per file",
    },
    FlagSpec {
        name: "only_matching",
        short: Some('o'),
        long: Some("only-matching"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "print only the matched parts of each line",
    },
    FlagSpec {
        name: "replace",
        short: Some('r'),
        long: Some("replace"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "replace matches with this text in the output ($1/${name} supported)",
    },
    FlagSpec {
        name: "files_with_matches",
        short: Some('l'),
        long: Some("files-with-matches"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "print only files with matches",
    },
    FlagSpec {
        name: "sort",
        short: None,
        long: Some("sort"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &["path", "modified"],
        help: "sort the file list deterministically (path, modified); modified orders \
                   --files by modification time, oldest first",
    },
    FlagSpec {
        name: "sortr",
        short: None,
        long: Some("sortr"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &["path", "modified"],
        help: "sort the file list in reverse (path, modified)",
    },
    // No short flag: ripgrep 15 moved `--follow` onto `-L` and left
    // `--files-without-match` long-only, and that is the spelling rgx
    // accepts. The pre-15 reading of `-L` is this project's older
    // compatibility choice and is now closed; see the flag parity test
    // in `tests/cli.rs`.
    FlagSpec {
        name: "files_without_match",
        short: None,
        long: Some("files-without-match"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "print only files WITHOUT matches (no short flag, as in ripgrep 15)",
    },
    FlagSpec {
        name: "list_files",
        short: None,
        long: Some("files"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "list files that would be searched (no searching)",
    },
    FlagSpec {
        name: "count",
        short: Some('c'),
        long: Some("count"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "print only the count of matching lines per file",
    },
    FlagSpec {
        name: "quiet",
        short: Some('q'),
        long: Some("quiet"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "quiet: exit 0 on first match, print nothing",
    },
    FlagSpec {
        name: "json",
        short: None,
        long: Some("json"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "machine-readable JSON stream (rg --json compatible)",
    },
    FlagSpec {
        name: "serve",
        short: None,
        long: Some("serve"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Configuration & Protocols"),
        possible_values: &[],
        help: "serve mode: read one JSON argv-array query per line on stdin, answer on stdout framed by begin/end sentinels",
    },
    FlagSpec {
        name: "mcp",
        short: None,
        long: Some("mcp"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Configuration & Protocols"),
        possible_values: &[],
        help: "MCP mode: speak the Model Context Protocol on stdio (JSON-RPC 2.0, one object per line); offers tools 'search', 'multi_search', 'facts', 'inspect', 'outline', 'formats', 'artifact_query', plus prompts and resources",
    },
    FlagSpec {
        name: "mcp_root",
        short: None,
        long: Some("mcp-root"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Configuration & Protocols"),
        possible_values: &[],
        help: "confine --mcp filesystem access to DIR (repeatable; defaults to current directory or $RGX_MCP_ROOT)",
    },
    FlagSpec {
        name: "mcp_allow_any_path",
        short: None,
        long: Some("mcp-allow-any-path"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Configuration & Protocols"),
        possible_values: &[],
        help: "disable root path confinement under --mcp (allow reading any filesystem path)",
    },
    FlagSpec {
        name: "mcp_config",
        short: None,
        long: Some("mcp-config"),
        takes_value: None,
        optional_value: Some("all"),
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Configuration & Protocols"),
        possible_values: &[
            "all",
            "claude",
            "cursor",
            "antigravity",
            "vscode",
            "codex",
            "json",
            "toml",
        ],
        help: "print ready-to-paste MCP config for CLIENT (claude, cursor, antigravity, vscode, codex, json, toml, all) and exit",
    },
    FlagSpec {
        name: "null",
        short: Some('0'),
        long: Some("null"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "terminate file-list output with a NUL instead of \\n (use with xargs -0 and find -print0)",
    },
    FlagSpec {
        name: "after_context",
        short: Some('A'),
        long: Some("after-context"),
        takes_value: Some(true),
        optional_value: None,
        default: Some("0"),
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "show NUM lines after each match",
    },
    FlagSpec {
        name: "before_context",
        short: Some('B'),
        long: Some("before-context"),
        takes_value: Some(true),
        optional_value: None,
        default: Some("0"),
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "show NUM lines before each match",
    },
    FlagSpec {
        name: "context",
        short: Some('C'),
        long: Some("context"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "show NUM lines around each match (shorthand for -A NUM -B NUM)",
    },
    FlagSpec {
        name: "chunk",
        short: None,
        long: Some("chunk"),
        takes_value: None,
        optional_value: Some("2048"),
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "emit a semantic, section-aware context chunk of BYTES around each match (default 2048 when bare), as `path:line` headers plus chunk text — sized for feeding LLM context windows",
    },
    FlagSpec {
        name: "max_tokens",
        short: None,
        long: Some("max-tokens"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "rank matched chunks by relevance and cap total output at NUM estimated tokens (implies --chunk)",
    },
    FlagSpec {
        name: "max_columns",
        short: None,
        long: Some("max-columns"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "omit lines longer than NUM bytes in text output (0 disables)",
    },
    FlagSpec {
        name: "glob",
        short: Some('g'),
        long: Some("glob"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: true,
        short_help: true,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "glob to include/exclude (repeatable), e.g. -g '*.zip' -g '!*.tar'",
    },
    FlagSpec {
        name: "iglob",
        short: None,
        long: Some("iglob"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "case-insensitive glob to include/exclude (repeatable), e.g. --iglob '*.pdf' --iglob '!readme.md'",
    },
    FlagSpec {
        name: "unrestricted",
        short: Some('u'),
        long: Some("unrestricted"),
        takes_value: Some(false),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "reduce filtering: -u disables ignore files, -uu also forces hidden files, -uuu also searches binary files as text",
    },
    FlagSpec {
        name: "types_include",
        short: Some('t'),
        long: Some("type"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: true,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "only search files matching TYPE (repeatable), e.g. -t rust -t python",
    },
    FlagSpec {
        name: "types_exclude",
        short: Some('T'),
        long: Some("type-not"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "exclude files matching TYPE (repeatable), e.g. -T minified",
    },
    FlagSpec {
        name: "type_add",
        short: None,
        long: Some("type-add"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "add TYPE:ext,ext to the type table (repeatable), e.g. --type-add 'web:html,css,js'",
    },
    FlagSpec {
        name: "type_clear",
        short: None,
        long: Some("type-clear"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "clear every type from the type table before applying --type-add",
    },
    FlagSpec {
        name: "type_list",
        short: None,
        long: Some("type-list"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "print the registered type table and exit",
    },
    FlagSpec {
        name: "hidden",
        short: None,
        long: Some("hidden"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "search hidden files (the default; accepted for compatibility)",
    },
    FlagSpec {
        name: "no_hidden",
        short: None,
        long: Some("no-hidden"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "skip hidden files, the way ripgrep does by default",
    },
    FlagSpec {
        name: "no_ignore",
        short: None,
        long: Some("no-ignore"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "don't respect ignore files",
    },
    FlagSpec {
        name: "follow",
        short: Some('L'),
        long: Some("follow"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "follow symbolic links",
    },
    FlagSpec {
        name: "text",
        short: Some('a'),
        long: Some("text"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "search binary files as if they were text",
    },
    FlagSpec {
        name: "max_depth",
        short: None,
        long: Some("max-depth"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "maximum directory depth",
    },
    FlagSpec {
        name: "max_filesize",
        short: Some('M'),
        long: Some("max-filesize"),
        takes_value: Some(true),
        optional_value: None,
        default: Some("1G"),
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "skip files larger than this (e.g. 100M)",
    },
    FlagSpec {
        name: "no_filename",
        short: Some('I'),
        long: Some("no-filename"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "don't print filenames",
    },
    FlagSpec {
        name: "heading",
        short: None,
        long: Some("heading"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "print the file path above matches, not before every line",
    },
    FlagSpec {
        name: "no_heading",
        short: None,
        long: Some("no-heading"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "print the file path before every match line (default when stdout is not a TTY)",
    },
    FlagSpec {
        name: "line_number",
        short: Some('n'),
        long: Some("line-number"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "show line numbers (default: on only when stdout is a terminal, as in rg)",
    },
    FlagSpec {
        name: "no_line_number",
        short: Some('N'),
        long: Some("no-line-number"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "hide line numbers (wins over --line-number; rg instead lets the last of the two win)",
    },
    FlagSpec {
        name: "column",
        short: None,
        long: Some("column"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "print the 1-based byte column of each match (editor integration: {path}:{line}:{col}:{text})",
    },
    FlagSpec {
        name: "vimgrep",
        short: None,
        long: Some("vimgrep"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &[],
        help: "emacs/vim friendly output: {path}:{line}:{col}:{text}; implies --column",
    },
    FlagSpec {
        name: "encoding",
        short: Some('E'),
        long: Some("encoding"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Search & Matching"),
        possible_values: &["utf-8", "utf-16le", "utf-16be"],
        help: "decode input as the named encoding (utf-8, utf-16le, utf-16be)",
    },
    FlagSpec {
        name: "color",
        short: None,
        long: Some("color"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Output & Context"),
        possible_values: &["auto", "always", "ansi", "never"],
        help: "ANSI colour the output: auto (default), always, ansi, never",
    },
    FlagSpec {
        name: "max_adapter_depth",
        short: None,
        long: Some("max-adapter-depth"),
        takes_value: Some(true),
        optional_value: None,
        default: Some("4"),
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "maximum archive nesting depth for adapters",
    },
    FlagSpec {
        name: "no_adapters",
        short: None,
        long: Some("no-adapters"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "disable all built-in file format adapters and search raw file bytes only",
    },
    FlagSpec {
        name: "adapter",
        short: None,
        long: Some("adapter"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "only enable named adapter(s), comma-separated or repeatable (e.g. --adapter pdf,office)",
    },
    FlagSpec {
        name: "filter",
        short: None,
        long: Some("filter"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Files & Filtering"),
        possible_values: &[],
        help: "keep only the files whose facts satisfy the expression: 'mime:pdf AND author:\"Jane\"', 'NOT ext:zip', 'archive.entry:>3'. The facts are the path, the extension, the format, the MIME type, the language, and what the adapters report.",
    },
    FlagSpec {
        name: "cache",
        short: None,
        long: Some("cache"),
        takes_value: None,
        optional_value: Some(""),
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "memo of adapter output, keyed by path+mtime+adapter version+config; bare uses $RGX_CACHE_DIR or ~/.rgx/cache, --cache=DIR names another. Off by default.",
    },
    FlagSpec {
        name: "cache_clear",
        short: None,
        long: Some("cache-clear"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "delete the extraction cache and exit",
    },
    FlagSpec {
        name: "cache_prune",
        short: None,
        long: Some("cache-prune"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "drop extraction-cache entries older than --cache-max-age, then the oldest until the cache fits its size budget, and exit",
    },
    FlagSpec {
        name: "cache_max_age",
        short: None,
        long: Some("cache-max-age"),
        takes_value: Some(true),
        optional_value: None,
        default: Some("30"),
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "age in days at which --cache-prune drops an entry",
    },
    FlagSpec {
        name: "pick",
        short: None,
        long: Some("pick"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "send the results to fzf and print the selection (exit 0 picked, 1 nothing or dismissed, 2 no fzf)",
    },
    FlagSpec {
        name: "fzf_binary",
        short: None,
        long: Some("fzf-binary"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "picker binary for --pick (default: the first of fzf, fz found on PATH)",
    },
    FlagSpec {
        name: "fzf_args",
        short: None,
        long: Some("fzf-arg"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "one argument passed through to the picker (repeatable), e.g. --fzf-arg=--multi",
    },
    FlagSpec {
        name: "formats",
        short: None,
        long: Some("formats"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "list built-in readable file formats by category and exit",
    },
    FlagSpec {
        name: "inspect",
        short: None,
        long: Some("inspect"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "inspect one file: show claimed adapter, filterable facts, and a text preview",
    },
    FlagSpec {
        name: "outline",
        short: None,
        long: Some("outline"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "print a structural table of contents (headings, sheets, pages, tables, code declarations) for FILE and exit",
    },
    FlagSpec {
        name: "extract",
        short: None,
        long: Some("extract"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: true,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "extract and print the searchable text of FILE using built-in adapters and exit",
    },
    FlagSpec {
        name: "doctor",
        short: None,
        long: Some("doctor"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "print environment, CPU SIMD tier, active config, adapter count, and optional tool availability and exit",
    },
    FlagSpec {
        name: "completions",
        short: None,
        long: Some("completions"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Configuration & Protocols"),
        possible_values: &["bash", "zsh", "fish", "powershell"],
        help: "print a shell completion script for SHELL, generated from the flags above",
    },
    FlagSpec {
        name: "cpu_tier",
        short: None,
        long: Some("cpu-tier"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Discovery & Interactive"),
        possible_values: &[],
        help: "print the detected CPU build tier (portable, avx2, znver4) and exit",
    },
    FlagSpec {
        name: "engine",
        short: None,
        long: Some("engine"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[
            "auto",
            "tesla-venturi",
            "rgx",
            "tv",
            "venturi",
            "venturi-t1",
            "venturi-t2",
        ],
        help: "search engine: auto (2D detector), tesla-venturi (unified pack store + Venturi Tier 1/2 + SIMD), rgx (in-process SIMD baseline); legacy aliases: tv, venturi, venturi-t1, venturi-t2",
    },
    FlagSpec {
        name: "tesla_venturi",
        short: None,
        long: Some("tesla-venturi"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "use the unified tesla-venturi engine (supersedes --tv; automates pack store, Venturi Tier 1/2, and SIMD paths)",
    },
    FlagSpec {
        name: "json_path",
        short: None,
        long: Some("json-path"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: true,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "project only the named dot-path, RFC 6901 pointer, or RFC 9535 JSONPath from JSON/JSONC/NDJSON inputs (Venturi Tier 1)",
    },
    FlagSpec {
        name: "tv",
        short: None,
        long: Some("tv"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "legacy alias for pack-store mode (superseded by --tesla-venturi / --engine tesla-venturi)",
    },
    FlagSpec {
        name: "tv_store",
        short: None,
        long: Some("tv-store"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "directory for pack storage (contains manifest.tvm and .tvp files)",
    },
    FlagSpec {
        name: "tv_build",
        short: None,
        long: Some("tv-build"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "build or update pack store from target directory and exit",
    },
    FlagSpec {
        name: "tv_pre_extract",
        short: None,
        long: Some("tv-pre-extract"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "pre-extract adapter text during pack build for instant sub-millisecond queries",
    },
    FlagSpec {
        name: "index_build",
        short: None,
        long: Some("index-build"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "build a token index for the named directory and exit (writes .ugi into --index-store)",
    },
    FlagSpec {
        name: "index_dir",
        short: None,
        long: Some("index"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "load the token index from the named directory and use it to answer queries",
    },
    FlagSpec {
        name: "index_store",
        short: None,
        long: Some("index-store"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "where --index-build writes the .ugi file (default: <root>/.rgx-idx.ugi)",
    },
    FlagSpec {
        name: "facts_build",
        short: None,
        long: Some("facts-build"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "build a persistent index of the facts of every file under the named directory and exit",
    },
    FlagSpec {
        name: "facts_index",
        short: None,
        long: Some("facts-index"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "answer --filter from the persistent facts index in the named directory, without walking the corpus",
    },
    FlagSpec {
        name: "facts_export",
        short: None,
        long: Some("facts-export"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "write the facts index to the named file as JSON Lines, and exit",
    },
    FlagSpec {
        name: "facts_store",
        short: None,
        long: Some("facts-store"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "where --facts-build writes the index (default: <root>/.rgx-facts.jsonl)",
    },
    FlagSpec {
        name: "tv_verify",
        short: None,
        long: Some("tv-verify"),
        takes_value: Some(true),
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "measure the in-house engine on this pattern over the pack store, report which is faster, and exit",
    },
    FlagSpec {
        name: "explain_engine",
        short: None,
        long: Some("explain-engine"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "explain the automatic engine detector's decision and rationale on stderr",
    },
    FlagSpec {
        name: "stats",
        short: None,
        long: Some("stats"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "print the in-process stage decomposition of a pack-store query on stderr",
    },
    FlagSpec {
        name: "tv_assume_fresh",
        short: None,
        long: Some("tv-assume-fresh"),
        takes_value: None,
        optional_value: None,
        default: None,
        multiple: false,
        short_help: false,
        positional: false,
        group: Some("Caching & Indexes (optional)"),
        possible_values: &[],
        help: "answer wholly from the pack store: skip the per-record freshness walk, on the caller's word that the corpus has not moved",
    },
];

pub(crate) fn app() -> App {
    let mut a = App::new("rgx")
        .version(version_string())
        .short_about(
            "Search inside PDFs, Office docs, archives, databases, e-mail, and code.\n\
             Drop-in replacement for ripgrep: just run `rgx PATTERN [PATHS...]`.",
        )
        .examples(
            "rgx \"invoice total\" ~/Documents        # inside PDFs and Office docs\n\
             rgx \"password\" backup.zip .env.bak     # inside archives\n\
             rgx \"contract\" --filter 'mime:pdf'     # combine text + file metadata\n\
             rgx \"fn main\" -t rust -C 2 .           # code search, same flags as rg\n\
             rgx --inspect report.pdf               # see adapter, facts, and preview",
        )
        .short_footer(
            "Tip: Most searches need no index or cache. For repeated searches over large\n\
             PDF/Office folders, add --cache. Run 'rgx --help' for all options, or\n\
             'rgx --formats' for supported file types.",
        )
        .about(
            "Search inside everything. Ripgrep-compatible search with native in-process\n  \
             adapters for PDF, Office, archives, 3D models, ML model files,\n  \
             databases, e-mail, and more. A few external tools (soffice, tesseract,\n  \
             ...) are used when present on PATH.\n  \
             Defaults are read from `.rgxrc` before argv is parsed: $RGX_CONFIG_PATH,\n  \
             then ./.rgxrc, then ~/.rgxrc, then ~/.config/rgx/rgxrc. Each line is\n  \
             prepended to argv, so CLI flags win over the file, and --no-config leaves\n  \
             the file out altogether.",
        );
    for spec in FLAGS {
        a = a.arg(build_arg(spec));
    }
    a
}

/// A value the grammar accepted but that is not a number.
///
/// The parser deals in text; seven fields are numbers. Saying which one
/// went wrong beats a generic "invalid digit found in string" from deep
/// inside a conversion. The message spells the flag the way the user
/// typed it — `--max-count`, not the grammar's `max_count`.
pub(crate) fn number(name: &str, raw: &str) -> Result<usize> {
    let flag = name.replace('_', "-");
    raw.parse::<usize>()
        .map_err(|_| rgx_core::anyhow!("invalid value '{raw}' for '--{flag}': expected a number"))
}

impl Args {
    /// Reads a boolean flag.
    pub(crate) fn flag(m: &ArgMatches, name: &str) -> bool {
        m.is_present(name)
    }

    /// Reads a text option.
    pub(crate) fn text(m: &ArgMatches, name: &str) -> Option<String> {
        m.value_of(name).map(str::to_string)
    }

    /// Reads a numeric option, if given.
    pub(crate) fn opt_num(m: &ArgMatches, name: &str) -> Result<Option<usize>> {
        match m.value_of(name) {
            Some(raw) => Ok(Some(number(name, raw)?)),
            None => Ok(None),
        }
    }

    /// Reads a numeric option that has a default in the grammar.
    pub(crate) fn num(m: &ArgMatches, name: &str) -> Result<usize> {
        Ok(Self::opt_num(m, name)?.unwrap_or(0))
    }

    /// A thread count, where the user may also say they do not care.
    ///
    /// `auto` (and `all`) is `None`, which is also what no flag at all gives:
    /// "use everything available" is the default, and being able to type it
    /// means a script can say so instead of inheriting it. An explicit 0 is
    /// the same word as ripgrep's, where it means "ask the OS".
    pub(crate) fn opt_num_or_auto(m: &ArgMatches, name: &str) -> Result<Option<usize>> {
        match m.value_of(name) {
            None => Ok(None),
            Some(raw) if raw.eq_ignore_ascii_case("auto") || raw.eq_ignore_ascii_case("all") => {
                Ok(None)
            }
            Some("0") => Ok(None),
            Some(raw) => Ok(Some(number(name, raw)?)),
        }
    }

    /// Reads a repeatable option.
    pub(crate) fn list(m: &ArgMatches, name: &str) -> Vec<String> {
        m.values_of(name)
            .map(<[String]>::to_vec)
            .unwrap_or_default()
    }

    /// Reads the type selections in the order the command line gave them.
    ///
    /// `-t` and `-T` are read together because their order is the
    /// rule: the last one that matches a file decides, so `-t js -T
    /// minified` and `-T minified -t js` are different queries.
    pub(crate) fn type_selections(m: &ArgMatches) -> Vec<walk::TypeSel> {
        m.values_in_order(&["types_include", "types_exclude"])
            .into_iter()
            .map(|(name, value)| walk::TypeSel {
                name: value.to_string(),
                negate: name == "types_exclude",
            })
            .collect()
    }

    /// The pattern, and the paths spelled as bare tokens.
    ///
    /// With `-e`/`--regexp` present the pattern is on the flag and **every**
    /// bare token is a path — the rule ripgrep follows. The parser fills the
    /// first bare token into the `pattern` slot regardless, because the
    /// grammar is static, so that token is re-filed here: reading it as a
    /// second pattern is how `rgx -e x /some/dir` searched `.` instead of
    /// `/some/dir`.
    ///
    /// Without `-e`, the first bare token is the pattern and the rest are
    /// paths, which is what the parser already did.
    ///
    /// Several `-e` values are one alternation of non-capturing groups, so
    /// `rgx -e hello -e world` and `rgx 'hello|world'` ask the same question.
    pub(crate) fn pattern_and_paths(
        m: &ArgMatches,
        allow_stdin: bool,
    ) -> Result<ParsedPatternArgs> {
        let mut bare = Self::text(m, "pattern");
        let mut paths = Self::list(m, "paths");
        let mut flags = Self::list(m, "regexp");
        let pat_files = Self::list(m, "file");
        let has_flag_patterns = !flags.is_empty() || !pat_files.is_empty();
        for fpath in &pat_files {
            let content = if fpath == "-" {
                if !allow_stdin {
                    rgx_core::bail!(
                        "'-f -' is unavailable in --serve mode (the query stream owns stdin)"
                    );
                }
                std::io::read_to_string(std::io::stdin())
                    .map_err(|e| rgx_core::anyhow!("-f -: failed to read stdin: {e}"))?
            } else {
                std::fs::read_to_string(fpath).map_err(|e| {
                    rgx_core::anyhow!("-f '{fpath}': failed to read pattern file: {e}")
                })?
            };
            for line in content.lines() {
                flags.push(line.to_string());
            }
        }
        if !has_flag_patterns {
            return Ok(ParsedPatternArgs {
                pattern: bare,
                patterns: Vec::new(),
                paths,
                empty_pattern_file: false,
            });
        }
        if let Some(first) = bare.take() {
            paths.insert(0, first);
        }
        if flags.is_empty() {
            return Ok(ParsedPatternArgs {
                pattern: None,
                patterns: Vec::new(),
                paths,
                empty_pattern_file: true,
            });
        }
        let pattern = match flags.len() {
            1 => flags.first().cloned(),
            _ => Some(
                flags
                    .iter()
                    .map(|p| std::format!("(?:{p})"))
                    .collect::<Vec<_>>()
                    .join("|"),
            ),
        };
        Ok(ParsedPatternArgs {
            pattern,
            patterns: flags,
            paths,
            empty_pattern_file: false,
        })
    }

    pub(crate) fn from_matches_with(m: &ArgMatches, allow_stdin: bool) -> Result<Self> {
        let ParsedPatternArgs {
            pattern,
            patterns,
            paths,
            empty_pattern_file,
        } = Self::pattern_and_paths(m, allow_stdin)?;
        let unrestricted = m.count("unrestricted");
        let glob_specs: Vec<(String, bool)> = m
            .values_in_order(&["glob", "iglob"])
            .into_iter()
            .map(|(name, val)| (val.to_string(), name == "iglob"))
            .collect();
        let adapters: Vec<String> = Self::list(m, "adapter")
            .into_iter()
            .flat_map(|spec| {
                spec.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut after_context = Self::num(m, "after_context")?;
        let mut before_context = Self::num(m, "before_context")?;
        let mut seen_context = None;
        for (name, val) in m.values_in_order(&["context", "before_context", "after_context"]) {
            let n = number(name, val)?;
            match name {
                "context" => {
                    seen_context = Some(n);
                    before_context = n;
                    after_context = n;
                }
                "before_context" => before_context = n,
                "after_context" => after_context = n,
                _ => {}
            }
        }
        Ok(Self {
            pattern,
            patterns,
            empty_pattern_file,
            paths,
            ignore_case: Self::flag(m, "ignore_case"),
            smart_case: Self::flag(m, "smart_case"),
            fixed_strings: Self::flag(m, "fixed_strings"),
            word_regexp: Self::flag(m, "word_regexp"),
            invert_match: Self::flag(m, "invert_match"),
            multiline: Self::flag(m, "multiline"),
            multiline_dotall: Self::flag(m, "multiline_dotall"),
            max_count: Self::opt_num(m, "max_count")?,
            threads: Self::opt_num_or_auto(m, "threads")?,
            only_matching: Self::flag(m, "only_matching"),
            replace: Self::text(m, "replace"),
            files_with_matches: Self::flag(m, "files_with_matches"),
            files_without_match: Self::flag(m, "files_without_match"),
            list_files: Self::flag(m, "list_files"),
            count: Self::flag(m, "count"),
            // `--sort path` and `--sortr path` collide on the buffer
            // shape; `--sortr` wins if both are present, matching rg.
            // Anything other than `path` is recorded but not yet
            // honoured — the surface stays open for future keys.
            sort: {
                let s = Self::text(m, "sort");
                let r = Self::text(m, "sortr");
                r.or(s)
            },
            sort_reversed: Self::flag(m, "sortr"),
            quiet: Self::flag(m, "quiet"),
            json: Self::flag(m, "json"),
            serve: Self::flag(m, "serve"),
            mcp: Self::flag(m, "mcp"),
            mcp_root: Self::list(m, "mcp_root"),
            mcp_allow_any_path: Self::flag(m, "mcp_allow_any_path"),
            mcp_config: Self::text(m, "mcp_config"),
            null_data: Self::flag(m, "null"),
            after_context,
            before_context,
            context: seen_context,
            chunk: Self::opt_num(m, "chunk")?,
            max_tokens: Self::opt_num(m, "max_tokens")?,
            max_columns: Self::opt_num(m, "max_columns")?,
            glob: Self::list(m, "glob"),
            iglob: Self::list(m, "iglob"),
            glob_specs,
            no_hidden: Self::flag(m, "no_hidden") && unrestricted < 2,
            no_ignore: Self::flag(m, "no_ignore") || unrestricted >= 1,
            follow: Self::flag(m, "follow"),
            text: Self::flag(m, "text") || unrestricted >= 3,
            max_depth: Self::opt_num(m, "max_depth")?,
            max_filesize: Self::text(m, "max_filesize").unwrap_or_else(|| "1G".to_string()),
            no_filename: Self::flag(m, "no_filename"),
            line_number: Self::flag(m, "line_number"),
            no_line_number: Self::flag(m, "no_line_number"),
            // `--heading` and `--no-heading` are mutually exclusive;
            // the default is resolved later against the stdout TTY
            // state, so we record `Some(true)` / `Some(false)` only when
            // the user expressed a preference.
            heading: m
                .values_in_order(&["heading", "no_heading"])
                .last()
                .map(|(name, _)| *name == "heading"),
            // `--vimgrep` is a shape alias for `--column`: the output
            // format is the same and the consumer (editors) is the same.
            // OR-ing the two is the same OR rg does.
            column: Self::flag(m, "column") || Self::flag(m, "vimgrep"),
            encoding: Self::text(m, "encoding"),
            // `--color` accepts auto/always/ansi/never. Anything not
            // listed is recorded verbatim so a typo at least surfaces
            // later instead of being silently re-mapped.
            color: Self::text(m, "color"),
            max_adapter_depth: Self::num(m, "max_adapter_depth")?,
            no_adapters: Self::flag(m, "no_adapters"),
            adapters,
            filter: Self::text(m, "filter"),
            cache: Self::text(m, "cache"),
            cache_clear: Self::flag(m, "cache_clear"),
            cache_prune: Self::flag(m, "cache_prune"),
            cache_max_age: Self::num(m, "cache_max_age")?,
            pick: Self::flag(m, "pick"),
            fzf_binary: Self::text(m, "fzf_binary"),
            fzf_args: Self::list(m, "fzf_args"),
            completions: Self::text(m, "completions"),
            cpu_tier: Self::flag(m, "cpu_tier"),
            formats: Self::flag(m, "formats"),
            inspect: Self::text(m, "inspect"),
            outline: Self::text(m, "outline"),
            extract: Self::text(m, "extract"),
            doctor: Self::flag(m, "doctor"),
            engine: Self::text(m, "engine"),
            tesla_venturi: Self::flag(m, "tesla_venturi"),
            json_path: Self::list(m, "json_path"),
            tv: Self::flag(m, "tv"),
            tv_store: Self::text(m, "tv_store"),
            tv_build: Self::flag(m, "tv_build"),
            tv_pre_extract: Self::flag(m, "tv_pre_extract"),
            index_build: Self::text(m, "index_build"),
            index_dir: Self::text(m, "index_dir"),
            index_store: Self::text(m, "index_store"),
            facts_build: Self::text(m, "facts_build"),
            facts_index: Self::text(m, "facts_index"),
            facts_export: Self::text(m, "facts_export"),
            facts_store: Self::text(m, "facts_store"),
            tv_verify: Self::text(m, "tv_verify"),
            explain_engine: Self::flag(m, "explain_engine"),
            stats: Self::flag(m, "stats"),
            tv_assume_fresh: Self::flag(m, "tv_assume_fresh"),
            types: Self::type_selections(m),
            type_add: Self::list(m, "type_add"),
            type_clear: Self::flag(m, "type_clear"),
            type_list: Self::flag(m, "type_list"),
        })
    }

    /// Parses `argv`, handling `--help` and `--version` the way a CLI
    /// should: printed to stdout, exit 0, rather than an error the user
    /// has to read on stderr.
    pub(crate) fn parse_from<I, T>(argv: I) -> Result<Self>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let argv: Vec<String> = argv.into_iter().map(|s| s.as_ref().to_string()).collect();
        match app().parse_from(argv.iter().map(String::as_str)) {
            Ok(m) => Self::from_matches_with(&m, true),
            Err(e) => match e.kind {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    println!("{}", e.message);
                    std::process::exit(0);
                }
                _ => Err(rgx_core::anyhow!("{}", e.message)),
            },
        }
    }

    /// Parses `argv` and reports failures as text, for the --serve path
    /// where the error belongs in a JSON frame rather than on stderr.
    pub(crate) fn try_parse_from<I, T>(argv: I) -> std::result::Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let argv: Vec<String> = argv.into_iter().map(|s| s.as_ref().to_string()).collect();
        match app().parse_from(argv.iter().map(String::as_str)) {
            Ok(m) => Self::from_matches_with(&m, false).map_err(|e| e.to_string()),
            // A query asking for --help gets the help text as its answer
            // rather than a parse failure: it is a well-formed question.
            Err(e) if matches!(e.kind, ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
                Err(e.message)
            }
            Err(e) => Err(e.message),
        }
    }

    pub(crate) fn parse() -> Self {
        // `--no-config` is answered BEFORE the config is read: a flag that
        // says "do not read the file" cannot be read out of the file it
        // excludes. It is also how a caller that must see exactly the argv
        // it built runs rgx — DeepSeek Harness prefixes it to every search
        // so a host `.rgxrc` cannot change the answer.
        let argv: Vec<String> = std::env::args().collect();
        let argv = if argv.iter().any(|arg| arg == "--no-config") {
            argv
        } else {
            // Prepend any `.rgxrc` tokens so CLI args still win at parse
            // time: the parser sees the config flags first and the user's
            // flags second, and a flag repeated twice is honoured as the
            // latest one.
            rc::merge_into(argv)
        };
        match Self::parse_from(argv) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("error: {e}");
                eprintln!();
                eprintln!("For more information, try '--help'.");
                std::process::exit(2);
            }
        }
    }

    pub(crate) fn before(&self) -> usize {
        self.before_context
    }
    pub(crate) fn after(&self) -> usize {
        self.after_context
    }
}

pub(crate) fn parse_size(s: &str) -> Result<u64> {
    let trimmed = s.trim();
    let (num, mult) = trimmed.split_at(
        trimmed
            .find(|c: char| c.is_ascii_alphabetic())
            .unwrap_or(trimmed.len()),
    );
    // The number side fails on anything non-numeric, and the raw parse error
    // is not what a user of `-M huge` needs to read: "cannot parse float
    // from empty string" describes the split, not the input.
    let n: f64 = match num.trim().parse::<f64>() {
        Ok(n) if n.is_finite() && n >= 0.0 => n,
        _ => {
            rgx_core::bail!("invalid size {s:?}: expected a byte count like 512, 100K, 20M or 1G")
        }
    };
    let m = match mult.trim().to_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        other => {
            rgx_core::bail!("unknown size suffix {other} in {s:?}: expected k, m or g")
        }
    };
    let total = n * m;
    if !total.is_finite() || total >= u64::MAX as f64 {
        rgx_core::bail!("size {s:?} exceeds maximum representable byte count")
    }
    Ok(total as u64)
}

/// The structured filter `--filter` asked for, parsed.
///
/// A filter that does not parse is the user's mistake and the message says
/// what was expected: a filter that silently matched nothing would look
/// like a corpus with nothing in it.
pub(crate) fn filter_of(args: &Args) -> Result<Option<rgx_core::filter::Filter>> {
    let Some(text) = args.filter.as_deref() else {
        return Ok(None);
    };
    match rgx_core::filter::Filter::parse(text) {
        Ok(f) => Ok(Some(f)),
        Err(e) => rgx_core::bail!("invalid --filter {text:?}: {e}"),
    }
}

/// `--files` and `--tv-build` positional fixup: in those modes every positional is a path,
/// e.g. "rgx --files src" or "rgx --tv-build src" would otherwise bind "src" to the
/// optional pattern slot.
pub(crate) fn fixup_args(args: &mut Args) {
    if (args.list_files || args.tv_build)
        && let Some(p) = args.pattern.take()
    {
        args.paths.insert(0, p);
    }
    if args.max_tokens.is_some() && args.chunk.is_none() {
        args.chunk = Some(2048);
    }
}

/// The type table the user's flags describe: the defaults, then
/// `--type-clear`, then every `--type-add`.
///
/// One builder for the table the filter filters by AND the table a `-t`
/// name is checked against, so the two cannot be two different tables.
///
/// `--type-add` uses ripgrep-compatible `name:ext,ext` syntax (whitespace and
/// commas both delimit extensions; the leading name is required). A specifier
/// without a `:` is reported to stderr and dropped, the same way ripgrep handles
/// it — one bad entry should not fail the whole query.
pub(crate) fn type_table(args: &Args) -> type_db::TypeDb {
    let mut db = type_db::TypeDb::with_defaults();
    if args.type_clear {
        db.clear();
    }
    for spec in &args.type_add {
        let (name, exts) = match spec.split_once(':') {
            Some(pair) => pair,
            None => {
                eprintln!(
                    "rgx: warning: --type-add '{spec}' missing ':name:ext,ext' separator; ignoring"
                );
                continue;
            }
        };
        let name = name.trim();
        if name.is_empty() {
            eprintln!("rgx: warning: --type-add '{spec}' has empty type name; ignoring");
            continue;
        }
        let exts: Vec<&str> = exts
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|e| !e.is_empty())
            .collect();
        if exts.is_empty() {
            eprintln!("rgx: warning: --type-add '{spec}' has no extensions; ignoring");
            continue;
        }
        db.add(name, &exts);
    }
    db
}

/// Build the `TypeFilter` from the user's `-t`/`-T`/`--type-add`/`--type-clear`
/// flags. Returns `None` when no type filter was requested, so the walker
/// skips the per-entry check entirely.
pub(crate) fn build_type_filter(args: &Args) -> Option<walk::TypeFilter> {
    if args.types.is_empty() && args.type_add.is_empty() && !args.type_clear && !args.type_list {
        return None;
    }
    let db = type_table(args);
    if args.types.is_empty() && !args.type_list {
        // The user asked for --type-list (or only extended the table);
        // the walker is not told to filter on anything.
        return None;
    }
    Some(walk::TypeFilter::new(db, args.types.clone()))
}

/// The first `-t`/`-T` name the type table does not have.
///
/// rg refuses an unknown type (`rg: unrecognized file type: X`, exit 2), and
/// so must rgx: a filter that matches nothing is indistinguishable from a
/// search that found nothing, and the second is the wrong answer to give. The
/// user asked for `rust` and got silence, which reads as "there is no Rust
/// here" instead of "there is no type called `rust`".
///
/// The table is the one the flags describe — the defaults, then
/// `--type-clear`, then `--type-add` — so a type the user added on the same
/// command line is a type this accepts, and a type `--type-clear` wiped is a
/// type this refuses.
pub(crate) fn unknown_type_name(args: &Args) -> Option<String> {
    if args.types.is_empty() {
        return None;
    }
    let db = type_table(args);
    args.types
        .iter()
        .find(|sel| !db.has_type(&sel.name))
        .map(|sel| sel.name.clone())
}

/// The message both doors report an unknown type through: the terminal and
/// the `--serve` frame. Includes a "did you mean?" tip when a close type
/// exists in the active table.
pub(crate) fn unknown_type_error(args: &Args, name: &str) -> String {
    let db = type_table(args);
    let hint = cli::suggest_closest(name, db.type_names())
        .map(|s| format!(" (did you mean '{s}'?)"))
        .unwrap_or_default();
    format!("unrecognized file type: {name}{hint}")
}
