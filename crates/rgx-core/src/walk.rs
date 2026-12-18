// SPDX-License-Identifier: Apache-2.0

//! Filesystem traversal, `.gitignore`/`.ignore` rule evaluation, and override globs.
//!
//! Shared by `rgx`'s parallel work-stealing walker (`WalkParallel`) and the
//! sequential pack-store builder walker ([`WalkBuilder`] / [`Walk`]).

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::cell::OnceCell;
use std::eprintln;
use std::ffi::OsStr;
use std::fs::{FileType, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use crate::regex::{ByteRegex, Matcher};

/// Shared configuration needed by ignore/override rule evaluation.
#[doc(hidden)]
pub struct IgnoreCtx {
    pub hidden: bool,
    pub parents: bool,
    pub git_ignore: bool,
    pub git_exclude: bool,
    pub follow_links: bool,
    pub overrides: Arc<Override>,
    pub global: Arc<Globs>,
    pub cwd_norm: String,
}
// ---------------------------------------------------------------------------
// globs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Glob {
    only_dir: bool,
    whitelist: bool,
    absolute: bool,
    case_insensitive: bool,
}

/// A glob whose shape admits a byte comparison instead of a regex
/// run: `*.ext`, `pre*`, or bare `exact` — shapes whose literal part is
/// the basename's. `src/**`, `[abc]*`, `*.[ch]`, `a?b` keep the
/// regex — a shape test that is right 99% of the time is one that
/// lies once.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastShape {
    /// `*.ext` — the name ends with these bytes.
    Suffix,
    /// `pre*` — the name starts with these bytes.
    Prefix,
    /// `name` — exact basename equality.
    Exact,
}

/// The basename of a path as the OS spells it: after the last `/` or `\`.
/// No allocation, which is the entire point of this type existing.
fn basename_of(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/' || b == b'\\') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

enum CompiledGlob {
    Fast { shape: FastShape, bytes: Box<[u8]> },
    Regex(Box<ByteRegex>),
}

impl CompiledGlob {
    #[inline]
    fn matches(&self, cand: &[u8]) -> bool {
        match self {
            Self::Fast { shape, bytes } => {
                let name = basename_of(cand);
                match shape {
                    FastShape::Suffix => name.ends_with(bytes),
                    FastShape::Prefix => name.starts_with(bytes),
                    FastShape::Exact => name == &**bytes,
                }
            }
            Self::Regex(re) => re.is_match_at(cand, 0),
        }
    }
}

/// The globs of one ignore file, in the order they were written: the last
/// one that matches decides.
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct Globs {
    all: Vec<Glob>,
    files: Option<std::sync::Arc<Vec<(CompiledGlob, u32)>>>,
    dirs: Option<std::sync::Arc<Vec<(CompiledGlob, u32)>>>,
    /// True when EVERY file glob is a `*.ext`, `pre*`, or exact basename,
    /// enabling the zero-conversion basename fast path on Windows.
    all_fast_files: bool,
}

impl Globs {
    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    fn matched(&self, cand: &[u8], is_dir: bool) -> Match {
        let mut best: i64 = -1;
        let mut white = false;
        if let Some(set) = &self.files
            && let Some(idx) = last_matching_compiled(set, cand)
        {
            best = idx as i64;
            white = self.all[idx as usize].whitelist;
        }
        if is_dir
            && let Some(set) = &self.dirs
            && let Some(idx) = last_matching_compiled(set, cand)
            && (idx as i64) > best
        {
            best = idx as i64;
            white = self.all[idx as usize].whitelist;
        }
        match best {
            -1 => Match::None,
            _ if white => Match::Whitelist,
            _ => Match::Ignore,
        }
    }
}

#[derive(Default)]
struct GlobSetBuilder {
    pats: Vec<String>,
    globs: Vec<Glob>,
    lines: Vec<String>,
    unclosed: bool,
}

/// A glob that could not be compiled.
#[derive(Debug)]
pub struct GlobError {
    glob: String,
    msg: &'static str,
}

impl std::fmt::Display for GlobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid glob `{}`: {}", self.glob, self.msg)
    }
}

impl std::error::Error for GlobError {}

impl GlobSetBuilder {
    fn build(&self) -> Globs {
        self.try_build().expect("glob compiled")
    }

    #[cfg(test)]
    fn build_regex_only(&self) -> Result<Globs, GlobError> {
        let mut files: Vec<(CompiledGlob, u32)> = Vec::new();
        let mut dirs: Vec<(CompiledGlob, u32)> = Vec::new();
        for (i, ((pat, line), g)) in self
            .pats
            .iter()
            .zip(&self.lines)
            .zip(&self.globs)
            .enumerate()
        {
            let re = ByteRegex::new_flags(pat.as_bytes(), g.case_insensitive).map_err(|_| {
                GlobError {
                    glob: line.clone(),
                    msg: "uncompilable",
                }
            })?;
            if g.only_dir {
                dirs.push((CompiledGlob::Regex(Box::new(re)), i as u32));
            } else {
                files.push((CompiledGlob::Regex(Box::new(re)), i as u32));
            }
        }
        Ok(Globs {
            all: self.globs.clone(),
            all_fast_files: false,
            files: (!files.is_empty()).then(|| Arc::new(files)),
            dirs: (!dirs.is_empty()).then(|| Arc::new(dirs)),
        })
    }

    fn try_build(&self) -> Result<Globs, GlobError> {
        let mut files: Vec<(CompiledGlob, u32)> = Vec::new();
        let mut dirs: Vec<(CompiledGlob, u32)> = Vec::new();
        let mut all_fast_files = true;
        for (i, ((pat, line), g)) in self
            .pats
            .iter()
            .zip(&self.lines)
            .zip(&self.globs)
            .enumerate()
        {
            let fast = if !g.case_insensitive && !g.absolute {
                fast_shape(line)
            } else {
                None
            };
            let compiled = if let Some((shape, bytes)) = fast {
                CompiledGlob::Fast {
                    shape,
                    bytes: bytes.into_bytes().into_boxed_slice(),
                }
            } else {
                if !g.only_dir {
                    all_fast_files = false;
                }
                let re =
                    ByteRegex::new_flags(pat.as_bytes(), g.case_insensitive).map_err(|_| {
                        GlobError {
                            glob: line.clone(),
                            msg: "uncompilable",
                        }
                    })?;
                CompiledGlob::Regex(Box::new(re))
            };
            if g.only_dir {
                dirs.push((compiled, i as u32));
            } else {
                files.push((compiled, i as u32));
            }
        }
        Ok(Globs {
            all: self.globs.clone(),
            all_fast_files: !files.is_empty() && all_fast_files,
            files: (!files.is_empty()).then(|| Arc::new(files)),
            dirs: (!dirs.is_empty()).then(|| Arc::new(dirs)),
        })
    }

    /// One line of a gitignore-style file. A line that will not compile is
    /// dropped, the way a broken glob never took effect.
    fn add_line(&mut self, line: &str) -> Result<(), GlobError> {
        self.add_line_ci(line, false)
    }

    fn add_line_ci(&mut self, mut line: &str, case_insensitive: bool) -> Result<(), GlobError> {
        if line.starts_with('#') {
            return Ok(());
        }
        if !line.ends_with("\\ ") {
            line = line.trim_end();
        }
        if line.is_empty() {
            return Ok(());
        }
        let mut whitelist = false;
        let mut absolute = false;
        if line.starts_with("\\!") || line.starts_with("\\#") {
            line = &line[1..];
            absolute = line.starts_with('/');
        } else {
            if let Some(rest) = line.strip_prefix('!') {
                whitelist = true;
                line = rest;
            }
            if let Some(rest) = line.strip_prefix('/') {
                line = rest;
                absolute = true;
            }
        }
        let mut only_dir = false;
        if line.ends_with('/') {
            only_dir = true;
            line = &line[..line.len() - 1];
            if line.ends_with('\\') {
                line = &line[..line.len() - 1];
            }
        }
        let mut actual = line.to_string();
        // A pattern with no separator matches at any depth; one
        // with a separator is anchored to the directory holding the
        // ignore file.
        if !absolute && !line.contains('/') && !is_doublestar(&actual) {
            actual = format!("**/{actual}");
        }
        // `foo/**` is everything inside foo, not foo itself.
        if actual.ends_with("/**") {
            actual = format!("{actual}/*");
        }
        let re = glob_regex(&actual, self.unclosed).ok_or_else(|| GlobError {
            glob: line.to_string(),
            msg: "unclosed character class",
        })?;
        self.pats.push(re);
        self.globs.push(Glob {
            only_dir,
            whitelist,
            absolute,
            case_insensitive,
        });
        self.lines.push(line.to_string());
        Ok(())
    }
}

fn is_glob_literal(s: &str) -> bool {
    !s.is_empty()
        && !s
            .bytes()
            .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'/' | b'\\'))
}

/// The two shapes that admit a byte comparison, or `None` for
/// anything else. A glob is a suffix or prefix shape only if its
/// literal part is the basename's; everything else keeps the regex.
///
/// The leading `**/` that `add_line` prepends to a pattern with no
/// separator is stripped first: a glob of that shape IS a basename
/// shape, and leaving it in made `!~$*` — the office-lock filter,
/// which is in every query — read as an unclassifiable pattern and
/// disabled the fast path for the user's own `-g` alongside it. One
/// glob that looks complicated must not cost every other glob its
/// fast path.
fn fast_shape(pat: &str) -> Option<(FastShape, String)> {
    let pat = pat.strip_prefix("**/").unwrap_or(pat);
    if let Some(rest) = pat.strip_prefix("*.") {
        if is_glob_literal(rest) {
            return Some((FastShape::Suffix, pat[1..].to_string()));
        }
        return None;
    }
    if let Some(pre) = pat.strip_suffix('*') {
        if is_glob_literal(pre) {
            return Some((FastShape::Prefix, pre.to_string()));
        }
        return None;
    }
    if is_glob_literal(pat) {
        return Some((FastShape::Exact, pat.to_string()));
    }
    None
}

/// The last pattern in the compiled set that matches, returning its original
/// glob index. Backwards on purpose: an ignore file's last matching line wins.
fn last_matching_compiled(set: &[(CompiledGlob, u32)], cand: &[u8]) -> Option<u32> {
    set.iter()
        .rev()
        .find_map(|(g, idx)| g.matches(cand).then_some(*idx))
}

fn is_doublestar(s: &str) -> bool {
    s.starts_with("**/") || s == "**"
}

// ---------------------------------------------------------------------------
// glob -> regex
// ---------------------------------------------------------------------------

enum Tok {
    Lit(char),
    Any,
    Star,
    RecPre,
    RecSuf,
    RecZero,
    Class {
        neg: bool,
        ranges: Vec<(char, char)>,
    },
    Alt(Vec<Vec<Tok>>),
}

fn glob_regex(pat: &str, unclosed: bool) -> Option<String> {
    let toks = tokenize(pat, unclosed)?;
    let mut re = String::from("(?-u)^");
    emit(&toks, &mut re);
    re.push('$');
    Some(re)
}

fn emit(toks: &[Tok], re: &mut String) {
    for t in toks {
        match t {
            Tok::Lit(c) => esc(*c, re),
            Tok::Any => re.push_str("[^/]"),
            Tok::Star => re.push_str("[^/]*"),
            Tok::RecPre => re.push_str("(?:/?|.*/)"),
            Tok::RecSuf => re.push_str("/.*"),
            Tok::RecZero => re.push_str("(?:/|/.*/)"),
            Tok::Class { neg, ranges } => {
                re.push('[');
                if *neg {
                    re.push('^');
                }
                for (a, b) in ranges {
                    esc(*a, re);
                    if a != b {
                        re.push('-');
                        esc(*b, re);
                    }
                }
                re.push(']');
            }
            Tok::Alt(parts) => {
                if !parts.is_empty() {
                    re.push_str("(?:");
                    for (i, p) in parts.iter().enumerate() {
                        if i > 0 {
                            re.push('|');
                        }
                        emit(p, re);
                    }
                    re.push(')');
                }
            }
        }
    }
}

/// Bytes, not characters: candidates are byte strings and the
/// pattern is matched with unicode mode off, so anything non-
/// alphanumeric goes out as an explicit byte escape.
fn esc(c: char, re: &mut String) {
    let mut buf = [0u8; 4];
    for b in c.encode_utf8(&mut buf).as_bytes() {
        if b.is_ascii_alphanumeric() {
            re.push(*b as char);
        } else {
            re.push_str(&format!("\\x{b:02x}"));
        }
    }
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    prev: Option<char>,
    cur: Option<char>,
    branches: Vec<Vec<Tok>>,
    stack: Vec<usize>,
    unclosed: bool,
    unclosed_seen: bool,
}

fn is_sep(c: char) -> bool {
    std::path::is_separator(c)
}

fn tokenize(pat: &str, unclosed: bool) -> Option<Vec<Tok>> {
    let mut p = Parser {
        chars: pat.chars().collect(),
        pos: 0,
        prev: None,
        cur: None,
        branches: vec![vec![]],
        stack: vec![],
        unclosed,
        unclosed_seen: false,
    };
    while let Some(c) = p.bump() {
        match c {
            '?' => p.push(Tok::Any)?,
            '*' => p.star()?,
            '[' if !p.unclosed_seen => p.class()?,
            '{' => {
                p.stack.push(p.branches.len());
                p.branches.push(vec![]);
            }
            '}' => {
                let start = p.stack.pop()?;
                let alts: Vec<Vec<Tok>> = p.branches.drain(start..).collect();
                p.push(Tok::Alt(alts))?;
            }
            ',' if !p.stack.is_empty() => p.branches.push(vec![]),
            ',' => p.push(Tok::Lit(','))?,
            '\\' => {
                let c = p.bump()?;
                p.push(Tok::Lit(c))?
            }
            c => p.push(Tok::Lit(c))?,
        }
    }
    if !p.stack.is_empty() {
        return None;
    }
    p.branches.pop()
}

impl Parser {
    fn bump(&mut self) -> Option<char> {
        self.prev = self.cur;
        self.cur = self.chars.get(self.pos).copied();
        if self.cur.is_some() {
            self.pos += 1;
        }
        self.cur
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn push(&mut self, t: Tok) -> Option<()> {
        self.branches.last_mut()?.push(t);
        Some(())
    }

    fn pop(&mut self) -> Option<Tok> {
        self.branches.last_mut()?.pop()
    }

    fn star(&mut self) -> Option<()> {
        let prev = self.prev;
        if self.peek() != Some('*') {
            return self.push(Tok::Star);
        }
        self.bump();
        if self.branches.last().is_none_or(|b| b.is_empty()) {
            if !self.peek().is_none_or(is_sep) {
                self.push(Tok::Star)?;
                return self.push(Tok::Star);
            }
            self.push(Tok::RecPre)?;
            self.bump();
            return Some(());
        }
        if !prev.is_some_and(is_sep)
            && (self.branches.len() <= 1 || (prev != Some(',') && prev != Some('{')))
        {
            self.push(Tok::Star)?;
            return self.push(Tok::Star);
        }
        let suffix = match self.peek() {
            None => {
                self.bump();
                true
            }
            Some(',') | Some('}') if self.branches.len() >= 2 => true,
            Some(c) if is_sep(c) => {
                self.bump();
                false
            }
            _ => {
                self.push(Tok::Star)?;
                return self.push(Tok::Star);
            }
        };
        match self.pop()? {
            Tok::RecPre => self.push(Tok::RecPre),
            Tok::RecSuf => self.push(Tok::RecSuf),
            _ if suffix => self.push(Tok::RecSuf),
            _ => self.push(Tok::RecZero),
        }
    }

    fn class(&mut self) -> Option<()> {
        let saved_pos = self.pos;
        let saved_prev = self.prev;
        let saved_cur = self.cur;
        let neg = matches!(self.peek(), Some('!') | Some('^'));
        if neg {
            self.bump();
        }
        let mut ranges: Vec<(char, char)> = vec![];
        let mut first = true;
        let mut in_range = false;
        loop {
            let Some(c) = self.bump() else {
                if self.unclosed {
                    // An unterminated `[` is a literal; nothing after
                    // it can start another class.
                    self.pos = saved_pos;
                    self.prev = saved_prev;
                    self.cur = saved_cur;
                    self.unclosed_seen = true;
                    return self.push(Tok::Lit('['));
                }
                return None;
            };
            match c {
                ']' if first => {
                    ranges.push((']', ']'));
                    first = false;
                }
                ']' => break,
                '-' if first => {
                    ranges.push(('-', '-'));
                    first = false;
                }
                '-' if in_range => {
                    let r = ranges.last_mut()?;
                    r.1 = c;
                    if r.1 < r.0 {
                        return None;
                    }
                    in_range = false;
                    first = false;
                }
                '-' => in_range = true,
                c => {
                    if in_range {
                        let r = ranges.last_mut()?;
                        r.1 = c;
                        if r.1 < r.0 {
                            return None;
                        }
                    } else {
                        ranges.push((c, c));
                    }
                    in_range = false;
                    first = false;
                }
            }
        }
        if in_range {
            ranges.push(('-', '-'));
        }
        self.push(Tok::Class { neg, ranges })
    }
}

// ---------------------------------------------------------------------------
// ignore files
// ---------------------------------------------------------------------------

/// One ignore file, `.gitignore` syntax.
#[doc(hidden)]
pub fn read_globs(path: &Path) -> Globs {
    let Ok(bytes) = std::fs::read(path) else {
        return Globs::default();
    };
    // A byte that is not UTF-8 ends the file, as it does for the
    // oracle.
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            let upto = e.utf8_error().valid_up_to();
            String::from_utf8_lossy(&e.into_bytes()[..upto]).into_owned()
        }
    };
    let mut b = GlobSetBuilder {
        unclosed: true,
        ..Default::default()
    };
    for (i, line) in text.lines().enumerate() {
        let line = if i == 0 {
            line.trim_start_matches('\u{feff}')
        } else {
            line
        };
        let _ = b.add_line(line);
    }
    b.build()
}

/// `core.excludesfile` out of a git config file.
fn excludes_from_config(data: &[u8]) -> Option<PathBuf> {
    let text = std::str::from_utf8(data).ok()?;
    for line in text.lines() {
        let Some(rest) = strip_prefix_ci(line.trim_start(), "excludesfile") else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let v = rest.trim();
        let v = v.strip_prefix('"').unwrap_or(v);
        let v = match v.rfind('"') {
            Some(i) if v[i + 1..].trim().is_empty() => &v[..i],
            _ => v,
        };
        let v = v.trim();
        if v.is_empty() || v.contains(char::is_whitespace) {
            continue;
        }
        return Some(PathBuf::from(expand_tilde(v)));
    }
    None
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let (a, b) = (s.as_bytes(), prefix.as_bytes());
    if a.len() < b.len() || !a[..b.len()].eq_ignore_ascii_case(b) {
        return None;
    }
    Some(&s[b.len()..])
}

static READ_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static READ_PATTERNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static READ_NANOS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Print the `read_globs` tally on exit. Off unless `RGX_WALK_STATS`
/// is set, and never part of a published timing.
pub fn print_walk_stats() {
    if std::env::var_os("RGX_WALK_STATS").is_none() {
        return;
    }
    use std::sync::atomic::Ordering::Relaxed;
    let calls = READ_CALLS.load(Relaxed);
    let patterns = READ_PATTERNS.load(Relaxed);
    let nanos = READ_NANOS.load(Relaxed);
    eprintln!(
        "rgx walk stats: read_globs {calls} calls, {patterns} patterns, {:.2} ms total, \
         {:.1} us/pattern",
        nanos as f64 / 1e6,
        if patterns > 0 {
            nanos as f64 / 1000.0 / patterns as f64
        } else {
            0.0
        }
    );
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
        .map(PathBuf::from)
}

fn expand_tilde(path: &str) -> String {
    let Some(h) = home_dir() else {
        return path.to_string();
    };
    if path == "~" {
        return h.to_string_lossy().into_owned();
    }
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        let mut out = h;
        if !rest.is_empty() {
            out.push(rest);
        }
        return out.to_string_lossy().into_owned();
    }
    path.to_string()
}

fn read_config(p: &Path) -> Option<PathBuf> {
    excludes_from_config(&std::fs::read(p).ok()?)
}

fn xdg_config() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|x| !x.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".config")))
}

#[doc(hidden)]
pub fn global_gitignore_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("GIT_CONFIG_GLOBAL")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .and_then(|p| read_config(&p))
    {
        return Some(p);
    }
    if let Some(p) = home_dir().and_then(|h| read_config(&h.join(".gitconfig"))) {
        return Some(p);
    }
    if let Some(p) = xdg_config().and_then(|x| read_config(&x.join("git/config"))) {
        return Some(p);
    }
    if let Some(p) = std::env::var_os("GIT_CONFIG_SYSTEM")
        .map(PathBuf::from)
        .and_then(|p| read_config(&p))
        .or_else(|| read_config(Path::new("/etc/gitconfig")))
    {
        return Some(p);
    }
    xdg_config().map(|x| x.join("git/ignore"))
}

// ---------------------------------------------------------------------------
// overrides
// ---------------------------------------------------------------------------

/// The verdict of a match. `Whitelist` re-includes, `Ignore` drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    None,
    Ignore,
    Whitelist,
}

impl Match {
    /// Whether the path is dropped.
    pub fn is_ignore(self) -> bool {
        self == Match::Ignore
    }
}

/// Globs named on the command line. `!` inverts: a bare glob
/// whitelists, a `!` glob ignores, and a file matching no whitelist
/// glob is ignored.
#[derive(Clone, Default)]
pub struct Override {
    globs: Globs,
    includes: usize,
}

impl Override {
    /// A matcher that never matches.
    pub fn empty() -> Override {
        Override::default()
    }

    pub fn is_empty(&self) -> bool {
        self.globs.is_empty()
    }

    /// The verdict for a path as the OS spells it.
    pub fn matched(&self, path: &Path, is_dir: bool) -> Match {
        if self.is_empty() {
            return Match::None;
        }
        // The fast shapes read the basename straight out of the path as the
        // OS spells it, so they skip the separator rewrite below -- a heap
        // allocation per file on Windows -- and produce the same verdict the
        // rewrite would have, because both end in `matched_str`.
        if !is_dir
            && self.globs.all_fast_files
            && let Some(s) = path.to_str()
        {
            return self.matched_str(s.strip_prefix("./").unwrap_or(s), is_dir);
        }
        let s = path.to_string_lossy();
        #[cfg(windows)]
        let s = if s.contains('\\') {
            std::borrow::Cow::Owned(s.replace('\\', "/"))
        } else {
            s
        };
        self.matched_str(s.strip_prefix("./").unwrap_or(&s), is_dir)
    }

    /// The verdict for a path already in candidate form: `/` separated, no
    /// leading `./`.
    #[doc(hidden)]
    pub fn matched_str(&self, path: &str, is_dir: bool) -> Match {
        if self.is_empty() {
            return Match::None;
        }
        if !is_dir
            && self.globs.all_fast_files
            && let Some(set) = &self.globs.files
        {
            return match last_matching_compiled(set, path.as_bytes()) {
                Some(g) if self.globs.all[g as usize].whitelist => Match::Ignore,
                Some(_) => Match::Whitelist,
                None if self.includes > 0 => Match::Ignore,
                None => Match::None,
            };
        }
        let m = match self.globs.matched(path.as_bytes(), is_dir) {
            Match::None => Match::None,
            Match::Ignore => Match::Whitelist,
            Match::Whitelist => Match::Ignore,
        };
        if m == Match::None && self.includes > 0 && !is_dir {
            return Match::Ignore;
        }
        m
    }
}

/// Builds an [`Override`].
pub struct OverrideBuilder {
    b: GlobSetBuilder,
}

impl OverrideBuilder {
    /// Candidates are matched exactly as given, so the root is notional.
    pub fn new<P: AsRef<Path>>(_path: P) -> OverrideBuilder {
        OverrideBuilder {
            b: GlobSetBuilder {
                unclosed: false,
                ..Default::default()
            },
        }
    }

    /// Add one glob; a leading `!` makes it an ignore.
    pub fn add(&mut self, glob: &str) -> Result<&mut OverrideBuilder, GlobError> {
        self.b.add_line(glob)?;
        Ok(self)
    }

    /// Add one case-insensitive glob (`--iglob`); a leading `!` makes it an ignore.
    pub fn add_case_insensitive(&mut self, glob: &str) -> Result<&mut OverrideBuilder, GlobError> {
        self.b.add_line_ci(glob, true)?;
        Ok(self)
    }

    pub fn build(&self) -> Result<Override, GlobError> {
        Ok(Override {
            includes: self.b.globs.iter().filter(|g| !g.whitelist).count(),
            globs: self.b.try_build()?,
        })
    }
}

// ---------------------------------------------------------------------------
// the ignore chain
// ---------------------------------------------------------------------------

/// The path space the rules of the directories above the walk
/// root live in: the oracle rewrites every candidate onto the
/// canonicalized root before consulting them, and the global
/// gitignore onto the working directory.
struct AbsBase {
    canon_root: String,
    root_skip: usize,
}

#[doc(hidden)]
pub struct IgnoreNode {
    parent: Option<Arc<IgnoreNode>>,
    dir: PathBuf,
    canon: OnceLock<Option<PathBuf>>,
    /// One of the directories above the walk root.
    abs: bool,
    has_git: bool,
    any_git: bool,
    /// Bytes to drop off the front of a candidate to make it relative to
    /// this directory.
    skip: usize,
    ignore: Globs,
    git_ignore: Globs,
    git_exclude: Globs,
    absbase: Option<Arc<AbsBase>>,
}

impl IgnoreNode {
    pub fn root() -> Arc<IgnoreNode> {
        Arc::new(IgnoreNode {
            parent: None,
            dir: PathBuf::new(),
            canon: OnceLock::new(),
            abs: true,
            has_git: false,
            any_git: false,
            skip: 0,
            ignore: Globs::default(),
            git_ignore: Globs::default(),
            git_exclude: Globs::default(),
            absbase: None,
        })
    }

    /// The kind of file decides before the depth does: a whitelist
    /// in `.ignore` outranks an ignore in a shallower `.gitignore`.
    /// Within one kind the deepest directory wins, and nothing above
    /// the repository root is consulted.
    pub fn matched_ignore(
        &self,
        ctx: &IgnoreCtx,
        cand: &str,
        is_dir: bool,
        scratch: &mut String,
    ) -> Match {
        let any_git = self.any_git;
        let (mut m_ignore, mut m_gi, mut m_ex) = (Match::None, Match::None, Match::None);
        let mut saw_git = false;
        let mut node = Some(self);
        let mut absolute = false;
        let mut abs_built = false;
        let cand_bytes = cand.as_bytes();
        while let Some(nd) = node {
            if nd.abs {
                absolute = true;
                if self.absbase.is_none() {
                    break;
                }
            } else if absolute {
                break;
            }
            let need_ignore = m_ignore == Match::None && !nd.ignore.is_empty();
            let need_gi = any_git && !saw_git && m_gi == Match::None && !nd.git_ignore.is_empty();
            let need_ex = any_git && !saw_git && m_ex == Match::None && !nd.git_exclude.is_empty();
            if need_ignore || need_gi || need_ex {
                let c: &[u8] = if nd.abs {
                    let a = self.absbase.as_deref().unwrap();
                    if !abs_built {
                        // Reuse the caller's buffer rather than allocating, and
                        // build it lazily only when an `abs` node actually carries
                        // rules to match against.
                        scratch.clear();
                        scratch.reserve(a.canon_root.len() + 1 + cand.len());
                        scratch.push_str(&a.canon_root);
                        scratch.push('/');
                        scratch.push_str(&cand[a.root_skip.min(cand.len())..]);
                        abs_built = true;
                    }
                    slice(scratch.as_bytes(), nd.skip)
                } else {
                    slice(cand_bytes, nd.skip)
                };
                if need_ignore {
                    m_ignore = nd.ignore.matched(c, is_dir);
                }
                if need_gi {
                    m_gi = nd.git_ignore.matched(c, is_dir);
                }
                if need_ex {
                    m_ex = nd.git_exclude.matched(c, is_dir);
                }
            }
            saw_git = saw_git || nd.has_git;
            node = nd.parent.as_deref();
        }
        if m_ignore != Match::None {
            return m_ignore;
        }
        if m_gi != Match::None {
            return m_gi;
        }
        if m_ex != Match::None {
            return m_ex;
        }
        if any_git && !ctx.global.is_empty() {
            let c: &[u8] = if abs_built {
                scratch.as_bytes()
            } else if let Some(a) = self.absbase.as_deref() {
                scratch.clear();
                scratch.reserve(a.canon_root.len() + 1 + cand.len());
                scratch.push_str(&a.canon_root);
                scratch.push('/');
                scratch.push_str(&cand[a.root_skip.min(cand.len())..]);
                scratch.as_bytes()
            } else {
                cand_bytes
            };
            let c = strip_dir(&ctx.cwd_norm, c);
            let m = ctx.global.matched(c, is_dir);
            if m != Match::None {
                return m;
            }
        }
        Match::None
    }
}

fn slice(cand: &[u8], skip: usize) -> &[u8] {
    &cand[skip.min(cand.len())..]
}

fn strip_dir<'a>(dir: &str, cand: &'a [u8]) -> &'a [u8] {
    if dir.is_empty() || dir == "." || !cand.starts_with(dir.as_bytes()) {
        return cand;
    }
    let rest = &cand[dir.len()..];
    match rest.strip_prefix(b"/") {
        Some(r) => r,
        None => rest,
    }
}

#[doc(hidden)]
#[derive(Default, Clone, Copy)]
pub struct Found {
    ignore: bool,
    git_ignore: bool,
    dot_git: bool,
    jj: bool,
}

/// A directory entry as the consumer of `collect` sees it: name,
/// type, metadata. The path is **not** stored:
/// `std::fs::DirEntry::path()` allocates a fresh `PathBuf` per
/// entry via `self.root.join(...)`, and the entries that survive
/// past the ignore rules are a tiny fraction of a flat tree (4 of
/// 20 000 in the fixture), so paying for a `PathBuf` on the
/// rejected 19 996 is wasted.
#[doc(hidden)]
pub type Entry = (String, Option<FileType>, Option<Metadata>);

#[doc(hidden)]
pub fn collect(rd: std::fs::ReadDir, want_meta: bool) -> (Vec<Entry>, Found) {
    let _ = want_meta;
    let mut out = vec![];
    let mut found = Found::default();
    for e in rd.flatten() {
        let raw = e.file_name();
        let raw_bytes = raw.as_encoded_bytes();
        if raw_bytes == b".ignore" {
            found.ignore = true;
        } else if raw_bytes == b".gitignore" {
            found.git_ignore = true;
        } else if raw_bytes == b".git" {
            found.dot_git = true;
        } else if raw_bytes == b".jj" {
            found.jj = true;
        }
        let name = match raw.into_string() {
            Ok(s) => s,
            Err(os) => os.to_string_lossy().into_owned(),
        };
        // On Windows, `std::fs::DirEntry::metadata()` constructs the
        // `Metadata` directly from `WIN32_FIND_DATAW` without any
        // filesystem syscall; capturing it here means
        // `DirEntry::metadata()` downstream never pays a
        // `GetFileAttributesExW` syscall per file. On non-Windows
        // platforms, hiddenness is solely the leading dot in the name,
        // so stat'ing here is wasted syscalls.
        #[cfg(windows)]
        let md = e.metadata().ok();
        #[cfg(not(windows))]
        let md = None;
        out.push((name, e.file_type().ok(), md));
    }
    (out, found)
}

/// The ignore files of one directory, and whether it is a repository root
/// (the git rules only apply inside one).
#[doc(hidden)]
pub fn dir_rules(ctx: &IgnoreCtx, dir: &Path, found: &Found) -> (Globs, Globs, Globs, bool) {
    let has_git = (ctx.git_ignore || ctx.git_exclude) && (found.dot_git || found.jj);
    let ignore = if found.ignore {
        read_globs(&dir.join(".ignore"))
    } else {
        Globs::default()
    };
    let git_ignore = if ctx.git_ignore && found.git_ignore {
        read_globs(&dir.join(".gitignore"))
    } else {
        Globs::default()
    };
    let git_exclude = if ctx.git_exclude && found.dot_git {
        match git_common_dir(dir) {
            Some(g) => read_globs(&g.join("info").join("exclude")),
            None => Globs::default(),
        }
    } else {
        Globs::default()
    };
    (ignore, git_ignore, git_exclude, has_git)
}

#[doc(hidden)]
pub fn build_node(
    ctx: &IgnoreCtx,
    parent: &Arc<IgnoreNode>,
    path: &Path,
    skip: usize,
    found: &Found,
) -> Arc<IgnoreNode> {
    let (ignore, git_ignore, git_exclude, has_git) = dir_rules(ctx, path, found);
    if !ctx.follow_links
        && ignore.is_empty()
        && git_ignore.is_empty()
        && git_exclude.is_empty()
        && !has_git
    {
        return Arc::clone(parent);
    }
    Arc::new(IgnoreNode {
        parent: Some(Arc::clone(parent)),
        dir: path.to_path_buf(),
        canon: OnceLock::new(),
        abs: false,
        has_git,
        any_git: parent.any_git || has_git,
        skip,
        ignore,
        git_ignore,
        git_exclude,
        absbase: parent.absbase.clone(),
    })
}

/// `.git` is a file in a worktree or a submodule: it points elsewhere.
fn git_common_dir(dir: &Path) -> Option<PathBuf> {
    let dot = dir.join(".git");
    if !dot.metadata().ok()?.is_file() {
        return Some(dot);
    }
    let first = std::fs::read_to_string(&dot).ok()?;
    let gitdir_raw = first.strip_prefix("gitdir: ")?.trim();
    if gitdir_raw.is_empty() {
        return None;
    }
    let gitdir_path = Path::new(gitdir_raw);
    let real = if gitdir_path.is_absolute() {
        gitdir_path.to_path_buf()
    } else {
        dir.join(gitdir_path)
    };
    if let Ok(commondir) = std::fs::read_to_string(real.join("commondir")) {
        let common = commondir.trim();
        if !common.is_empty() {
            let p = Path::new(common);
            return Some(if p.is_absolute() {
                p.to_path_buf()
            } else {
                real.join(p)
            });
        }
    }
    Some(real)
}

/// A symlinked directory that resolves to one of its own ancestors would
/// loop forever; the oracle compares resolved handles up to the walk root.
#[doc(hidden)]
pub fn is_loop(node: &Arc<IgnoreNode>, child: &Path) -> bool {
    let Ok(target) = std::fs::canonicalize(child) else {
        return false;
    };
    let mut n = Some(node.as_ref());
    while let Some(nd) = n {
        if nd.abs {
            break;
        }
        if let Some(d) = nd.canon.get_or_init(|| std::fs::canonicalize(&nd.dir).ok())
            && *d == target
        {
            return true;
        }
        n = nd.parent.as_deref();
    }
    false
}

/// Windows carries a hidden bit that is not in the name;
/// everywhere else the name is the whole of it.
fn hidden_attr(md: Option<&Metadata>) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        md.is_some_and(|m| m.file_attributes() & 0x2 != 0)
    }
    #[cfg(not(windows))]
    {
        let _ = md;
        false
    }
}

/// The rules of every directory above the walk root, applied to candidates
/// rewritten onto the canonicalized root.
#[doc(hidden)]
pub fn add_parents(
    ctx: &IgnoreCtx,
    path: &Path,
    skip: usize,
    ig: &Arc<IgnoreNode>,
) -> Arc<IgnoreNode> {
    let Ok(base) = std::fs::canonicalize(path) else {
        return Arc::clone(ig);
    };
    let mut parents = vec![];
    let mut p = base.as_path();
    while let Some(parent) = p.parent() {
        parents.push(parent.to_path_buf());
        p = parent;
    }
    let orig_ig = ig;
    let mut ig = Arc::clone(ig);
    let mut rules = false;
    for dir in parents.into_iter().rev() {
        let ndir = norm(&dir);
        let found = Found {
            ignore: dir.join(".ignore").exists(),
            git_ignore: dir.join(".gitignore").exists(),
            dot_git: dir.join(".git").metadata().is_ok(),
            jj: dir.join(".jj").exists(),
        };
        let (ignore, git_ignore, git_exclude, _) = dir_rules(ctx, &dir, &found);
        // Above the walk root the repository test is bare
        // existence: a `.git` that cannot be opened still ends the
        // search for outer rules.
        let has_git = (ctx.git_ignore || ctx.git_exclude) && (found.dot_git || found.jj);
        rules = rules || !ignore.is_empty() || !git_ignore.is_empty() || !git_exclude.is_empty();
        ig = Arc::new(IgnoreNode {
            parent: Some(Arc::clone(&ig)),
            dir,
            canon: OnceLock::new(),
            abs: true,
            has_git,
            any_git: ig.any_git || has_git,
            skip: ndir.len() + 1,
            ignore,
            git_ignore,
            git_exclude,
            absbase: None,
        });
    }
    if !rules && !ig.any_git && ctx.global.is_empty() {
        return Arc::clone(orig_ig);
    }
    // The deepest absolute node carries the base for the whole
    // chain; every node below it inherits the arc.
    Arc::new(IgnoreNode {
        parent: ig.parent.clone(),
        dir: ig.dir.clone(),
        canon: OnceLock::new(),
        abs: true,
        has_git: ig.has_git,
        any_git: ig.any_git,
        skip: ig.skip,
        ignore: ig.ignore.clone(),
        git_ignore: ig.git_ignore.clone(),
        git_exclude: ig.git_exclude.clone(),
        absbase: Some(Arc::new(AbsBase {
            canon_root: norm(&base),
            root_skip: skip,
        })),
    })
}

#[doc(hidden)]
pub fn skip_entry(
    ctx: &IgnoreCtx,
    node: &Arc<IgnoreNode>,
    cand: &str,
    is_dir: bool,
    name: &str,
    md: Option<&Metadata>,
    scratch: &mut String,
) -> bool {
    // An override that matches is the last word. The ignore files,
    // and the hidden test, never get a say: that is what lets `-g
    // '*.txt'` list a file that `.gitignore` names, which is how `rg
    // --files -g '*.txt'` behaves and what this walker used to
    // refuse. Overrides outrank everything.
    let m = ctx.overrides.matched_str(cand, is_dir);
    if m != Match::None {
        return m == Match::Ignore;
    }
    let m = node.matched_ignore(ctx, cand, is_dir, scratch);
    if m == Match::Ignore {
        return true;
    }
    // A repository's own state is never part of the corpus, whatever
    // the hidden-file policy says: the objects are compressed, the index
    // is a binary, and the directory is routinely larger than the tree
    // it describes. The rule is a directory rule -- a `.gitignore` is a
    // file, and it is read and applied like any other.
    if is_dir && crate::walk_policy::is_vcs_dir(name) {
        return true;
    }
    // A re-include anywhere in the chain keeps the entry even if it
    // is hidden.
    m == Match::None && ctx.hidden && (hidden_attr(md) || name.starts_with('.'))
}

/// Where a directory's own path ends inside the candidate of
/// anything under it: past the path, and past the separator that
/// follows it. The walk root spells its path as the empty string,
/// so it has no separator.
#[doc(hidden)]
pub fn offset(norm: &str) -> usize {
    if norm.is_empty() { 0 } else { norm.len() + 1 }
}

/// Candidate form: `/` separated, with `.` and empty components
/// folded away so a node's offset is a plain byte count into its
/// children.
#[doc(hidden)]
pub fn clean(p: &Path) -> (PathBuf, String) {
    let mut path = PathBuf::new();
    let mut norm = String::new();
    let mut any = false;
    for c in p.components() {
        match c {
            Component::Normal(s) => {
                any = true;
                if !norm.is_empty() && !norm.ends_with('/') {
                    norm.push('/');
                }
                norm.push_str(&s.to_string_lossy());
                path.push(s);
            }
            Component::RootDir => {
                any = true;
                norm.push('/');
                path.push(c.as_os_str());
            }
            Component::Prefix(pre) => {
                any = true;
                norm.push_str(&pre.as_os_str().to_string_lossy().replace('\\', "/"));
                path.push(pre.as_os_str());
            }
            Component::ParentDir => {
                any = true;
                if !norm.is_empty() && !norm.ends_with('/') {
                    norm.push('/');
                }
                norm.push_str("..");
                path.push("..");
            }
            Component::CurDir => {}
        }
    }
    if !any {
        return (PathBuf::from("."), String::new());
    }
    (path, norm)
}

#[doc(hidden)]
pub fn norm(p: &Path) -> String {
    let s = p.to_string_lossy();
    #[cfg(windows)]
    let s = s.replace('\\', "/");
    #[cfg(not(windows))]
    let s = s.into_owned();
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

// ---------------------------------------------------------------------------
// sequential walker (used by tv_runtime)
// ---------------------------------------------------------------------------

type WalkFilter = Arc<dyn Fn(&WalkEntry) -> bool + Send + Sync>;

/// One entry yielded by [`Walk`].
pub struct WalkEntry {
    path: PathBuf,
    ty: Option<FileType>,
    follow: bool,
    md: OnceCell<io::Result<Metadata>>,
    depth: usize,
}

impl WalkEntry {
    /// Path as the OS spells it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// File type, or `None` when unknown.
    pub fn file_type(&self) -> Option<FileType> {
        self.ty
    }

    /// Base file name of this entry.
    pub fn file_name(&self) -> &OsStr {
        self.path.file_name().unwrap_or_default()
    }

    /// Entry metadata, cached on first query.
    pub fn metadata(&self) -> io::Result<&Metadata> {
        let r = self.md.get_or_init(|| {
            if self.follow {
                std::fs::metadata(&self.path)
            } else {
                std::fs::symlink_metadata(&self.path)
            }
        });
        match r {
            Ok(m) => Ok(m),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        }
    }

    /// Nesting depth relative to the walk root (`0` is the root itself).
    pub fn depth(&self) -> usize {
        self.depth
    }
}

/// Configures and builds a sequential [`Walk`].
pub struct WalkBuilder {
    root: PathBuf,
    hidden: bool,
    parents: bool,
    git_ignore: bool,
    git_global: bool,
    git_exclude: bool,
    follow_links: bool,
    max_depth: Option<usize>,
    overrides: Override,
    filter: Option<WalkFilter>,
}

impl WalkBuilder {
    /// Start configuring a sequential walk rooted at `path`.
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        Self {
            root: path.as_ref().to_path_buf(),
            hidden: true,
            parents: true,
            git_ignore: true,
            git_global: true,
            git_exclude: true,
            follow_links: false,
            max_depth: None,
            overrides: Override::empty(),
            filter: None,
        }
    }

    /// Skip dotfiles / hidden attributes when `true` (matches `ignore::WalkBuilder::hidden`).
    pub fn hidden(&mut self, yes: bool) -> &mut Self {
        self.hidden = yes;
        self
    }

    /// Honour `.gitignore`/`.ignore` in parent directories above the walk root.
    pub fn parents(&mut self, yes: bool) -> &mut Self {
        self.parents = yes;
        self
    }

    /// Honour `.gitignore` files when `true`.
    pub fn git_ignore(&mut self, yes: bool) -> &mut Self {
        self.git_ignore = yes;
        self
    }

    /// Honour global gitignore (`core.excludesfile` / XDG git ignore) when `true`.
    pub fn git_global(&mut self, yes: bool) -> &mut Self {
        self.git_global = yes;
        self
    }

    /// Honour `.git/info/exclude` when `true`.
    pub fn git_exclude(&mut self, yes: bool) -> &mut Self {
        self.git_exclude = yes;
        self
    }

    /// Follow symlinked entries when `true`.
    pub fn follow_links(&mut self, yes: bool) -> &mut Self {
        self.follow_links = yes;
        self
    }

    /// Limit recursion depth (`None` for unlimited).
    pub fn max_depth(&mut self, depth: Option<usize>) -> &mut Self {
        self.max_depth = depth;
        self
    }

    /// Apply `-g` style [`Override`] globs.
    pub fn overrides(&mut self, o: Override) -> &mut Self {
        self.overrides = o;
        self
    }

    /// Predicate tested before yielding or descending into an entry.
    pub fn filter_entry<P>(&mut self, filter: P) -> &mut Self
    where
        P: Fn(&WalkEntry) -> bool + Send + Sync + 'static,
    {
        self.filter = Some(Arc::new(filter));
        self
    }

    /// Construct the sequential [`Walk`] iterator.
    pub fn build(&self) -> Walk {
        let global = if self.git_global {
            global_gitignore_path()
                .filter(|p| p.is_file())
                .map(|p| read_globs(&p))
                .unwrap_or_default()
        } else {
            Globs::default()
        };
        let ctx = IgnoreCtx {
            hidden: self.hidden,
            parents: self.parents,
            git_ignore: self.git_ignore,
            git_exclude: self.git_exclude,
            follow_links: self.follow_links,
            overrides: Arc::new(self.overrides.clone()),
            global: Arc::new(global),
            cwd_norm: std::env::current_dir()
                .map(|c| norm(&c))
                .unwrap_or_default(),
        };
        let mut stack = Vec::new();
        let mut root_err = None;
        match std::fs::metadata(&self.root) {
            Ok(md) => {
                let (path, norm_s) = clean(&self.root);
                let skip = offset(&norm_s);
                stack.push(WalkFrame {
                    path,
                    norm: norm_s,
                    skip,
                    ty: Some(md.file_type()),
                    follow: false,
                    md: Some(md),
                    depth: 0,
                    ig: IgnoreNode::root(),
                });
            }
            Err(e) => root_err = Some(e),
        }
        Walk {
            ctx,
            max_depth: self.max_depth,
            filter: self.filter.clone(),
            stack,
            root_err,
        }
    }
}

struct WalkFrame {
    path: PathBuf,
    norm: String,
    skip: usize,
    ty: Option<FileType>,
    follow: bool,
    md: Option<Metadata>,
    depth: usize,
    ig: Arc<IgnoreNode>,
}

/// Sequential depth-first directory iterator honoring `.gitignore`, `.ignore`, and overrides.
pub struct Walk {
    ctx: IgnoreCtx,
    max_depth: Option<usize>,
    filter: Option<WalkFilter>,
    stack: Vec<WalkFrame>,
    root_err: Option<io::Error>,
}

impl Iterator for Walk {
    type Item = io::Result<WalkEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(e) = self.root_err.take() {
            return Some(Err(e));
        }
        while let Some(mut frame) = self.stack.pop() {
            let is_dir = frame.ty.is_some_and(|t| t.is_dir());
            if is_dir && frame.depth == 0 && self.ctx.parents {
                frame.ig = add_parents(&self.ctx, &frame.path, frame.skip, &frame.ig);
            }
            let entry = WalkEntry {
                path: frame.path,
                ty: frame.ty,
                follow: frame.follow,
                md: match frame.md.take() {
                    Some(m) => OnceCell::from(Ok(m)),
                    None => OnceCell::new(),
                },
                depth: frame.depth,
            };
            if let Some(ref f) = self.filter
                && !f(&entry)
            {
                continue;
            }
            if is_dir
                && self.max_depth.is_none_or(|m| frame.depth < m)
                && let Ok(rd) = std::fs::read_dir(&entry.path)
            {
                let (entries, found) = collect(rd, self.ctx.hidden);
                let node = build_node(&self.ctx, &frame.ig, &entry.path, frame.skip, &found);
                let mut scratch = String::with_capacity(frame.norm.len() + 64);
                if !frame.norm.is_empty() {
                    scratch.push_str(&frame.norm);
                    scratch.push('/');
                }
                let base_len = scratch.len();
                let mut abs_scratch = String::new();
                let mut children = Vec::with_capacity(entries.len());
                for (name, mut ty, mut md) in entries {
                    let mut follow = false;
                    let mut child_is_dir = ty.is_some_and(|t| t.is_dir());
                    let eager_path: Option<PathBuf> =
                        if self.ctx.follow_links && ty.is_some_and(|t| t.is_symlink()) {
                            follow = true;
                            let p = entry.path.join(&name);
                            match std::fs::metadata(&p) {
                                Ok(m) => {
                                    ty = Some(m.file_type());
                                    child_is_dir = m.is_dir();
                                    md = Some(m);
                                }
                                Err(_) => continue,
                            }
                            if child_is_dir && is_loop(&node, &p) {
                                continue;
                            }
                            Some(p)
                        } else {
                            None
                        };
                    let (cpath, cnorm) = if frame.norm.is_empty() {
                        if skip_entry(
                            &self.ctx,
                            &node,
                            &name,
                            child_is_dir,
                            &name,
                            md.as_ref(),
                            &mut abs_scratch,
                        ) {
                            continue;
                        }
                        let p = match eager_path {
                            Some(p) => p,
                            None => entry.path.join(&name),
                        };
                        (p, name)
                    } else {
                        scratch.truncate(base_len);
                        scratch.push_str(&name);
                        if skip_entry(
                            &self.ctx,
                            &node,
                            &scratch,
                            child_is_dir,
                            &name,
                            md.as_ref(),
                            &mut abs_scratch,
                        ) {
                            continue;
                        }
                        let p = match eager_path {
                            Some(p) => p,
                            None => entry.path.join(&name),
                        };
                        (p, scratch.clone())
                    };
                    let cskip = offset(&cnorm);
                    children.push(WalkFrame {
                        path: cpath,
                        norm: cnorm,
                        skip: cskip,
                        ty,
                        follow,
                        md,
                        depth: frame.depth + 1,
                        ig: Arc::clone(&node),
                    });
                }
                for c in children.into_iter().rev() {
                    self.stack.push(c);
                }
            }
            return Some(Ok(entry));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn both_ways(glob: &str, path: &str, is_dir: bool) -> (Match, Match) {
        let mut b = OverrideBuilder::new(".");
        b.add(glob).expect("glob compiles");
        let o = b.build().expect("override builds");
        assert!(o.globs.all_fast_files, "expected fast path for {glob:?}");
        let via_fast = o.matched_str(path, is_dir);
        let slow_globs = b.b.build_regex_only().expect("regex override builds");
        let o_slow = Override {
            globs: slow_globs,
            includes: o.includes,
        };
        (via_fast, o_slow.matched_str(path, is_dir))
    }

    #[test]
    fn the_fast_shapes_agree_with_the_regex() {
        for (glob, path) in [
            ("*.rs", "src/main.rs"),
            ("*.rs", r"src\main.rs"),
            ("*.rs", "src/main.txt"),
            ("*.rs", "main.rs"),
            ("*.rs", "a.b.rs"),
            ("*.rs", "rs"),
            ("*.rs", "Authors"),
            ("*.rs", "x.rs.bak"),
            ("zzz*", "zzz-file.txt"),
            ("zzz*", "file.txt"),
            ("zzz*", "dir/zzz"),
            ("!*.rs", "src/main.rs"),
            ("!~$*", "~$budget.xlsx"),
            ("!~$*", "budget.xlsx"),
            ("exact.rs", "exact.rs"),
            ("exact.rs", "src/exact.rs"),
            ("exact.rs", "not-exact.rs"),
            ("!Cargo.lock", "Cargo.lock"),
            ("target", "target"),
        ] {
            let (fast, slow) = both_ways(glob, path, false);
            assert_eq!(
                fast, slow,
                "fast and regex disagree on {glob:?} vs {path:?}"
            );
        }
    }

    #[test]
    fn only_the_two_shapes_take_the_fast_path() {
        for (glob, want) in [
            ("*.rs", Some(FastShape::Suffix)),
            ("zzz*", Some(FastShape::Prefix)),
            ("**/*.rs", Some(FastShape::Suffix)),
            ("!~$*", Some(FastShape::Prefix)),
            ("*.[ch]", None),
            ("*.{rs,toml}", None),
            ("src/*", None),
            ("/*.rs", None),
            (r"foo\*bar*", None),
            ("src/**", None),
            ("exact.rs", Some(FastShape::Exact)),
            ("*", None),
            ("a?b", None),
        ] {
            assert_eq!(
                fast_shape(glob).map(|(s, _)| s),
                want,
                "fast_shape({glob:?})"
            );
        }
    }

    #[test]
    fn complicated_glob_keeps_simple_rules_on_fast_path() {
        let mut b = OverrideBuilder::new(".");
        b.add("*.rs").unwrap();
        b.add("src/**").unwrap();
        let o = b.build().unwrap();
        assert!(!o.globs.all_fast_files);
        let files = o.globs.files.as_ref().unwrap();
        assert!(matches!(files[0].0, CompiledGlob::Fast { .. }));
        assert!(matches!(files[1].0, CompiledGlob::Regex(_)));
        assert_eq!(o.matched_str("a/b.rs", false), Match::Whitelist);

        let mut rooted = OverrideBuilder::new(".");
        rooted.add("/*.rs").unwrap();
        let ro = rooted.build().unwrap();
        assert!(!ro.globs.all_fast_files);
        assert_eq!(ro.matched_str("lib.rs", false), Match::Whitelist);
        assert_eq!(ro.matched_str("src/lib.rs", false), Match::Ignore);
    }

    #[test]
    fn walk_builder_respects_gitignore_hidden_and_filter_entry() {
        let root = std::env::temp_dir().join(format!("rgx-core-walk-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("keep_dir")).unwrap();
        std::fs::create_dir_all(root.join("store_skip")).unwrap();
        std::fs::write(root.join(".gitignore"), "*.log\n").unwrap();
        std::fs::write(root.join(".hidden.txt"), "h").unwrap();
        std::fs::write(root.join("skip.log"), "l").unwrap();
        std::fs::write(root.join("keep.txt"), "k").unwrap();
        std::fs::write(root.join("keep_dir/nested.txt"), "n").unwrap();
        std::fs::write(root.join("store_skip/pack_00001.tvp"), "s").unwrap();

        let skip_dir = root.join("store_skip");
        let mut wb = WalkBuilder::new(&root);
        wb.hidden(true)
            .git_ignore(true)
            .git_global(false)
            .parents(false);
        wb.filter_entry(move |e| e.path() != skip_dir);
        let mut files: Vec<String> = wb
            .build()
            .flatten()
            .filter(|e| e.path().is_file())
            .map(|e| {
                e.path()
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        files.sort();
        assert_eq!(files, vec!["keep.txt", "keep_dir/nested.txt"]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
