// SPDX-License-Identifier: AGPL-3.0-only

//! Byte-oriented regex parser lowering pattern bytes into an [`Ast`].
//!
//! Literals and character classes compile directly to byte sets (`u8` / [`ByteSet`]),
//! while `(?i)` literals expand through [`crate::unicode_case::fold_char`] into
//! byte alternations at parse time. Backreferences, lookaround, and Unicode
//! property escapes (`\p`/`\P`) return a [`SyntaxError`].

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::byteclass::ByteSet;

/// Parsed byte-mode regex AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ast {
    /// Matches the empty string.
    Empty,
    /// Consumes one byte from the set.
    Class(ByteSet),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    /// `min..=max` repetitions (`max == None` is unbounded; `!greedy` is lazy `?`).
    Repeat {
        node: alloc::boxed::Box<Ast>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
    /// `index` is `None` for `(?:...)`.
    Group {
        index: Option<usize>,
        node: alloc::boxed::Box<Ast>,
    },
    Assert(Assert),
}

/// A zero-width condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assert {
    /// `\A` — start of the searched text.
    StartText,
    /// `\z` — end of the searched text.
    EndText,
    /// `^` — start of text, or of a line when `(?m)` is set.
    StartLine,
    /// `$` — end of text, or of a line when `(?m)` is set.
    EndLine,
    /// `\b`
    WordBoundary,
    /// `\B`
    NotWordBoundary,
}

/// Inline flags, accumulated left to right and scoped to the group they
/// appear in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags {
    /// `i` — ASCII case-insensitive.
    pub case_insensitive: bool,
    /// `s` — `.` also matches `\n`.
    pub dot_all: bool,
    /// `m` — `^` and `$` match at line boundaries.
    pub multi_line: bool,
}

#[derive(Default)]

/// A pattern that would not compile, with the byte offset where the
/// parser gave up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    pub message: String,
    /// Byte offset into the pattern.
    pub at: usize,
}

impl core::fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "regex parse error at {}: {}", self.at, self.message)
    }
}

/// Parsed pattern AST, capture group metadata, and top-level flags.
pub struct Parsed {
    pub ast: Ast,
    /// Number of capture groups (`1..=groups`).
    pub groups: usize,
    /// Capture group names in index order (`names[i - 1]` for group `i`; empty string if unnamed).
    pub names: Vec<String>,
    /// Flags active at the end of the pattern.
    pub flags: Flags,
    /// True if the pattern uses only case-sensitive ASCII literals and explicit ASCII ranges.
    pub pure_ascii: bool,
}

const MAX_NEST_DEPTH: usize = 256;
const MAX_REPEAT: u32 = 10_000;
const MAX_AST_COST: usize = 65_000;

fn ast_cost(ast: &Ast) -> usize {
    match ast {
        Ast::Empty | Ast::Class(_) | Ast::Assert(_) => 1,
        Ast::Concat(items) | Ast::Alt(items) => items
            .iter()
            .fold(1usize, |acc, item| acc.saturating_add(ast_cost(item))),
        Ast::Group { node, .. } => 2usize.saturating_add(ast_cost(node)),
        Ast::Repeat { node, min, max, .. } => {
            let copies = max.unwrap_or(*min).max(1) as usize;
            ast_cost(node).saturating_mul(copies).max(1)
        }
    }
}

pub fn parse(pattern: &[u8]) -> Result<Parsed, SyntaxError> {
    parse_with(pattern, Flags::default())
}

/// Parse `pattern` seeded with initial `flags`.
pub fn parse_with(pattern: &[u8], flags: Flags) -> Result<Parsed, SyntaxError> {
    let mut p = Parser {
        pat: pattern,
        pos: 0,
        groups: 0,
        depth: 0,
        names: Vec::new(),
        flags,
        pure_ascii: !flags.case_insensitive,
    };
    let ast = p.parse_alt()?;
    if p.pos < p.pat.len() {
        // The only way to stop early is an unbalanced `)`.
        return Err(p.err("unmatched `)`"));
    }
    if ast_cost(&ast) > MAX_AST_COST {
        return Err(p.err("compiled pattern exceeds instruction budget"));
    }
    Ok(Parsed {
        ast,
        groups: p.groups,
        names: p.names,
        flags: p.flags,
        pure_ascii: p.pure_ascii && !p.flags.case_insensitive,
    })
}

struct Parser<'a> {
    pat: &'a [u8],
    pos: usize,
    groups: usize,
    depth: usize,
    names: Vec<String>,
    flags: Flags,
    pure_ascii: bool,
}

impl<'a> Parser<'a> {
    fn err(&self, message: impl Into<String>) -> SyntaxError {
        SyntaxError {
            message: message.into(),
            at: self.pos,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.pat.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek();
        if b.is_some() {
            self.pos += 1;
        }
        b
    }

    /// `alt := concat ('|' concat)*`, coalescing single-byte branches (`a|b|c`) into one `Ast::Class`.
    fn parse_alt(&mut self) -> Result<Ast, SyntaxError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some(b'|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            return Ok(branches.pop().expect("one branch"));
        }
        if let Some(class) = disjoint_single_byte_class(&branches) {
            return Ok(Ast::Class(class));
        }
        Ok(Ast::Alt(branches))
    }

    /// `concat := (atom quantifier?)*`
    fn parse_concat(&mut self) -> Result<Ast, SyntaxError> {
        let mut items: Vec<Ast> = Vec::new();
        loop {
            match self.peek() {
                None | Some(b'|') | Some(b')') => break,
                _ => {}
            }
            let atom = self.parse_atom()?;
            let atom = self.parse_quantifier(atom)?;
            items.push(atom);
        }
        Ok(match items.len() {
            0 => Ast::Empty,
            1 => items.pop().expect("one item"),
            _ => Ast::Concat(items),
        })
    }

    /// Parses repetition suffixes (allowing stacked counted quantifiers like `a{1}{1}`).
    fn parse_quantifier(&mut self, atom: Ast) -> Result<Ast, SyntaxError> {
        let mut atom = atom;
        let mut stacked = 0usize;
        loop {
            let (min, max) = match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    (0, None)
                }
                Some(b'+') => {
                    self.pos += 1;
                    (1, None)
                }
                Some(b'?') => {
                    self.pos += 1;
                    (0, Some(1))
                }
                Some(b'{') => match self.parse_counted()? {
                    Some(bounds) => bounds,
                    None => return Ok(atom),
                },
                _ => return Ok(atom),
            };
            stacked += 1;
            if self.depth + stacked > MAX_NEST_DEPTH {
                return Err(self.err("repetition nesting exceeds maximum depth"));
            }

            if matches!(atom, Ast::Assert(_)) {
                return Err(self.err("repetition applied to an assertion"));
            }

            let greedy = if self.peek() == Some(b'?') {
                self.pos += 1;
                false
            } else {
                if matches!(self.peek(), Some(b'*') | Some(b'+')) {
                    return Err(self.err("nested repetition"));
                }
                true
            };
            if min > MAX_REPEAT || max.is_some_and(|m| m > MAX_REPEAT) {
                return Err(self.err("repetition bound exceeds maximum"));
            }
            if let Some(max) = max
                && max < min
            {
                return Err(self.err("repetition bounds are out of order"));
            }
            atom = Ast::Repeat {
                node: alloc::boxed::Box::new(atom),
                min,
                max,
                greedy,
            };
            if !matches!(self.peek(), Some(b'{')) {
                return Ok(atom);
            }
        }
    }

    /// `{n}`, `{n,}` or `{n,m}`. `Ok(None)` when the braces are not a
    /// repetition at all.
    fn parse_counted(&mut self) -> Result<Option<(u32, Option<u32>)>, SyntaxError> {
        let start = self.pos;
        self.pos += 1; // '{'
        let min = match self.parse_number() {
            Some(n) => n,
            None => {
                self.pos = start;
                return Ok(None);
            }
        };
        let max = if self.peek() == Some(b'}') {
            Some(min)
        } else if self.peek() == Some(b',') {
            self.pos += 1;
            // `{n,}` has no upper bound.
            self.parse_number()
        } else {
            self.pos = start;
            return Ok(None);
        };
        if self.peek() != Some(b'}') {
            self.pos = start;
            return Ok(None);
        }
        self.pos += 1;
        Ok(Some((min, max)))
    }

    fn parse_number(&mut self) -> Option<u32> {
        let start = self.pos;
        let mut n: u64 = 0;
        while let Some(c) = self.peek() {
            if !c.is_ascii_digit() {
                break;
            }
            n = n.saturating_mul(10).saturating_add(u64::from(c - b'0'));
            if n > u64::from(u32::MAX) {
                return None;
            }
            self.pos += 1;
        }
        if self.pos == start {
            None
        } else {
            Some(n as u32)
        }
    }

    fn parse_atom(&mut self) -> Result<Ast, SyntaxError> {
        let b = self
            .peek()
            .ok_or_else(|| self.err("unexpected end of pattern"))?;
        match b {
            b'(' => self.parse_group(),
            b'[' => match self.parse_class()? {
                ClassResult::Set(set) => Ok(Ast::Class(set)),
                ClassResult::Character(branches) => Ok(Ast::Alt(branches)),
            },
            b'.' => {
                self.pos += 1;
                self.pure_ascii = false;
                Ok(Ast::Class(if self.flags.dot_all {
                    ByteSet::any()
                } else {
                    ByteSet::any_except_newline()
                }))
            }
            b'^' => {
                self.pos += 1;
                Ok(Ast::Assert(if self.flags.multi_line {
                    Assert::StartLine
                } else {
                    Assert::StartText
                }))
            }
            b'$' => {
                self.pos += 1;
                Ok(Ast::Assert(if self.flags.multi_line {
                    Assert::EndLine
                } else {
                    Assert::EndText
                }))
            }
            b'\\' => self.parse_escape(),
            b'*' | b'+' | b'?' => Err(self.err("repetition with nothing to repeat")),
            _ => {
                if self.flags.case_insensitive
                    && let Some(ast) = self.folded_codepoint_at(b)?
                {
                    return Ok(ast);
                }
                self.pos += 1;
                if b >= 128 {
                    self.pure_ascii = false;
                }
                Ok(Ast::Class(self.literal(b)))
            }
        }
    }

    /// Expands one UTF-8 codepoint at `self.pos` into its simple case-folding alternation under `(?i)`,
    /// returning `None` without advancing if `self.pat[self.pos..]` is not valid UTF-8.
    fn folded_codepoint_at(&mut self, b: u8) -> Result<Option<Ast>, SyntaxError> {
        let Some(c) = decode_char(&self.pat[self.pos..]) else {
            return Ok(None);
        };
        self.pos += c.len_utf8();
        self.pure_ascii = false;
        let _ = b;
        let variants = crate::unicode_case::fold_char(c);
        if variants.len() == 1 {
            let mut buf = [0u8; 4];
            let only = variants.iter().next().expect("one variant");
            return Ok(Some(bytes_to_ast(only.encode_utf8(&mut buf).as_bytes())));
        }
        let mut buf = [0u8; 4];
        let branches: Vec<Ast> = variants
            .iter()
            .map(|ch| bytes_to_ast(ch.encode_utf8(&mut buf).as_bytes()))
            .collect();
        if let Some(class) = disjoint_single_byte_class(&branches) {
            return Ok(Some(Ast::Class(class)));
        }
        Ok(Some(Ast::Alt(branches)))
    }

    /// The byte set a literal `b` compiles to under the current flags.
    fn literal(&self, b: u8) -> ByteSet {
        let mut set = ByteSet::single(b);
        if self.flags.case_insensitive {
            set = set.union(&case_variant(b));
        }
        set
    }

    fn parse_group(&mut self) -> Result<Ast, SyntaxError> {
        self.pos += 1; // '('
        if self.depth >= MAX_NEST_DEPTH {
            return Err(self.err("group nesting limit exceeded"));
        }
        self.depth += 1;
        let saved = self.flags;

        let index = if self.peek() == Some(b'?') {
            match self.pat.get(self.pos + 1) {
                Some(b':') => {
                    self.pos += 2;
                    None
                }
                Some(b'=') | Some(b'!') => {
                    return Err(self.err("lookahead is not supported by the byte engine"));
                }
                Some(b'<') => match self.pat.get(self.pos + 2) {
                    Some(b'=') | Some(b'!') => {
                        return Err(self.err("lookbehind is not supported by the byte engine"));
                    }
                    _ => {
                        self.pos += 2;
                        let start = self.pos;
                        let mut closed = false;
                        while let Some(c) = self.peek() {
                            if c == b'>' {
                                closed = true;
                                break;
                            }
                            self.pos += 1;
                        }
                        if !closed {
                            return Err(self.err("unclosed group name"));
                        }
                        let name = String::from_utf8_lossy(&self.pat[start..self.pos]).into_owned();
                        self.pos += 1; // '>'
                        self.groups += 1;
                        self.names.push(name);
                        Some(self.groups)
                    }
                },
                _ => match self.parse_flag_setting()? {
                    FlagEnd::Closed => {
                        self.depth -= 1;
                        return Ok(Ast::Empty);
                    }
                    FlagEnd::Group => None,
                },
            }
        } else {
            self.groups += 1;
            self.names.push(String::new());
            Some(self.groups)
        };

        let node = self.parse_alt()?;
        if self.bump() != Some(b')') {
            return Err(self.err("unclosed group"));
        }
        self.depth -= 1;
        self.flags = saved;
        Ok(Ast::Group {
            index,
            node: alloc::boxed::Box::new(node),
        })
    }

    /// Parses `(?flags)` or `(?flags:...)`.
    fn parse_flag_setting(&mut self) -> Result<FlagEnd, SyntaxError> {
        debug_assert_eq!(self.peek(), Some(b'?'));
        self.pos += 1; // '?'
        let mut negate = false;
        loop {
            match self.bump() {
                Some(b'i') => {
                    self.flags.case_insensitive = !negate;
                    if self.flags.case_insensitive {
                        self.pure_ascii = false;
                    }
                }
                Some(b's') => self.flags.dot_all = !negate,
                Some(b'm') => self.flags.multi_line = !negate,
                // Accept `u`, `x`, and `U` as no-ops for compatibility with `(?-u)` byte patterns.
                Some(b'u') | Some(b'x') | Some(b'U') => {}
                Some(b'-') => negate = true,
                Some(b')') => return Ok(FlagEnd::Closed),
                Some(b':') => return Ok(FlagEnd::Group),
                Some(c) => return Err(self.err(format!("unknown flag `{}`", c as char))),
                None => return Err(self.err("unterminated flag setting")),
            }
        }
    }

    fn parse_escape(&mut self) -> Result<Ast, SyntaxError> {
        debug_assert_eq!(self.peek(), Some(b'\\'));
        self.pos += 1;
        let c = self.bump().ok_or_else(|| self.err("trailing backslash"))?;
        let set = match c {
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                self.pure_ascii = false;
                match c {
                    b'd' => ByteSet::range(b'0', b'9'),
                    b'D' => ByteSet::range(b'0', b'9').negate(),
                    b'w' => word_set(),
                    b'W' => word_set().negate(),
                    b's' => space_set(),
                    b'S' => space_set().negate(),
                    _ => unreachable!(),
                }
            }
            b'n' => ByteSet::single(b'\n'),
            b't' => ByteSet::single(b'\t'),
            b'r' => ByteSet::single(b'\r'),
            b'f' => ByteSet::single(0x0c),
            b'v' => ByteSet::single(0x0b),
            b'0' => ByteSet::single(0),
            b'A' => return Ok(Ast::Assert(Assert::StartText)),
            b'z' => return Ok(Ast::Assert(Assert::EndText)),
            b'b' => {
                self.pure_ascii = false;
                return Ok(Ast::Assert(Assert::WordBoundary));
            }
            b'B' => {
                self.pure_ascii = false;
                return Ok(Ast::Assert(Assert::NotWordBoundary));
            }
            b'p' | b'P' => {
                return Err(self.err(format!(
                    "unicode property `\\{}` is not supported by the byte engine",
                    c as char
                )));
            }
            b'x' => {
                let v = self.parse_hex()?;
                if v >= 128 {
                    self.pure_ascii = false;
                }
                return Ok(Ast::Class(self.literal(v as u8)));
            }
            b'1'..=b'9' => {
                return Err(self.err(format!(
                    "backreference `\\{}` is not supported by the byte engine",
                    c as char
                )));
            }
            _ if self.flags.case_insensitive => {
                self.pos -= 1;
                return match self.folded_codepoint_at(c)? {
                    Some(ast) => Ok(ast),
                    None => {
                        self.pos += 1;
                        if c >= 128 {
                            self.pure_ascii = false;
                        }
                        Ok(Ast::Class(self.literal(c)))
                    }
                };
            }
            _ => {
                if c >= 128 {
                    self.pure_ascii = false;
                }
                self.literal(c)
            }
        };
        let set = if self.flags.case_insensitive {
            set.union(&case_fold_set(&set))
        } else {
            set
        };
        Ok(Ast::Class(set))
    }

    fn parse_hex(&mut self) -> Result<u32, SyntaxError> {
        let mut v: u32 = 0;
        let mut n = 0;
        while n < 2 {
            let Some(c) = self.bump() else {
                return Err(self.err("truncated `\\x` escape"));
            };
            let d = match c {
                b'0'..=b'9' => u32::from(c - b'0'),
                b'a'..=b'f' => u32::from(c - b'a') + 10,
                b'A'..=b'F' => u32::from(c - b'A') + 10,
                _ => return Err(self.err("`\\x` needs two hex digits")),
            };
            v = v * 16 + d;
            n += 1;
        }
        Ok(v)
    }

    /// `[...]`, with ranges, negation and the `\d \w \s` shorthands
    /// allowed inside. A `]` immediately after `[` or `[^` is a literal.
    fn parse_class(&mut self) -> Result<ClassResult, SyntaxError> {
        self.pos += 1; // '['
        let negated = if self.peek() == Some(b'^') {
            self.pos += 1;
            self.pure_ascii = false;
            true
        } else {
            false
        };

        let mut set = ByteSet::empty();
        let mut first = true;
        let mut sequences: Vec<&[u8]> = Vec::new();
        let mut members = 0usize;
        loop {
            let Some(c) = self.peek() else {
                return Err(self.err("unclosed character class"));
            };
            if c == b']' && !first {
                self.pos += 1;
                break;
            }
            first = false;

            let before = self.pos;
            let item = self.class_item()?;

            match item {
                ClassItem::Set(s) => {
                    self.pure_ascii = false;
                    set = set.union(&s);
                    continue;
                }
                ClassItem::Byte(lo) => {
                    members += 1;
                    if lo >= 128 {
                        self.pure_ascii = false;
                        // Record whole unnegated multi-byte UTF-8 members so single-character classes like `[é]` lower accurately.
                        if !negated
                            && let Some(ch) = decode_char(&self.pat[before..])
                            && ch.len_utf8() > 1
                        {
                            let end = before + ch.len_utf8();
                            sequences.push(&self.pat[before..end]);
                            self.pos = end;
                        }
                    }
                    if self.peek() == Some(b'-') && self.pat.get(self.pos + 1) != Some(&b']') {
                        if self.pat.get(self.pos + 1).is_none() {
                            return Err(self.err("unclosed character class"));
                        }
                        self.pos += 1;
                        let hi = match self.class_item()? {
                            ClassItem::Byte(h) => {
                                if h >= 128 {
                                    self.pure_ascii = false;
                                }
                                h
                            }
                            ClassItem::Set(_) => {
                                return Err(
                                    self.err("a shorthand such as `\\d` cannot end a range")
                                );
                            }
                        };
                        if hi < lo {
                            return Err(self.err("character class range is out of order"));
                        }
                        let range = ByteSet::range(lo, hi);
                        set = set.union(&if self.flags.case_insensitive {
                            range.union(&case_fold_set(&range))
                        } else {
                            range
                        });
                    } else {
                        set = set.union(&self.literal(lo));
                    }
                }
            }
        }

        if negated {
            set = set.negate();
        }

        // Lower a single multi-byte character class (e.g. `[é]`) to a sequence alternation rather than a per-byte union.
        if !negated && members == 1 && sequences.len() == 1 {
            let seq = sequences[0];
            let only_this_character = set.iter().all(|b| seq.contains(&b));
            if only_this_character
                && !set.is_empty()
                && let Some(c) = decode_char(seq)
            {
                let mut buf = [0u8; 4];
                let branches: Vec<Ast> = if self.flags.case_insensitive {
                    crate::unicode_case::fold_char(c)
                        .iter()
                        .map(|ch| bytes_to_ast(ch.encode_utf8(&mut buf).as_bytes()))
                        .collect()
                } else {
                    vec![bytes_to_ast(c.encode_utf8(&mut buf).as_bytes())]
                };
                if !branches.is_empty() {
                    return Ok(ClassResult::Character(branches));
                }
            }
        }
        Ok(ClassResult::Set(set))
    }

    fn class_item(&mut self) -> Result<ClassItem, SyntaxError> {
        let c = self
            .bump()
            .ok_or_else(|| self.err("unclosed character class"))?;
        if c == b'[' {
            if self.peek() == Some(b':')
                && let Some(end) = self.find_posix_class_end()
                && let Some(set) = posix_class(&self.pat[self.pos + 1..end])
            {
                self.pure_ascii = false;
                self.pos = end + 2;
                return Ok(ClassItem::Set(if self.flags.case_insensitive {
                    set.union(&case_fold_set(&set))
                } else {
                    set
                }));
            }
            return Ok(ClassItem::Byte(c));
        }
        if c != b'\\' {
            if c >= 128 {
                self.pure_ascii = false;
            }
            return Ok(ClassItem::Byte(c));
        }
        let e = self.bump().ok_or_else(|| self.err("trailing backslash"))?;

        let one = match e {
            b'n' => Some(b'\n'),
            b't' => Some(b'\t'),
            b'r' => Some(b'\r'),
            b'f' => Some(0x0c),
            b'v' => Some(0x0b),
            b'b' => Some(0x08),
            b'0' => Some(0),
            b'x' => {
                let v = self.parse_hex()? as u8;
                if v >= 128 {
                    self.pure_ascii = false;
                }
                Some(v)
            }
            b'1'..=b'9' => {
                return Err(self.err(format!(
                    "backreference `\\{}` is not supported by the byte engine",
                    e as char
                )));
            }
            b'p' | b'P' => {
                return Err(self.err(format!(
                    "unicode property `\\{}` is not supported by the byte engine",
                    e as char
                )));
            }
            _ => {
                if e >= 128 {
                    self.pure_ascii = false;
                }
                None
            }
        };
        if let Some(b) = one {
            let set = if self.flags.case_insensitive {
                ByteSet::single(b).union(&case_variant(b))
            } else {
                ByteSet::single(b)
            };
            return Ok(ClassItem::Byte(set.iter().next().unwrap_or(b)));
        }

        let set = match e {
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                self.pure_ascii = false;
                match e {
                    b'd' => ByteSet::range(b'0', b'9'),
                    b'D' => ByteSet::range(b'0', b'9').negate(),
                    b'w' => word_set(),
                    b'W' => word_set().negate(),
                    b's' => space_set(),
                    b'S' => space_set().negate(),
                    _ => unreachable!(),
                }
            }
            _ => {
                if e >= 128 {
                    self.pure_ascii = false;
                }
                return Ok(ClassItem::Byte(e));
            }
        };
        Ok(ClassItem::Set(if self.flags.case_insensitive {
            set.union(&case_fold_set(&set))
        } else {
            set
        }))
    }

    fn find_posix_class_end(&self) -> Option<usize> {
        let mut i = self.pos + 1;
        loop {
            match self.pat.get(i) {
                Some(b':') if self.pat.get(i + 1) == Some(&b']') => return Some(i),
                Some(b'a'..=b'z') | Some(b'^') => i += 1,
                _ => return None,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagEnd {
    Closed,
    Group,
}

enum ClassItem {
    Byte(u8),
    Set(ByteSet),
}

enum ClassResult {
    Set(ByteSet),
    Character(Vec<Ast>),
}

fn word_set() -> ByteSet {
    let mut s = ByteSet::range(b'a', b'z');
    s = s.union(&ByteSet::range(b'A', b'Z'));
    s.union(&ByteSet::range(b'0', b'9'))
        .union(&ByteSet::single(b'_'))
}

fn alnum_set() -> ByteSet {
    ByteSet::range(b'0', b'9')
        .union(&ByteSet::range(b'A', b'Z'))
        .union(&ByteSet::range(b'a', b'z'))
}

fn space_set() -> ByteSet {
    let mut s = ByteSet::single(b' ');
    for b in [b'\t', b'\n', 0x0b, 0x0c, b'\r'] {
        s = s.union(&ByteSet::single(b));
    }
    s
}

/// ASCII POSIX character class (`[[:alpha:]]`, `[[:^alpha:]]`).
fn posix_class(name: &[u8]) -> Option<ByteSet> {
    let (negated, rest) = match name.first() {
        Some(b'^') => (true, &name[1..]),
        _ => (false, name),
    };
    let set = match rest {
        b"alnum" => alnum_set(),
        b"alpha" => ByteSet::range(b'a', b'z').union(&ByteSet::range(b'A', b'Z')),
        b"blank" => ByteSet::single(b' ').union(&ByteSet::single(b'\t')),
        b"cntrl" => ByteSet::range(0x00, 0x1f).union(&ByteSet::single(0x7f)),
        b"digit" => ByteSet::range(b'0', b'9'),
        b"graph" => ByteSet::range(0x21, 0x7e),
        b"lower" => ByteSet::range(b'a', b'z'),
        b"print" => ByteSet::range(0x20, 0x7e),
        b"punct" => ByteSet::range(0x21, 0x7e).difference(&alnum_set()),
        b"space" => space_set(),
        b"upper" => ByteSet::range(b'A', b'Z'),
        b"word" => word_set(),
        b"xdigit" => ByteSet::range(b'0', b'9')
            .union(&ByteSet::range(b'A', b'F'))
            .union(&ByteSet::range(b'a', b'f')),
        _ => return None,
    };
    Some(if negated { set.negate() } else { set })
}

/// The other case of an ASCII letter; the byte itself otherwise.
fn case_variant(b: u8) -> ByteSet {
    match b {
        b'a'..=b'z' => ByteSet::single(b - 32),
        b'A'..=b'Z' => ByteSet::single(b + 32),
        _ => ByteSet::single(b),
    }
}

fn case_fold_set(set: &ByteSet) -> ByteSet {
    let mut out = ByteSet::empty();
    for b in set.iter() {
        out = out.union(&case_variant(b));
    }
    out
}

/// Decode one UTF-8 scalar value from the start of `bytes` in $O(1)$ without validating the tail.
fn decode_char(bytes: &[u8]) -> Option<char> {
    for len in 1..=bytes.len().min(4) {
        if let Ok(s) = core::str::from_utf8(&bytes[..len]) {
            return s.chars().next();
        }
    }
    None
}

fn bytes_to_ast(bytes: &[u8]) -> Ast {
    if bytes.len() == 1 {
        Ast::Class(ByteSet::single(bytes[0]))
    } else {
        Ast::Concat(
            bytes
                .iter()
                .map(|&b| Ast::Class(ByteSet::single(b)))
                .collect(),
        )
    }
}

/// Coalesces an alternation of single-byte `Ast::Class` arms into one `ByteSet`.
fn disjoint_single_byte_class(branches: &[Ast]) -> Option<ByteSet> {
    let mut out = ByteSet::empty();
    for b in branches {
        let Ast::Class(set) = b else {
            return None;
        };
        if set.len() != 1 {
            return None;
        }
        out = out.union(set);
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod parse_alt_coalesce_tests {
    use super::*;

    fn parse_one(pat: &[u8]) -> Ast {
        parse(pat).unwrap().ast
    }

    #[test]
    fn disjoint_single_byte_alt_becomes_one_class() {
        let ast = parse_one(b"a|b|c");
        match ast {
            Ast::Class(s) => {
                assert!(s.contains(b'a'));
                assert!(s.contains(b'b'));
                assert!(s.contains(b'c'));
                assert!(!s.contains(b'd'));
            }
            other => panic!("expected Class, got {other:?}"),
        }
    }

    #[test]
    fn mixed_alt_stays_an_alt() {
        let ast = parse_one(b"a|[bc]");
        assert!(matches!(ast, Ast::Alt(_)));
    }

    #[test]
    fn duplicate_single_byte_alt_still_coalesces() {
        let ast = parse_one(b"a|a");
        match ast {
            Ast::Class(s) => {
                assert!(s.contains(b'a'));
                assert_eq!(s.len(), 1);
            }
            other => panic!("expected Class, got {other:?}"),
        }
    }

    fn find_alt(ast: &Ast) -> Option<&[Ast]> {
        match ast {
            Ast::Alt(branches) => Some(branches),
            Ast::Concat(items) => items.iter().find_map(find_alt),
            _ => None,
        }
    }

    #[test]
    fn unicode_case_folding_compiles_to_alternation() {
        let ast = parse_one(b"(?i)\xc3\xa9");
        let branches = find_alt(&ast).unwrap_or_else(|| {
            panic!("expected an alternation for multi-byte case folding, got {ast:?}")
        });
        assert_eq!(branches.len(), 2, "é has two case forms: é and É");
    }

    #[test]
    fn regression_named_group_alignment_unclosed_and_limits() {
        assert!(
            parse(b"(?<").is_err(),
            "unclosed group name must error, not panic"
        );
        assert!(
            parse(b"ab{65536}").is_err(),
            "over-budget repetition must be rejected"
        );
        let deeply_nested = b"(".repeat(300);
        assert!(
            parse(&deeply_nested).is_err(),
            "deep nesting must be rejected"
        );

        let parsed = parse(b"(a)(?<x>b)").unwrap();
        assert_eq!(parsed.groups, 2);
        assert_eq!(parsed.names, vec![String::new(), String::from("x")]);
    }
}
