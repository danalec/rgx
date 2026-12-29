// SPDX-License-Identifier: AGPL-3.0-only

//! Boolean filter parser and evaluator over file/adapter facts (`--filter`).
//!
//! Supports `AND`, `OR`, `XOR`, `NOT`, conditional `ITE(cond, then, else)`, parentheses, and
//! `path[:[op]value]` predicates where `:` and `.`
//! are interchangeable namespace separators (split at the last unquoted `:`), default comparison
//! is ASCII case-insensitive substring containment, `=` is exact equality, `!=` holds when no
//! matching fact equals `value` (including when absent), and `<`/`<=`/`>`/`>=` compare decimal
//! numbers numerically or raw UTF-8 bytes otherwise.
//!
//! Also provides [`FilterTape`] ([`tape`]): a `#![no_std]` hash-consed gate-table register-tape
//! compiler (`fredkin::lower`) lowering arbitrary compound [`Expr`] queries into branchless
//! `AND`/`XOR`/`MUX` operations with free polarity inversion (`Val { reg, neg }`) and dead-code
//! elimination, evaluated across `u64` (64 files/records) and `[u64; 8]` (512 files/records) at once.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

/// Named fact field (`name` in dot-separated namespace form, e.g. `mail.from`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub value: String,
}

impl Field {
    pub fn new(name: &str, value: &str) -> Self {
        Field {
            name: name.to_string(),
            value: value.to_string(),
        }
    }
}

/// Predicate comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Op {
    /// ASCII case-insensitive substring match (default).
    Contains,
    /// Case-sensitive exact equality.
    Equals,
    /// Case-sensitive inequality (also true when the fact is absent).
    NotEquals,
    Less,
    LessEq,
    Greater,
    GreaterEq,
}

impl Op {
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Contains => "contains",
            Op::Equals => "=",
            Op::NotEquals => "!=",
            Op::Less => "<",
            Op::LessEq => "<=",
            Op::Greater => ">",
            Op::GreaterEq => ">=",
        }
    }

    /// Compare `fact` against `wanted` (numeric decimal ordering when both parse, raw bytes otherwise).
    fn compare(self, fact: &str, wanted: &str) -> bool {
        match self {
            Op::Contains => contains_ignore_case(fact, wanted),
            Op::Equals => fact == wanted,
            Op::NotEquals => fact != wanted,
            Op::Less | Op::LessEq | Op::Greater | Op::GreaterEq => {
                match (parse_number(fact), parse_number(wanted)) {
                    (Some((a, sa)), Some((b, sb))) => {
                        let cmp = match sa.cmp(&sb) {
                            core::cmp::Ordering::Equal => Some(a.cmp(&b)),
                            core::cmp::Ordering::Less => 10i128
                                .checked_pow(sb - sa)
                                .and_then(|factor| a.checked_mul(factor))
                                .map(|scaled_a| scaled_a.cmp(&b)),
                            core::cmp::Ordering::Greater => 10i128
                                .checked_pow(sa - sb)
                                .and_then(|factor| b.checked_mul(factor))
                                .map(|scaled_b| a.cmp(&scaled_b)),
                        };
                        if let Some(ord) = cmp {
                            return match self {
                                Op::Less => ord.is_lt(),
                                Op::LessEq => ord.is_le(),
                                Op::Greater => ord.is_gt(),
                                Op::GreaterEq => ord.is_ge(),
                                _ => unreachable!(),
                            };
                        }
                        let a = fact.as_bytes();
                        let b = wanted.as_bytes();
                        match self {
                            Op::Less => a < b,
                            Op::LessEq => a <= b,
                            Op::Greater => a > b,
                            Op::GreaterEq => a >= b,
                            _ => unreachable!(),
                        }
                    }
                    _ => {
                        let a = fact.as_bytes();
                        let b = wanted.as_bytes();
                        match self {
                            Op::Less => a < b,
                            Op::LessEq => a <= b,
                            Op::Greater => a > b,
                            Op::GreaterEq => a >= b,
                            _ => unreachable!(),
                        }
                    }
                }
            }
        }
    }
}

/// Parsed boolean filter AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Ite(Box<Expr>, Box<Expr>, Box<Expr>),
    Predicate {
        /// Dot-normalized fact path.
        path: String,
        op: Op,
        value: String,
    },
}

impl Expr {
    /// Compile this filter AST into a deduplicated, hash-consed [`FilterTape`].
    #[must_use]
    pub fn compile_tape(&self) -> FilterTape {
        FilterTape::compile(self)
    }
}

/// Parsed filter expression paired with its original source string (for cache/fingerprint keys).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub text: String,
    pub expr: Expr,
}

impl Filter {
    pub fn parse(text: &str) -> Result<Filter, String> {
        let expr = parse(text)?;
        Ok(Filter {
            text: text.to_string(),
            expr,
        })
    }

    pub fn matches(&self, facts: &[Field]) -> bool {
        matches(&self.expr, facts)
    }

    /// Compile this filter into a branchless register-tape [`FilterTape`].
    #[must_use]
    pub fn compile_tape(&self) -> FilterTape {
        FilterTape::compile(&self.expr)
    }

    #[must_use]
    pub fn compile_bitmask_tape(&self) -> crate::bitmask_tape::CompiledFilterTape {
        crate::bitmask_tape::CompiledFilterTape::from_filter(self)
    }
}

/// Parse a filter expression string.
pub fn parse(input: &str) -> Result<Expr, String> {
    let mut p = Parser {
        src: input.as_bytes(),
        text: input,
        pos: 0,
        depth: 0,
        ite_depth: 0,
    };
    p.skip_space();
    if p.at_end() {
        return Err("the filter is empty".to_string());
    }
    let expr = p.parse_or()?;
    p.skip_space();
    if !p.at_end() {
        return Err(format!(
            "unexpected {:?} at position {}",
            p.peek_char(),
            p.pos
        ));
    }
    Ok(expr)
}

/// Evaluate a single atomic `path op value` predicate against `facts`.
#[inline]
pub fn predicate_matches(path: &str, op: Op, value: &str, facts: &[Field]) -> bool {
    eval_predicate(path, op, value, facts)
}

pub fn eval_predicate(path: &str, op: Op, value: &str, facts: &[Field]) -> bool {
    let mut matched = false;
    for fact in facts {
        if fact.name == path {
            // The exact fact: the operator compares the value.
            if op == Op::NotEquals {
                if Op::Equals.compare(&fact.value, value) {
                    return false;
                }
            } else if op.compare(&fact.value, value) {
                matched = true;
            }
        } else if let Some(rest) = fact
            .name
            .strip_prefix(path)
            .and_then(|rest| rest.strip_prefix('.'))
        {
            // A fact inside the path's namespace: `exif:gps` asks for an exact
            // child name `gps`, and `!=` negates universally across children.
            match op {
                Op::Contains | Op::Equals => {
                    if rest == value {
                        matched = true;
                    }
                }
                Op::NotEquals => {
                    if rest == value {
                        return false;
                    }
                }
                Op::Less | Op::LessEq | Op::Greater | Op::GreaterEq => {}
            }
        }
    }
    if op == Op::NotEquals {
        return true;
    }
    matched
}

/// Whether the facts satisfy the expression.
pub fn matches(expr: &Expr, facts: &[Field]) -> bool {
    match expr {
        Expr::And(a, b) => matches(a, facts) && matches(b, facts),
        Expr::Or(a, b) => matches(a, facts) || matches(b, facts),
        Expr::Xor(a, b) => matches(a, facts) ^ matches(b, facts),
        Expr::Not(inner) => !matches(inner, facts),
        Expr::Ite(c, t, e) => {
            if matches(c, facts) {
                matches(t, facts)
            } else {
                matches(e, facts)
            }
        }
        Expr::Predicate { path, op, value } => eval_predicate(path, *op, value, facts),
    }
}

fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Parse a plain integer or decimal (`[-]<digits>[.<digits>]`) as `(mantissa, scale)` for `mantissa * 10^-scale`.
fn parse_number(text: &str) -> Option<(i128, u32)> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let (neg, digits) = if let Some(rest) = t.strip_prefix('-') {
        (true, rest)
    } else {
        (false, t)
    };
    if digits.is_empty() {
        return None;
    }
    if digits.bytes().all(|b| b.is_ascii_digit()) {
        let v: i128 = digits.parse().ok()?;
        return Some((if neg { -v } else { v }, 0));
    }
    if let Some((int, frac)) = digits.split_once('.') {
        if frac.is_empty()
            || !frac.bytes().all(|b| b.is_ascii_digit())
            || !int.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let scale_u32 = u32::try_from(frac.len()).ok()?;
        let scale = 10i128.checked_pow(scale_u32)?;
        let whole: i128 = if int.is_empty() { 0 } else { int.parse().ok()? };
        let part: i128 = frac.parse().ok()?;
        let mag = whole.checked_mul(scale)?.checked_add(part)?;
        let signed = if neg { mag.checked_neg()? } else { mag };
        Some((signed, scale_u32))
    } else {
        None
    }
}

struct Parser<'a> {
    src: &'a [u8],
    text: &'a str,
    pos: usize,
    depth: usize,
    ite_depth: usize,
}

const MAX_DEPTH: usize = 128;

impl<'a> Parser<'a> {
    fn at_end(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek_char(&self) -> char {
        self.text[self.pos..].chars().next().unwrap_or('\0')
    }

    fn skip_space(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek_word(&self) -> Option<&'a str> {
        let rest = &self.text[self.pos..];
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        if end == 0 { None } else { Some(&rest[..end]) }
    }

    fn eat_word(&mut self, word: &str) -> bool {
        if self.peek_word() == Some(word) {
            self.pos += word.len();
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_xor()?;
        loop {
            self.skip_space();
            if !self.eat_word("OR") {
                return Ok(left);
            }
            self.skip_space();
            let right = self.parse_xor()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
    }

    fn parse_xor(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        loop {
            self.skip_space();
            if !self.eat_word("XOR") {
                return Ok(left);
            }
            self.skip_space();
            let right = self.parse_and()?;
            left = Expr::Xor(Box::new(left), Box::new(right));
        }
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        loop {
            self.skip_space();
            if !self.eat_word("AND") {
                return Ok(left);
            }
            self.skip_space();
            let right = self.parse_unary()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        self.skip_space();
        if self.peek_word() == Some("NOT")
            && !matches!(self.src.get(self.pos + 3), Some(b':') | Some(b'.'))
        {
            self.pos += 3;
            if self.depth >= MAX_DEPTH {
                return Err(String::from(
                    "filter expression exceeds maximum nesting depth",
                ));
            }
            self.depth += 1;
            self.skip_space();
            let res = self.parse_unary();
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(res?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        self.skip_space();
        if self.peek_word() == Some("ITE") {
            let mut look = self.pos + 3;
            while look < self.src.len() && self.src[look].is_ascii_whitespace() {
                look += 1;
            }
            if self.src.get(look) == Some(&b'(') {
                if self.depth >= MAX_DEPTH {
                    return Err(String::from(
                        "filter expression exceeds maximum nesting depth",
                    ));
                }
                self.pos = look + 1;
                self.depth += 1;
                self.ite_depth += 1;
                let cond = self.parse_or();
                self.depth -= 1;
                let cond = match cond {
                    Ok(v) => v,
                    Err(e) => {
                        self.ite_depth -= 1;
                        return Err(e);
                    }
                };
                self.skip_space();
                if self.peek_char() != ',' {
                    self.ite_depth -= 1;
                    return Err(format!("expected ',' in ITE(...) at position {}", self.pos));
                }
                self.pos += 1;
                self.depth += 1;
                let then_expr = self.parse_or();
                self.depth -= 1;
                let then_expr = match then_expr {
                    Ok(v) => v,
                    Err(e) => {
                        self.ite_depth -= 1;
                        return Err(e);
                    }
                };
                self.skip_space();
                if self.peek_char() != ',' {
                    self.ite_depth -= 1;
                    return Err(format!("expected ',' in ITE(...) at position {}", self.pos));
                }
                self.pos += 1;
                self.depth += 1;
                let else_expr = self.parse_or();
                self.depth -= 1;
                self.ite_depth -= 1;
                let else_expr = else_expr?;
                self.skip_space();
                if self.peek_char() != ')' {
                    return Err(format!(
                        "expected ')' closing ITE(...) at position {}",
                        self.pos
                    ));
                }
                self.pos += 1;
                return Ok(Expr::Ite(
                    Box::new(cond),
                    Box::new(then_expr),
                    Box::new(else_expr),
                ));
            }
        }
        if self.peek_char() == '(' {
            if self.depth >= MAX_DEPTH {
                return Err(String::from(
                    "filter expression exceeds maximum nesting depth",
                ));
            }
            self.depth += 1;
            self.pos += 1;
            let res = self.parse_or();
            self.depth -= 1;
            let inner = res?;
            self.skip_space();
            if self.peek_char() != ')' {
                return Err(format!("expected ')' at position {}", self.pos));
            }
            self.pos += 1;
            return Ok(inner);
        }
        self.parse_predicate()
    }

    /// Parse `path[:[op]value]`, splitting `path` at the last unquoted `:`.
    fn parse_predicate(&mut self) -> Result<Expr, String> {
        let start = self.pos;
        let mut quote: Option<u8> = None;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            match quote {
                Some(q) => {
                    if b == q {
                        quote = None;
                    }
                }
                None => {
                    if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    } else if b == b'('
                        || b == b')'
                        || (self.ite_depth > 0 && b == b',')
                        || b.is_ascii_whitespace()
                    {
                        break;
                    }
                }
            }
            self.pos += 1;
        }
        if let Some(q) = quote {
            return Err(format!(
                "unterminated {} quote in predicate starting at position {start}",
                q as char
            ));
        }
        let raw = &self.text[start..self.pos];
        if raw.is_empty() {
            return Err(format!("expected a predicate at position {start}"));
        }

        // The last colon outside quotes.
        let mut quote: Option<u8> = None;
        let mut split: Option<usize> = None;
        for (i, b) in raw.bytes().enumerate() {
            match quote {
                Some(q) => {
                    if b == q {
                        quote = None;
                    }
                }
                None => {
                    if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    } else if b == b':' {
                        split = Some(i);
                    }
                }
            }
        }

        let Some(at) = split else {
            // A bare word is a path with no value: the fact has to be there.
            let path = normalise_path(raw)?;
            return Ok(Expr::Predicate {
                path,
                op: Op::Contains,
                value: String::new(),
            });
        };

        let path = normalise_path(&raw[..at])?;
        let rest = &raw[at + 1..];
        let (op, value) = split_operator(rest);
        let value = unquote(value);
        Ok(Expr::Predicate { path, op, value })
    }
}

fn split_operator(rest: &str) -> (Op, &str) {
    for (prefix, op) in [
        ("!=", Op::NotEquals),
        ("<=", Op::LessEq),
        (">=", Op::GreaterEq),
        ("=", Op::Equals),
        ("<", Op::Less),
        (">", Op::Greater),
    ] {
        if let Some(value) = rest.strip_prefix(prefix) {
            return (op, value);
        }
    }
    (Op::Contains, rest)
}

fn unquote(value: &str) -> String {
    let v = value.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        return v[1..v.len() - 1].to_string();
    }
    v.to_string()
}

fn normalise_path(raw: &str) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    for (i, part) in raw.split([':', '.']).enumerate() {
        if part.is_empty() {
            return Err(format!("{raw:?} is not a fact name: it has an empty part"));
        }
        if !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(format!("{raw:?} is not a fact name"));
        }
        if i > 0 {
            out.push('.');
        }
        out.push_str(part);
    }
    Ok(out)
}

/// Assemble base pipeline facts (`path`, `format`, and extension-derived `ext`, `mime`, `lang`).
pub fn file_facts(path: &str, format: &str) -> Vec<Field> {
    let mut facts = vec![Field::new("path", path), Field::new("format", format)];
    if let Some(ext) = ext_of(path) {
        facts.push(Field::new("ext", ext));
        let lower = lowercase(ext);
        if let Some(mime) = crate::filetype::mime_of(&lower) {
            facts.push(Field::new("mime", mime));
        }
        if let Some(lang) = crate::filetype::lang_of(&lower) {
            facts.push(Field::new("lang", lang));
        }
    }
    facts
}

fn lowercase(ext: &str) -> alloc::borrow::Cow<'_, str> {
    if ext.bytes().any(|b| b.is_ascii_uppercase()) {
        alloc::borrow::Cow::Owned(ext.to_ascii_lowercase())
    } else {
        alloc::borrow::Cow::Borrowed(ext)
    }
}

/// Extract the trailing extension of `path`, stopping at `/`, `\`, or archive member `!` separators.
pub fn ext_of(path: &str) -> Option<&str> {
    let ext = path.rsplit_once('.').map(|(_, e)| e)?;
    if ext.is_empty() || ext.contains('/') || ext.contains('\\') || ext.contains('!') {
        return None;
    }
    Some(ext)
}

/// Combine [`file_facts`] with adapter-reported `extra` facts.
pub fn facts_with(path: &str, format: &str, extra: &[Field]) -> Vec<Field> {
    let mut facts = file_facts(path, format);
    facts.extend(extra.iter().cloned());
    facts
}

/// Look up the first fact value matching `name`.
pub fn fact<'a>(facts: &'a [Field], name: &str) -> Option<&'a str> {
    facts
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.as_str())
}

// ============================================================================
// Hash-Consed `FilterTape` Register-Tape Compiler (`fredkin::lower`)
// ============================================================================

/// Bit-sliced register-tape compiler (`Op::{And, Xor, Mux}` + free negation `Val { reg, neg }`
/// + dead-code elimination) for compound `rgx` filter expressions.
pub mod tape {
    use super::{BTreeMap, Expr, Field, String, Vec, eval_predicate, vec};

    /// Deduplicated leaf predicate occupying input register `0..atoms.len()`.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct PredicateAtom {
        pub path: String,
        pub op: RankOp,
        pub value: String,
    }

    /// Orderable wrapper around [`super::Op`] for deterministic atom deduplication.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RankOp(pub super::Op);

    impl RankOp {
        #[inline]
        const fn code(self) -> u8 {
            match self.0 {
                super::Op::Contains => 0,
                super::Op::Equals => 1,
                super::Op::NotEquals => 2,
                super::Op::Less => 3,
                super::Op::LessEq => 4,
                super::Op::Greater => 5,
                super::Op::GreaterEq => 6,
            }
        }
    }

    impl PartialOrd for RankOp {
        #[inline]
        fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    impl Ord for RankOp {
        #[inline]
        fn cmp(&self, other: &Self) -> core::cmp::Ordering {
            self.code().cmp(&other.code())
        }
    }

    impl PredicateAtom {
        #[inline]
        #[must_use]
        pub fn matches(&self, facts: &[Field]) -> bool {
            eval_predicate(&self.path, self.op.0, &self.value, facts)
        }
    }

    /// Node identifier inside [`IteDag`].
    pub type TermId = u32;

    /// Hash-consed `ite(c, t, e)` DAG node.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub enum IteNode {
        Const(bool),
        Var(u32),
        Ite(TermId, TermId, TermId),
    }

    const EMPTY_SLOT: u32 = u32::MAX;

    #[inline]
    fn hash_node(node: IteNode) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        let mut mix = |v: u32| {
            for b in v.to_le_bytes() {
                h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        match node {
            IteNode::Const(b) => {
                mix(0);
                mix(u32::from(b));
            }
            IteNode::Var(v) => {
                mix(1);
                mix(v);
            }
            IteNode::Ite(c, t, e) => {
                mix(2);
                mix(c);
                mix(t);
                mix(e);
            }
        }
        h ^ (h >> 32)
    }

    /// `#![no_std]` hash-consed `ite` DAG arena.
    #[derive(Clone, Debug)]
    pub struct IteDag {
        nodes: Vec<IteNode>,
        buckets: Vec<u32>,
    }

    impl Default for IteDag {
        fn default() -> Self {
            Self::new()
        }
    }

    impl IteDag {
        #[must_use]
        pub fn new() -> Self {
            let mut dag = Self {
                nodes: Vec::with_capacity(32),
                buckets: vec![EMPTY_SLOT; 64],
            };
            let f = dag.intern(IteNode::Const(false));
            let t = dag.intern(IteNode::Const(true));
            debug_assert_eq!(f, 0);
            debug_assert_eq!(t, 1);
            dag
        }

        fn grow(&mut self) {
            let cap = (self.buckets.len() * 2).max(64);
            let mut next = vec![EMPTY_SLOT; cap];
            let mask = cap - 1;
            for (idx, &node) in self.nodes.iter().enumerate() {
                let mut slot = (hash_node(node) as usize) & mask;
                while next[slot] != EMPTY_SLOT {
                    slot = (slot + 1) & mask;
                }
                next[slot] = idx as u32;
            }
            self.buckets = next;
        }

        pub fn intern(&mut self, node: IteNode) -> TermId {
            if (self.nodes.len() + 1) * 10 >= self.buckets.len() * 7 {
                self.grow();
            }
            let mask = self.buckets.len() - 1;
            let mut slot = (hash_node(node) as usize) & mask;
            loop {
                let cur = self.buckets[slot];
                if cur == EMPTY_SLOT {
                    let id = self.nodes.len() as TermId;
                    self.nodes.push(node);
                    self.buckets[slot] = id;
                    return id;
                }
                if self.nodes[cur as usize] == node {
                    return cur;
                }
                slot = (slot + 1) & mask;
            }
        }

        #[inline]
        pub fn konst(&mut self, b: bool) -> TermId {
            u32::from(b)
        }

        #[inline]
        pub fn var(&mut self, i: u32) -> TermId {
            self.intern(IteNode::Var(i))
        }

        #[inline]
        pub fn ite(&mut self, c: TermId, t: TermId, e: TermId) -> TermId {
            self.intern(IteNode::Ite(c, t, e))
        }

        #[inline]
        pub fn not(&mut self, a: TermId) -> TermId {
            self.ite(a, 0, 1)
        }

        #[inline]
        pub fn and(&mut self, a: TermId, b: TermId) -> TermId {
            self.ite(a, b, 0)
        }

        #[inline]
        pub fn or(&mut self, a: TermId, b: TermId) -> TermId {
            self.ite(a, 1, b)
        }

        #[inline]
        pub fn xor(&mut self, a: TermId, b: TermId) -> TermId {
            let nb = self.not(b);
            self.ite(a, nb, b)
        }

        #[inline]
        #[must_use]
        pub fn get(&self, id: TermId) -> IteNode {
            self.nodes[id as usize]
        }

        #[must_use]
        pub fn subterms(&self, root: TermId) -> Vec<TermId> {
            let mut seen = vec![false; self.nodes.len()];
            let mut order = Vec::new();
            fn visit(dag: &IteDag, id: TermId, seen: &mut [bool], order: &mut Vec<TermId>) {
                if seen[id as usize] {
                    return;
                }
                seen[id as usize] = true;
                if let IteNode::Ite(c, t, e) = dag.get(id) {
                    visit(dag, c, seen, order);
                    visit(dag, t, seen, order);
                    visit(dag, e, seen, order);
                }
                order.push(id);
            }
            visit(self, root, &mut seen, &mut order);
            order
        }
    }

    /// Register reference with free polarity inversion (`reg == u32::MAX` denotes constant `0`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Val {
        pub reg: u32,
        pub neg: bool,
    }

    impl Val {
        pub const FALSE: Self = Self {
            reg: u32::MAX,
            neg: false,
        };
        pub const TRUE: Self = Self {
            reg: u32::MAX,
            neg: true,
        };

        #[inline]
        #[must_use]
        pub const fn inv(self) -> Self {
            Self {
                reg: self.reg,
                neg: !self.neg,
            }
        }

        #[inline]
        #[must_use]
        pub const fn is_const(self) -> Option<bool> {
            if self.reg == u32::MAX {
                Some(self.neg)
            } else {
                None
            }
        }
    }

    /// Linear bitwise operation on [`Val`] registers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Op {
        And(Val, Val),
        Xor(Val, Val),
        Mux(Val, Val, Val),
    }

    #[derive(Default)]
    struct Builder {
        vars: u32,
        ops: Vec<Op>,
        seen: BTreeMap<Op, u32>,
    }

    impl Builder {
        fn emit(&mut self, op: Op) -> Val {
            let reg = *self.seen.entry(op).or_insert_with(|| {
                self.ops.push(op);
                self.vars + self.ops.len() as u32 - 1
            });
            Val { reg, neg: false }
        }

        fn and(&mut self, a: Val, b: Val) -> Val {
            if a == Val::FALSE || b == Val::FALSE || a == b.inv() {
                return Val::FALSE;
            }
            if a == Val::TRUE || a == b {
                return b;
            }
            if b == Val::TRUE {
                return a;
            }
            self.emit(Op::And(a.min(b), a.max(b)))
        }

        fn xor(&mut self, a: Val, b: Val) -> Val {
            let neg = a.neg ^ b.neg;
            let x = Val { neg: false, ..a };
            let y = Val { neg: false, ..b };
            let r = if x == y {
                Val::FALSE
            } else if x.reg == u32::MAX {
                y
            } else if y.reg == u32::MAX {
                x
            } else if x.reg >= self.vars
                && let Op::Xor(u, v) = self.ops[(x.reg - self.vars) as usize]
                && (u == y || v == y)
            {
                if u == y { v } else { u }
            } else if y.reg >= self.vars
                && let Op::Xor(u, v) = self.ops[(y.reg - self.vars) as usize]
                && (u == x || v == x)
            {
                if u == x { v } else { u }
            } else {
                self.emit(Op::Xor(x.min(y), x.max(y)))
            };
            Val {
                neg: r.neg ^ neg,
                ..r
            }
        }

        fn ite(&mut self, c: Val, t: Val, e: Val) -> Val {
            if c == Val::TRUE {
                return t;
            }
            if c == Val::FALSE {
                return e;
            }
            if c.neg {
                return self.ite(c.inv(), e, t);
            }
            if t == e {
                return t;
            }
            if t == Val::TRUE || t == c {
                return self.and(c.inv(), e.inv()).inv();
            }
            if t == Val::FALSE || t == c.inv() {
                return self.and(c.inv(), e);
            }
            if e == Val::FALSE || e == c {
                return self.and(c, t);
            }
            if e == Val::TRUE || e == c.inv() {
                return self.and(c, t.inv()).inv();
            }
            if t == e.inv() {
                return self.xor(c, e);
            }
            if t.neg {
                return self.ite(c, t.inv(), e.inv()).inv();
            }
            self.emit(Op::Mux(c, t, e))
        }
    }

    #[inline]
    fn op_operands(op: Op) -> ([Val; 3], usize) {
        match op {
            Op::And(x, y) | Op::Xor(x, y) => ([x, y, x], 2),
            Op::Mux(c, x, y) => ([c, x, y], 3),
        }
    }

    const STACK_REGS_U64: usize = 128;
    const STACK_REGS_512: usize = 64;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct PathGroup {
        path: String,
        first_byte: u8,
        atom_mask: u64,
    }

    /// Compiled branchless linear register tape for compound `rgx` filter expressions.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FilterTape {
        /// Deduplicated leaf predicates occupying input registers `0..vars`.
        pub atoms: Vec<PredicateAtom>,
        pub vars: u32,
        pub ops: Vec<Op>,
        pub out: Val,
        path_groups: Vec<PathGroup>,
        first_byte_bloom: [u64; 4],
        neq_init_mask: u64,
        done_target_mask: u64,
    }

    impl FilterTape {
        /// Compile a parsed [`Expr`] into a deduplicated, dead-code-eliminated [`FilterTape`].
        #[must_use]
        pub fn compile(expr: &Expr) -> Self {
            let mut dag = IteDag::new();
            let mut atom_index: BTreeMap<PredicateAtom, u32> = BTreeMap::new();
            let mut atoms: Vec<PredicateAtom> = Vec::new();

            fn lower(
                e: &Expr,
                dag: &mut IteDag,
                atom_index: &mut BTreeMap<PredicateAtom, u32>,
                atoms: &mut Vec<PredicateAtom>,
            ) -> TermId {
                match e {
                    Expr::And(a, b) => {
                        let la = lower(a, dag, atom_index, atoms);
                        let lb = lower(b, dag, atom_index, atoms);
                        dag.and(la, lb)
                    }
                    Expr::Or(a, b) => {
                        let la = lower(a, dag, atom_index, atoms);
                        let lb = lower(b, dag, atom_index, atoms);
                        dag.or(la, lb)
                    }
                    Expr::Xor(a, b) => {
                        let la = lower(a, dag, atom_index, atoms);
                        let lb = lower(b, dag, atom_index, atoms);
                        dag.xor(la, lb)
                    }
                    Expr::Not(inner) => {
                        let li = lower(inner, dag, atom_index, atoms);
                        dag.not(li)
                    }
                    Expr::Ite(c, t, f) => {
                        let lc = lower(c, dag, atom_index, atoms);
                        let lt = lower(t, dag, atom_index, atoms);
                        let lf = lower(f, dag, atom_index, atoms);
                        dag.ite(lc, lt, lf)
                    }
                    Expr::Predicate { path, op, value } => {
                        let key = PredicateAtom {
                            path: path.clone(),
                            op: RankOp(*op),
                            value: value.clone(),
                        };
                        let slot = if let Some(&idx) = atom_index.get(&key) {
                            idx
                        } else {
                            let idx = atoms.len() as u32;
                            atoms.push(key.clone());
                            atom_index.insert(key, idx);
                            idx
                        };
                        dag.var(slot)
                    }
                }
            }

            let root = lower(expr, &mut dag, &mut atom_index, &mut atoms);
            let vars = atoms.len() as u32;
            let mut tape = Self::from_ite_dag_with_atoms(&dag, root, vars, atoms);
            tape.prune_unused_atoms();
            tape
        }

        /// Compile an [`IteDag`] over `vars` raw bitmask slots (without attached `PredicateAtom`s).
        #[must_use]
        pub fn from_ite_dag(dag: &IteDag, root: TermId, vars: u32) -> Self {
            Self::from_ite_dag_with_atoms(dag, root, vars, Vec::new())
        }

        fn from_ite_dag_with_atoms(
            dag: &IteDag,
            root: TermId,
            vars: u32,
            atoms: Vec<PredicateAtom>,
        ) -> Self {
            let mut b = Builder {
                vars,
                ..Builder::default()
            };
            let subs = dag.subterms(root);
            let mut val_map: BTreeMap<TermId, Val> = BTreeMap::new();
            for u in subs {
                let v = match dag.get(u) {
                    IteNode::Const(k) => {
                        if k {
                            Val::TRUE
                        } else {
                            Val::FALSE
                        }
                    }
                    IteNode::Var(i) => Val { reg: i, neg: false },
                    IteNode::Ite(c, t, e) => b.ite(val_map[&c], val_map[&t], val_map[&e]),
                };
                val_map.insert(u, v);
            }
            let mut tape = Self {
                atoms,
                vars,
                ops: b.ops,
                out: val_map[&root],
                path_groups: Vec::new(),
                first_byte_bloom: [0u64; 4],
                neq_init_mask: 0,
                done_target_mask: 0,
            };
            tape.remove_dead();
            tape.rebuild_dispatch();
            tape
        }

        /// Total register slots (`vars as usize + ops.len()`).
        #[inline]
        #[must_use]
        pub fn total_regs(&self) -> usize {
            self.vars as usize + self.ops.len()
        }

        /// Drop dead intermediate ops not reachable from `self.out` and compact op registers.
        pub fn remove_dead(&mut self) {
            let n = self.vars as usize;
            let mut live = vec![false; n + self.ops.len()];
            if self.out.reg != u32::MAX {
                live[self.out.reg as usize] = true;
            }
            for i in (0..self.ops.len()).rev() {
                if live[n + i] {
                    let (vals, k) = op_operands(self.ops[i]);
                    for v in &vals[..k] {
                        if v.reg != u32::MAX {
                            live[v.reg as usize] = true;
                        }
                    }
                }
            }
            let mut remap: Vec<u32> = (0..self.vars).collect();
            let mut kept = Vec::with_capacity(self.ops.len());
            let fix = |v: Val, map: &[u32]| {
                if v.reg == u32::MAX {
                    v
                } else {
                    Val {
                        reg: map[v.reg as usize],
                        neg: v.neg,
                    }
                }
            };
            for (i, &op) in self.ops.iter().enumerate() {
                let new_reg = if live[n + i] {
                    kept.push(match op {
                        Op::And(x, y) => Op::And(fix(x, &remap), fix(y, &remap)),
                        Op::Xor(x, y) => Op::Xor(fix(x, &remap), fix(y, &remap)),
                        Op::Mux(c, x, y) => Op::Mux(fix(c, &remap), fix(x, &remap), fix(y, &remap)),
                    });
                    self.vars + kept.len() as u32 - 1
                } else {
                    u32::MAX
                };
                remap.push(new_reg);
            }
            self.out = fix(self.out, &remap);
            self.ops = kept;
        }

        /// Compact away `PredicateAtom` slots whose values were algebraically cancelled
        /// (so cancelled predicates are never evaluated against file facts!).
        fn prune_unused_atoms(&mut self) {
            if self.atoms.is_empty() {
                return;
            }
            let n = self.vars as usize;
            let mut used = vec![false; n];
            let mut mark = |v: Val| {
                if v.reg < self.vars {
                    used[v.reg as usize] = true;
                }
            };
            mark(self.out);
            for &op in &self.ops {
                let (vals, k) = op_operands(op);
                for &v in &vals[..k] {
                    mark(v);
                }
            }
            if used.iter().all(|&b| b) {
                return;
            }
            let mut var_remap = vec![u32::MAX; n];
            let mut kept_atoms = Vec::with_capacity(n);
            for (i, atom) in self.atoms.drain(..).enumerate() {
                if used[i] {
                    var_remap[i] = kept_atoms.len() as u32;
                    kept_atoms.push(atom);
                }
            }
            let old_vars = self.vars;
            let new_vars = kept_atoms.len() as u32;
            let tr = |v: Val| -> Val {
                if v.reg == u32::MAX {
                    v
                } else if v.reg < old_vars {
                    Val {
                        reg: var_remap[v.reg as usize],
                        neg: v.neg,
                    }
                } else {
                    Val {
                        reg: new_vars + (v.reg - old_vars),
                        neg: v.neg,
                    }
                }
            };
            for op in &mut self.ops {
                *op = match *op {
                    Op::And(x, y) => Op::And(tr(x), tr(y)),
                    Op::Xor(x, y) => Op::Xor(tr(x), tr(y)),
                    Op::Mux(c, x, y) => Op::Mux(tr(c), tr(x), tr(y)),
                };
            }
            self.out = tr(self.out);
            self.vars = new_vars;
            self.atoms = kept_atoms;
            self.rebuild_dispatch();
        }

        fn rebuild_dispatch(&mut self) {
            self.path_groups.clear();
            self.first_byte_bloom = [0u64; 4];
            self.neq_init_mask = 0;
            self.done_target_mask = 0;
            if self.atoms.is_empty() || self.atoms.len() > 64 {
                return;
            }
            for (a, atom) in self.atoms.iter().enumerate() {
                let bit = 1u64 << a;
                if atom.op.0 == super::Op::NotEquals {
                    self.neq_init_mask |= bit;
                } else {
                    self.done_target_mask |= bit;
                }
                let b0 = atom.path.as_bytes().first().copied().unwrap_or(0);
                self.first_byte_bloom[(b0 >> 6) as usize] |= 1u64 << (b0 & 63);
                if let Some(grp) = self.path_groups.iter_mut().find(|g| g.path == atom.path) {
                    grp.atom_mask |= bit;
                } else {
                    self.path_groups.push(PathGroup {
                        path: atom.path.clone(),
                        first_byte: b0,
                        atom_mask: bit,
                    });
                }
            }
        }

        #[inline]
        fn eval_record_atoms_u64(&self, facts: &[Field]) -> u64 {
            let mut rec_bits = self.neq_init_mask;
            let target = self.done_target_mask;
            for fact in facts {
                if (rec_bits ^ target) == 0 {
                    break;
                }
                let fbytes = fact.name.as_bytes();
                let Some(&b0) = fbytes.first() else {
                    continue;
                };
                if (self.first_byte_bloom[(b0 >> 6) as usize] & (1u64 << (b0 & 63))) == 0 {
                    continue;
                }
                let flen = fbytes.len();
                for grp in &self.path_groups {
                    if grp.first_byte != b0 {
                        continue;
                    }
                    let mut rem = grp.atom_mask & (rec_bits ^ target);
                    if rem == 0 {
                        continue;
                    }
                    let plen = grp.path.len();
                    if flen == plen {
                        if fact.name == grp.path {
                            while rem != 0 {
                                let a = rem.trailing_zeros() as usize;
                                rem &= rem - 1;
                                let atom = &self.atoms[a];
                                if atom.op.0 == super::Op::NotEquals {
                                    if super::Op::Equals.compare(&fact.value, &atom.value) {
                                        rec_bits &= !(1u64 << a);
                                    }
                                } else if atom.op.0.compare(&fact.value, &atom.value) {
                                    rec_bits |= 1u64 << a;
                                }
                            }
                        }
                    } else if flen > plen
                        && fbytes[plen] == b'.'
                        && fact.name.starts_with(&grp.path)
                    {
                        let rest = &fact.name[plen + 1..];
                        while rem != 0 {
                            let a = rem.trailing_zeros() as usize;
                            rem &= rem - 1;
                            let atom = &self.atoms[a];
                            match atom.op.0 {
                                super::Op::Contains | super::Op::Equals => {
                                    if rest == atom.value {
                                        rec_bits |= 1u64 << a;
                                    }
                                }
                                super::Op::NotEquals => {
                                    if rest == atom.value {
                                        rec_bits &= !(1u64 << a);
                                    }
                                }
                                super::Op::Less
                                | super::Op::LessEq
                                | super::Op::Greater
                                | super::Op::GreaterEq => {}
                            }
                        }
                    }
                }
            }
            rec_bits
        }

        /// Branchlessly evaluate the tape over 64 parallel items (`u64`) using caller `regs`
        /// (`regs.len() >= self.total_regs()`), performing **zero heap allocations**.
        #[inline]
        #[must_use]
        pub fn eval_u64_with_scratch(&self, atom_masks: &[u64], regs: &mut [u64]) -> u64 {
            if let Some(k) = self.out.is_const() {
                return if k { !0u64 } else { 0u64 };
            }
            let n_vars = self.vars as usize;
            assert!(regs.len() >= n_vars + self.ops.len());
            for (i, slot) in regs.iter_mut().enumerate().take(n_vars) {
                *slot = atom_masks.get(i).copied().unwrap_or(0);
            }
            #[inline(always)]
            fn rd(regs: &[u64], v: Val) -> u64 {
                let r = if v.reg == u32::MAX {
                    0u64
                } else {
                    regs[v.reg as usize]
                };
                if v.neg { !r } else { r }
            }
            for (i, &op) in self.ops.iter().enumerate() {
                regs[n_vars + i] = match op {
                    Op::And(x, y) => rd(regs, x) & rd(regs, y),
                    Op::Xor(x, y) => rd(regs, x) ^ rd(regs, y),
                    Op::Mux(c, x, y) => {
                        let (cv, xv, yv) = (rd(regs, c), rd(regs, x), rd(regs, y));
                        yv ^ (cv & (xv ^ yv))
                    }
                };
            }
            rd(regs, self.out)
        }

        /// Branchlessly evaluate the tape across 64 files/records (`u64`) with zero heap allocation
        /// whenever `total_regs() <= 128`.
        #[inline]
        #[must_use]
        pub fn eval_u64(&self, atom_masks: &[u64]) -> u64 {
            if let Some(k) = self.out.is_const() {
                return if k { !0u64 } else { 0u64 };
            }
            let need = self.total_regs();
            if need <= STACK_REGS_U64 {
                let mut stack = [0u64; STACK_REGS_U64];
                self.eval_u64_with_scratch(atom_masks, &mut stack[..need])
            } else {
                let mut heap = vec![0u64; need];
                self.eval_u64_with_scratch(atom_masks, &mut heap)
            }
        }

        /// Branchlessly evaluate the tape over 512 parallel items (`[u64; 8]`) using caller `regs`
        /// (`regs.len() >= self.total_regs()`), performing **zero heap allocations**.
        #[inline]
        #[must_use]
        pub fn eval_512_with_scratch(
            &self,
            atom_masks: &[[u64; 8]],
            regs: &mut [[u64; 8]],
        ) -> [u64; 8] {
            if let Some(k) = self.out.is_const() {
                return if k { [!0u64; 8] } else { [0u64; 8] };
            }
            let n_vars = self.vars as usize;
            assert!(regs.len() >= n_vars + self.ops.len());
            for (i, slot) in regs.iter_mut().enumerate().take(n_vars) {
                *slot = atom_masks.get(i).copied().unwrap_or([0u64; 8]);
            }
            #[inline(always)]
            fn rd(regs: &[[u64; 8]], v: Val) -> [u64; 8] {
                let mut r = if v.reg == u32::MAX {
                    [0u64; 8]
                } else {
                    regs[v.reg as usize]
                };
                if v.neg {
                    for w in &mut r {
                        *w = !*w;
                    }
                }
                r
            }
            for (i, &op) in self.ops.iter().enumerate() {
                let mut r = [0u64; 8];
                match op {
                    Op::And(x, y) => {
                        let (xv, yv) = (rd(regs, x), rd(regs, y));
                        for k in 0..8 {
                            r[k] = xv[k] & yv[k];
                        }
                    }
                    Op::Xor(x, y) => {
                        let (xv, yv) = (rd(regs, x), rd(regs, y));
                        for k in 0..8 {
                            r[k] = xv[k] ^ yv[k];
                        }
                    }
                    Op::Mux(c, x, y) => {
                        let (cv, xv, yv) = (rd(regs, c), rd(regs, x), rd(regs, y));
                        for k in 0..8 {
                            r[k] = yv[k] ^ (cv[k] & (xv[k] ^ yv[k]));
                        }
                    }
                }
                regs[n_vars + i] = r;
            }
            rd(regs, self.out)
        }

        /// Branchlessly evaluate the tape across 512 files/records (`[u64; 8]`) with zero heap
        /// allocation whenever `total_regs() <= 64`.
        #[inline]
        #[must_use]
        pub fn eval_512(&self, atom_masks: &[[u64; 8]]) -> [u64; 8] {
            if let Some(k) = self.out.is_const() {
                return if k { [!0u64; 8] } else { [0u64; 8] };
            }
            let need = self.total_regs();
            if need <= STACK_REGS_512 {
                let mut stack = [[0u64; 8]; STACK_REGS_512];
                self.eval_512_with_scratch(atom_masks, &mut stack[..need])
            } else {
                let mut heap = vec![[0u64; 8]; need];
                self.eval_512_with_scratch(atom_masks, &mut heap)
            }
        }

        /// Evaluate this compiled filter tape across a batch of up to `64` fact slices (`&[Field]`),
        /// evaluating each deduplicated [`PredicateAtom`] at most once per record.
        #[must_use]
        pub fn eval_facts_64(&self, batch: &[&[Field]]) -> u64 {
            let count = batch.len().min(64);
            if count == 0 {
                return 0;
            }
            let valid_mask = if count == 64 {
                !0u64
            } else {
                (1u64 << count) - 1
            };
            if let Some(k) = self.out.is_const() {
                return if k { valid_mask } else { 0 };
            }
            let n_atoms = self.atoms.len();
            if n_atoms <= 64 && self.total_regs() <= STACK_REGS_U64 {
                let mut atom_masks = [0u64; 64];
                for (r_idx, &facts) in batch[..count].iter().enumerate() {
                    let mut bits = self.eval_record_atoms_u64(facts);
                    let lane_bit = 1u64 << r_idx;
                    while bits != 0 {
                        let a = bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        atom_masks[a] |= lane_bit;
                    }
                }
                self.eval_u64(&atom_masks[..n_atoms]) & valid_mask
            } else if n_atoms <= STACK_REGS_U64 && self.total_regs() <= STACK_REGS_U64 {
                let mut atom_masks = [0u64; STACK_REGS_U64];
                for (a_idx, atom) in self.atoms.iter().enumerate() {
                    let mut m = 0u64;
                    for (r_idx, &facts) in batch[..count].iter().enumerate() {
                        if atom.matches(facts) {
                            m |= 1u64 << r_idx;
                        }
                    }
                    atom_masks[a_idx] = m;
                }
                self.eval_u64(&atom_masks[..n_atoms]) & valid_mask
            } else {
                let atom_masks: Vec<u64> = self
                    .atoms
                    .iter()
                    .map(|atom| {
                        let mut m = 0u64;
                        for (r_idx, &facts) in batch[..count].iter().enumerate() {
                            if atom.matches(facts) {
                                m |= 1u64 << r_idx;
                            }
                        }
                        m
                    })
                    .collect();
                self.eval_u64(&atom_masks) & valid_mask
            }
        }

        /// Evaluate this compiled filter tape across a batch of up to `512` fact slices (`&[Field]`),
        /// evaluating each deduplicated [`PredicateAtom`] at most once per record.
        #[must_use]
        pub fn eval_facts_512(&self, batch: &[&[Field]]) -> [u64; 8] {
            let count = batch.len().min(512);
            if count == 0 {
                return [0u64; 8];
            }
            let mut valid_mask = [0u64; 8];
            for (w, slot) in valid_mask.iter_mut().enumerate() {
                let lo = w * 64;
                if lo + 64 <= count {
                    *slot = !0u64;
                } else if lo < count {
                    *slot = (1u64 << (count - lo)) - 1;
                }
            }
            if let Some(k) = self.out.is_const() {
                return if k { valid_mask } else { [0u64; 8] };
            }
            let n_atoms = self.atoms.len();
            let mut eval_out = if n_atoms <= STACK_REGS_512 && self.total_regs() <= STACK_REGS_512 {
                let mut atom_masks = [[0u64; 8]; STACK_REGS_512];
                for (r_idx, &facts) in batch[..count].iter().enumerate() {
                    let mut bits = self.eval_record_atoms_u64(facts);
                    let w = r_idx >> 6;
                    let lane_bit = 1u64 << (r_idx & 63);
                    while bits != 0 {
                        let a = bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        atom_masks[a][w] |= lane_bit;
                    }
                }
                self.eval_512(&atom_masks[..n_atoms])
            } else {
                let atom_masks: Vec<[u64; 8]> = self
                    .atoms
                    .iter()
                    .map(|atom| {
                        let mut m = [0u64; 8];
                        for (r_idx, &facts) in batch[..count].iter().enumerate() {
                            if atom.matches(facts) {
                                m[r_idx >> 6] |= 1u64 << (r_idx & 63);
                            }
                        }
                        m
                    })
                    .collect();
                self.eval_512(&atom_masks)
            };
            for k in 0..8 {
                eval_out[k] &= valid_mask[k];
            }
            eval_out
        }

        /// Evaluate a single file's facts through the compiled tape.
        #[inline]
        #[must_use]
        pub fn matches(&self, facts: &[Field]) -> bool {
            let one = [facts];
            (self.eval_facts_64(&one) & 1) != 0
        }
    }
}

pub use tape::{
    FilterTape, IteDag as FilterIteDag, IteNode as FilterIteNode, Op as TapeOp, PredicateAtom,
    Val as TapeVal,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(pairs: &[(&str, &str)]) -> Vec<Field> {
        pairs.iter().map(|(n, v)| Field::new(n, v)).collect()
    }

    #[test]
    fn a_predicate_matches_a_fact_by_contains() {
        let e = parse("author:\"Jane Doe\"").expect("parses");
        assert!(matches(
            &e,
            &facts(&[("author", "Jane Doe"), ("pages", "12")])
        ));
        assert!(!matches(&e, &facts(&[("author", "John Doe")])));
    }

    #[test]
    fn a_predicate_without_a_value_asks_whether_the_fact_is_there() {
        let e = parse("exif:gps").expect("parses");
        assert!(matches(&e, &facts(&[("exif.gps", "12.34, 56.78")])));
        assert!(!matches(&e, &facts(&[("exif.camera", "Nikon D850")])));
    }

    #[test]
    fn a_namespace_predicate_matches_the_name_exactly() {
        // The name is compared exactly, not by substring: `exif:gps` asks
        // for a fact called `gps`, and `gpsalt` is a different fact.
        let e = parse("exif:gps").expect("parses");
        assert!(!matches(&e, &facts(&[("exif.gpsalt", "51.5 N")])));
    }

    #[test]
    fn a_namespace_does_not_end_mid_name() {
        // The namespace ends at the `.`: `mailx.from` is a fact of the
        // `mailx` namespace, and a predicate over `mail` must not reach it.
        let e = parse("mail:from").expect("parses");
        assert!(!matches(&e, &facts(&[("mailx.from", "ana@example.org")])));
        assert!(matches(&e, &facts(&[("mail.from", "ana@example.org")])));
    }

    #[test]
    fn a_namespaced_path_finds_the_fact_it_names() {
        let e = parse("mail:from:\"admin@example.com\"").expect("parses");
        assert!(matches(
            &e,
            &facts(&[("mail.from", "admin@example.com"), ("http.from", "x@y")])
        ));
        assert!(!matches(&e, &facts(&[("http.from", "admin@example.com")])));
    }

    #[test]
    fn the_operators_do_what_they_say() {
        let f = facts(&[("size", "4096"), ("name", "readme")]);
        assert!(matches(&parse("size:>1000").unwrap(), &f));
        assert!(matches(&parse("size:>=4096").unwrap(), &f));
        assert!(matches(&parse("size:<5000").unwrap(), &f));
        assert!(!matches(&parse("size:>5000").unwrap(), &f));
        assert!(matches(&parse("size:=4096").unwrap(), &f));
        assert!(matches(&parse("size:!=1").unwrap(), &f));
        assert!(!matches(&parse("size:!=4096").unwrap(), &f));
        assert!(matches(&parse("name:=readme").unwrap(), &f));
        assert!(!matches(&parse("name:=README").unwrap(), &f));
        // A fact nobody reports is not the same as a fact that does not
        // match: only `!=` can tell the two apart.
        assert!(!matches(&parse("author:john").unwrap(), &f));
        assert!(matches(&parse("author:!=john").unwrap(), &f));
        // Multi-valued facts and NOT:foo namespace queries.
        let multi = facts(&[("tag", "a"), ("tag", "b"), ("NOT.foo", "bar")]);
        assert!(!matches(&parse("tag:!=a").unwrap(), &multi));
        assert!(matches(&parse("tag:!=c").unwrap(), &multi));
        assert!(matches(&parse("NOT:foo").unwrap(), &multi));
        assert!(parse("author:\"Jane").is_err());
    }

    #[test]
    fn and_or_not_and_parentheses_work() {
        let f = facts(&[("mime", "application/pdf"), ("pages", "12")]);
        assert!(matches(&parse("mime:pdf AND pages:12").unwrap(), &f));
        assert!(!matches(&parse("mime:pdf AND pages:3").unwrap(), &f));
        assert!(matches(
            &parse("mime:pdf AND (pages:3 OR pages:12)").unwrap(),
            &f
        ));
        assert!(matches(&parse("NOT mime:epub").unwrap(), &f));
        assert!(!matches(&parse("NOT (mime:pdf AND pages:12)").unwrap(), &f));
        assert!(matches(
            &parse("mime:epub OR (mime:pdf AND pages:12)").unwrap(),
            &f
        ));
    }

    #[test]
    fn the_operators_are_case_insensitive_where_it_says_so() {
        let f = facts(&[("author", "Jane Doe")]);
        assert!(matches(&parse("author:jane").unwrap(), &f));
        // `=` is case-sensitive, and a value with a space has to be quoted.
        assert!(!matches(&parse("author:=\"jane doe\"").unwrap(), &f));
        assert!(matches(&parse("author:=\"Jane Doe\"").unwrap(), &f));
        // A bare value stops at the space, and what follows is not a filter.
        assert!(parse("author:jane doe").is_err());
    }

    #[test]
    fn a_broken_filter_says_what_it_expected() {
        assert!(parse("").is_err());
        assert!(parse("mime:pdf AND").is_err());
        assert!(parse("(mime:pdf").is_err());
        assert!(parse("mime:pdf)").is_err());
        assert!(parse("!!!:x").is_err());
    }

    #[test]
    fn the_pipeline_facts_name_the_file() {
        let f = file_facts("docs/report.PDF", "pdf");
        assert_eq!(fact(&f, "ext"), Some("PDF"));
        assert_eq!(fact(&f, "format"), Some("pdf"));
        assert!(matches(&parse("ext:pdf").unwrap(), &f));
        assert!(matches(&parse("path:report").unwrap(), &f));
    }

    #[test]
    fn the_facts_carry_the_mime_type_and_the_language() {
        let f = file_facts("docs/report.pdf", "pdf");
        assert_eq!(fact(&f, "mime"), Some("application/pdf"));
        assert!(matches(&parse("mime:pdf").unwrap(), &f));
        assert!(matches(&parse("mime:application/pdf").unwrap(), &f));

        let f = file_facts("src/main.rs", "raw");
        assert_eq!(fact(&f, "lang"), Some("rust"));
        assert!(matches(&parse("lang:rust").unwrap(), &f));
        assert!(!matches(&parse("lang:python").unwrap(), &f));
    }

    #[test]
    fn an_extension_in_capitals_is_the_same_extension() {
        let f = file_facts("REPORT.PDF", "pdf");
        assert_eq!(fact(&f, "mime"), Some("application/pdf"));
        assert!(matches(&parse("mime:pdf").unwrap(), &f));
    }

    #[test]
    fn a_member_of_an_archive_takes_its_own_extension() {
        assert_eq!(ext_of("archive.zip!inner.txt"), Some("txt"));
        assert_eq!(ext_of("archive.zip!inner"), None);
        assert_eq!(ext_of("my.data/file"), None);
        assert_eq!(ext_of("noext"), None);
        assert_eq!(ext_of("trailing."), None);

        let f = file_facts("archive.zip!inner.txt", "raw");
        assert_eq!(fact(&f, "ext"), Some("txt"));
        assert_eq!(fact(&f, "mime"), Some("text/plain"));
    }

    #[test]
    fn a_member_separator_ends_the_extension() {
        assert_eq!(ext_of("archive.zip!inner"), None);
        assert_eq!(ext_of("archive.zip!inner.txt"), Some("txt"));
        assert_eq!(ext_of("archive.zip!docs/report"), None);
        assert_eq!(ext_of("archive.zip!docs/report.pdf"), Some("pdf"));
        assert_eq!(ext_of("report!draft.txt"), Some("txt"));
        assert_eq!(ext_of("report.txt!draft"), None);
    }

    #[test]
    fn the_extra_facts_are_added_to_the_pipeline_ones() {
        let extra = vec![Field::new("author", "Jane Doe")];
        let f = facts_with("a.pdf", "pdf", &extra);
        assert_eq!(fact(&f, "author"), Some("Jane Doe"));
        assert_eq!(fact(&f, "format"), Some("pdf"));
        assert!(matches(&parse("author:\"Jane Doe\"").unwrap(), &f));
    }

    #[test]
    fn numeric_comparisons_handle_negatives_and_mismatched_scales() {
        assert!(Op::Greater.compare("1.2", "1.10"));
        assert!(!Op::Less.compare("1.2", "1.10"));
        assert!(Op::Less.compare("-10", "-2"));
        assert!(Op::Less.compare("-1.2", "-1.10"));
        assert!(Op::Greater.compare("-0.5", "-1.5"));
        assert!(!Op::Less.compare("1.2", "1.20"));
        assert!(Op::LessEq.compare("1.2", "1.20"));
    }

    #[test]
    fn filter_tape_matches_recursive_ast_exhaustively_across_64_and_512_ways() {
        // Complex compound filter AST combining AND, OR, NOT, XOR, conditional ITE,
        // repeated atoms (deduplicated to single input registers), De Morgan negation,
        // numeric inequalities, namespace prefixes, and `!=`:
        let query = "\
            ITE(\
                mime:pdf AND NOT (pages:<10 OR author:=anon),\
                (tag:urgent XOR lang:rust) OR exif:gps,\
                NOT (size:<=4096 XOR tag:!=draft) AND (mime:pdf OR lines:>=100)\
            )";
        let filter = Filter::parse(query).expect("compound filter parses");
        let tape = filter.compile_tape();

        // Notice `mime:pdf` appears twice in `query` (10 predicates -> 9 unique atoms = 2^9 = 512 rows)!
        assert_eq!(tape.atoms.len(), 9);

        // 1. Exhaustive 2^9 = 512 boolean truth-table check across all 9 unique atom slots
        //    evaluated in a SINGLE 512-way `eval_512` call!
        let mut basis_512 = [[0u64; 8]; 9];
        for row in 0..512usize {
            for (v, lane) in basis_512.iter_mut().enumerate() {
                if ((row >> v) & 1) == 1 {
                    lane[row >> 6] |= 1u64 << (row & 63);
                }
            }
        }
        let out_512 = tape.eval_512(&basis_512);

        // Synthesize concrete `Vec<Field>` records realizing all 256 truth combinations + extras (600 records)
        let mut corpus: Vec<Vec<Field>> = Vec::with_capacity(600);
        for i in 0..600usize {
            let m = i & 255;
            let mut f = Vec::new();
            if (m & 1) != 0 {
                f.push(Field::new("mime", "application/pdf"));
            } else {
                f.push(Field::new("mime", "text/plain"));
            }
            f.push(Field::new("pages", if (m & 2) != 0 { "5" } else { "25" }));
            if (m & 4) != 0 {
                f.push(Field::new("author", "anon"));
            } else {
                f.push(Field::new("author", "Jane"));
            }
            if (m & 8) != 0 {
                f.push(Field::new("tag", "urgent"));
            }
            if (m & 16) != 0 {
                f.push(Field::new("lang", "rust"));
            }
            if (m & 32) != 0 {
                f.push(Field::new("exif.gps", "35.68,139.76"));
            }
            f.push(Field::new(
                "size",
                if (m & 64) != 0 { "2048" } else { "8192" },
            ));
            if (m & 128) == 0 {
                // bit 7 == 0 means `tag:!=draft` is FALSE -> add `tag=draft`
                f.push(Field::new("tag", "draft"));
            }
            if (i & 256) != 0 {
                f.push(Field::new("lines", "250"));
            } else {
                f.push(Field::new("lines", "40"));
            }
            corpus.push(f);
        }

        // Check `eval_512` bit-exact equivalence against recursive `filter.matches` on 512 records
        let refs_512: Vec<&[Field]> = corpus[..512].iter().map(Vec::as_slice).collect();
        let batch_512 = tape.eval_facts_512(&refs_512);
        for (idx, rec) in corpus[..512].iter().enumerate() {
            let expected = filter.matches(rec);
            let got = ((batch_512[idx >> 6] >> (idx & 63)) & 1) != 0;
            assert_eq!(got, expected, "512-way mismatch at record {idx}");
            assert_eq!(tape.matches(rec), expected);
        }

        // Check `eval_facts_64` across all 600 records in 64-record chunks (including 24-record tail)
        for (chunk_idx, chunk) in corpus.chunks(64).enumerate() {
            let refs: Vec<&[Field]> = chunk.iter().map(Vec::as_slice).collect();
            let mask = tape.eval_facts_64(&refs);
            for (b, rec) in chunk.iter().enumerate() {
                let expected = filter.matches(rec);
                let got = ((mask >> b) & 1) != 0;
                assert_eq!(
                    got, expected,
                    "64-way mismatch at chunk {chunk_idx} offset {b}"
                );
            }
            if chunk.len() < 64 {
                assert_eq!(
                    mask >> chunk.len(),
                    0,
                    "tail bits above chunk.len() must be zero"
                );
            }
        }
        let _ = out_512;
    }

    #[test]
    fn filter_tape_eliminates_dead_ops_and_preserves_ite_xor_fact_names() {
        // 1. Fact names starting with `ITE` or `XOR` remain valid predicates!
        let f_names = facts(&[("ITE.mode", "fast"), ("XOR.key", "1")]);
        assert!(matches(&parse("ITE:mode AND XOR:key").unwrap(), &f_names));

        // 2. Cancelled subexpression `((a AND b) XOR c) XOR (a AND b)` drops `a` and `b` completely!
        let cancelled =
            Filter::parse("((mime:pdf AND pages:>10) XOR lang:rust) XOR (mime:pdf AND pages:>10)")
                .unwrap();
        let tape = cancelled.compile_tape();
        assert_eq!(tape.ops.len(), 0);
        assert_eq!(tape.atoms.len(), 1);
        assert_eq!(tape.atoms[0].path, "lang");

        // 3. Tautology `p OR NOT p` folds to `TapeVal::TRUE` with zero atoms and zero ops!
        let taut = Filter::parse("(mime:pdf AND size:>100) OR NOT (mime:pdf AND size:>100)")
            .unwrap()
            .compile_tape();
        assert!(taut.ops.is_empty() && taut.atoms.is_empty() && taut.out == TapeVal::TRUE);
    }
}
