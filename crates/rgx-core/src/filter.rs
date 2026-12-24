// SPDX-License-Identifier: AGPL-3.0-only

//! Boolean filter parser and evaluator over file/adapter facts (`--filter`).
//!
//! Supports `AND`, `OR`, `NOT`, parentheses, and `path[:[op]value]` predicates where `:` and `.`
//! are interchangeable namespace separators (split at the last unquoted `:`), default comparison
//! is ASCII case-insensitive substring containment, `=` is exact equality, `!=` holds when no
//! matching fact equals `value` (including when absent), and `<`/`<=`/`>`/`>=` compare decimal
//! numbers numerically or raw UTF-8 bytes otherwise.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    Not(Box<Expr>),
    Predicate {
        /// Dot-normalized fact path.
        path: String,
        op: Op,
        value: String,
    },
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
}

/// Parse a filter expression string.
pub fn parse(input: &str) -> Result<Expr, String> {
    let mut p = Parser {
        src: input.as_bytes(),
        text: input,
        pos: 0,
        depth: 0,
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

/// Whether the facts satisfy the expression.
pub fn matches(expr: &Expr, facts: &[Field]) -> bool {
    match expr {
        Expr::And(a, b) => matches(a, facts) && matches(b, facts),
        Expr::Or(a, b) => matches(a, facts) || matches(b, facts),
        Expr::Not(inner) => !matches(inner, facts),
        Expr::Predicate { path, op, value } => {
            let mut matched = false;
            for fact in facts {
                if fact.name == *path {
                    // The exact fact: the operator compares the value.
                    if *op == Op::NotEquals {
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
            if *op == Op::NotEquals {
                return true;
            }
            matched
        }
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
        let mut left = self.parse_and()?;
        loop {
            self.skip_space();
            if !self.eat_word("OR") {
                return Ok(left);
            }
            self.skip_space();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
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
                    } else if b == b'(' || b == b')' || b.is_ascii_whitespace() {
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
}
