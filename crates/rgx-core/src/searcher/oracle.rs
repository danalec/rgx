// SPDX-License-Identifier: AGPL-3.0-only

//! Differential line-number oracle comparing `Searcher` (`search_slice` and
//! chunked `search_reader`) against `regex::bytes::RegexBuilder` with `.unicode(false)`
//! on ASCII patterns and haystacks.

use alloc::string::String;
use alloc::vec::Vec;

use regex::bytes::RegexBuilder;

use super::*;
use crate::regex::ByteRegex;

/// Collects 1-based matched line numbers in order.
#[derive(Default, Debug, PartialEq, Eq)]
struct LineNumbers(Vec<u64>);

impl Sink for LineNumbers {
    type Error = fmt::Error;

    fn matched(&mut self, mat: &SinkMatch<'_>) -> Result<bool, fmt::Error> {
        if let Some(n) = mat.line_number {
            self.0.push(n);
        }
        Ok(true)
    }

    fn context(&mut self, _ctx: &SinkContext<'_>) -> Result<bool, fmt::Error> {
        Ok(true)
    }

    fn finish(&mut self, _fin: &SinkFinish<'_>) -> Result<(), fmt::Error> {
        Ok(())
    }
}

fn cfg_line_numbers() -> Config {
    Config {
        binary: BinaryDetection::None,
        line_numbers: true,
        ..Config::default()
    }
}

/// Splits `hay` into terminator-free lines; a trailing `\n` does not open an empty line.
fn split_lines(hay: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for i in crate::memchr::memchr_iter(b'\n', hay) {
        out.push(&hay[start..i]);
        start = i + 1;
    }
    if start < hay.len() {
        out.push(&hay[start..]);
    }
    out
}

fn oracle_lines(pattern: &str, hay: &[u8]) -> Vec<u64> {
    let Ok(re) = RegexBuilder::new(pattern).unicode(false).build() else {
        return Vec::new();
    };
    split_lines(hay)
        .iter()
        .enumerate()
        .filter(|(_, line)| re.is_match(line))
        .map(|(i, _)| i as u64 + 1)
        .collect()
}

fn rgx_lines(pattern: &[u8], hay: &[u8]) -> Option<Vec<u64>> {
    let re = ByteRegex::new(pattern).ok()?;
    let s = Searcher::new(&re, cfg_line_numbers());
    let mut rec = LineNumbers::default();
    s.search_slice(hay, &mut rec).expect("search_slice");
    Some(rec.0)
}

fn rgx_lines_reader(pattern: &[u8], hay: &[u8], chunk: usize) -> Vec<u64> {
    let re = ByteRegex::new(pattern).expect("pattern already compiled on the slice path");
    let cfg = cfg_line_numbers();
    let s = Searcher::new(&re, cfg.clone());
    let mut rec = LineNumbers::default();
    let mut lb = LineBuffer::new(&cfg);
    let mut rest = hay;
    let mut rd = |b: &mut [u8]| {
        let n = core::cmp::min(b.len().min(chunk), rest.len());
        b[..n].copy_from_slice(&rest[..n]);
        rest = &rest[n..];
        Ok(n)
    };
    s.search_reader(&mut rd, &mut rec, &mut lb)
        .expect("search_reader");
    rec.0
}

fn oracle_accepts(pattern: &str) -> bool {
    RegexBuilder::new(pattern).unicode(false).build().is_ok()
}

fn compare(pattern: &str, hay: &[u8]) -> Result<(), String> {
    let Some(mine) = rgx_lines(pattern.as_bytes(), hay) else {
        return Err(format!(
            "rgx refused {pattern:?}, so there is nothing to compare"
        ));
    };
    if !oracle_accepts(pattern) {
        return Err(format!(
            "regex refused {pattern:?}, so this cell proves nothing"
        ));
    }
    let theirs = oracle_lines(pattern, hay);
    if mine == theirs {
        return Ok(());
    }
    Err(format!(
        "pattern {pattern:?}\nhaystack {:?}\nrgx   {:?}\nregex {:?}",
        String::from_utf8_lossy(hay),
        mine,
        theirs
    ))
}

const ML_HAYSTACKS: &[(&str, &[u8])] = &[
    ("two lines, no trailing nl", b"alpha\nbeta"),
    ("three lines", b"alpha\nbeta\ngamma\n"),
    ("empty middle line", b"alpha\n\nbeta\n"),
    ("blank line inside a match span", b"alpha\n\n\nbeta\n"),
    ("match ends on the last line", b"alpha\nbeta"),
    ("one line only", b"alpha\n"),
];

const ML_PATTERNS: &[&str] = &["alpha\nbeta", "alpha\n.*beta", "alpha\n\nbeta"];
const ML_DOTALL_PATTERNS: &[&str] = &["alpha.beta", "alpha.*beta", "alpha.+beta"];

/// Oracle multiline line numbers (1-based line of each match's first byte, deduplicated).
fn oracle_multiline_lines(pattern: &str, hay: &[u8], dot_all: bool) -> Vec<u64> {
    let Ok(re) = RegexBuilder::new(pattern)
        .unicode(false)
        .dot_matches_new_line(dot_all)
        .size_limit(1 << 20)
        .build()
    else {
        return Vec::new();
    };
    let line_of =
        |off: usize| -> u64 { 1 + hay[..off].iter().filter(|&&b| b == b'\n').count() as u64 };
    let mut out: Vec<u64> = Vec::new();
    let mut reported: u64 = 0;
    for m in re.find_iter(hay) {
        let line = line_of(m.start());
        if line <= reported {
            continue; // still inside a span already reported
        }
        reported = line;
        out.push(line);
    }
    out
}

fn rgx_multiline_lines(pattern: &[u8], hay: &[u8], dot_all: bool) -> Option<Vec<u64>> {
    let re = crate::regex::ByteRegex::new_multiline(pattern, false, dot_all).ok()?;
    let config = Config {
        binary: BinaryDetection::None,
        line_numbers: true,
        multi_line: true,
        ..Config::default()
    };
    let s = Searcher::new(&re, config);
    let mut rec = LineNumbers::default();
    s.search_slice(hay, &mut rec).expect("search_slice");
    Some(rec.0)
}

fn multiline_pass(
    patterns: &[&str],
    dot_all: bool,
    checked: &mut usize,
    skipped: &mut usize,
    out: &mut Vec<String>,
) {
    for pattern in patterns {
        for (name, hay) in ML_HAYSTACKS {
            let regex_ok = RegexBuilder::new(pattern)
                .unicode(false)
                .dot_matches_new_line(dot_all)
                .build()
                .is_ok();
            let Some(mine) = rgx_multiline_lines(pattern.as_bytes(), hay, dot_all) else {
                *skipped += 1;
                continue;
            };
            if !regex_ok {
                *skipped += 1;
                continue;
            }
            *checked += 1;
            let theirs = oracle_multiline_lines(pattern, hay, dot_all);
            if mine != theirs {
                out.push(format!(
                    "[{name}] {pattern:?} dot_all={dot_all}\nhaystack {:?}\nrgx   {:?}\nregex {:?}",
                    String::from_utf8_lossy(hay),
                    mine,
                    theirs
                ));
            }
        }
    }
}

#[test]
fn the_searcher_spans_lines_when_multi_line_is_set() {
    let (mut checked, mut skipped, mut bad) = (0usize, 0usize, Vec::new());
    multiline_pass(ML_PATTERNS, false, &mut checked, &mut skipped, &mut bad);
    multiline_pass(
        ML_DOTALL_PATTERNS,
        true,
        &mut checked,
        &mut skipped,
        &mut bad,
    );

    assert!(
        bad.is_empty(),
        "{} of {} multiline cells disagree:\n\n{}",
        bad.len(),
        checked,
        bad.join("\n\n")
    );
    assert!(checked > 0, "no multiline cell was compared");
}

#[test]
fn multiline_alone_does_not_make_dot_cross_a_newline() {
    let hay = b"alpha\nbeta\n";
    let re = ByteRegex::new_multiline(b"alpha.beta", false, false).unwrap();
    let s = Searcher::new(
        &re,
        Config {
            binary: BinaryDetection::None,
            line_numbers: true,
            multi_line: true,
            ..Config::default()
        },
    );
    let mut got = LineNumbers::default();
    s.search_slice(hay, &mut got).expect("search");
    assert!(
        got.0.is_empty(),
        "`-U` alone must not make `.` cross a newline: {:?}",
        got.0
    );

    let re = ByteRegex::new_multiline(b"alpha.beta", false, true).unwrap();
    let s = Searcher::new(
        &re,
        Config {
            binary: BinaryDetection::None,
            line_numbers: true,
            multi_line: true,
            ..Config::default()
        },
    );
    let mut got = LineNumbers::default();
    s.search_slice(hay, &mut got).expect("search");
    assert_eq!(got.0, vec![1], "with dot_all the match starts on line 1");
}

#[test]
fn multi_line_is_off_by_default_and_the_two_answers_differ() {
    let hay = b"alpha\nbeta\n";
    assert_eq!(
        oracle_multiline_lines("alpha\nbeta", hay, false),
        vec![1],
        "the oracle says the match spans lines 1-2 and is reported where it BEGINS"
    );

    let re = ByteRegex::new(b"alpha.beta").unwrap();
    let s = Searcher::new(
        &re,
        Config {
            binary: BinaryDetection::None,
            line_numbers: true,
            ..Config::default()
        },
    );
    let mut off = LineNumbers::default();
    s.search_slice(hay, &mut off).expect("search");
    assert!(
        off.0.is_empty(),
        "without -U there is nothing to report: {:?}",
        off.0
    );
}

const HAYSTACKS: &[(&str, &[u8])] = &[
    ("empty", b""),
    ("one line, unterminated", b"alpha"),
    ("leading newline", b"\nbeta\n"),
    ("trailing newline", b"alpha\n"),
    ("interior empty line", b"alpha\n\nbeta\n"),
    ("crlf", b"alpha\r\nbeta\r\ngamma\r\n"),
    ("match at offset zero", b"needle here\nand there\n"),
    ("match at final byte", b"alpha\nneedle"),
    ("two matches, one line", b"needle and needle\nplain\n"),
    ("greedy to end of line", b"abc\nabcd\nabcde\n"),
    (
        "ascii only",
        b"pub fn main() {}\nlet x = 1;\npub fn other() {}\n",
    ),
    ("blank lines interleaved", b"needle\n\n\nneedle\n\nneedle\n"),
    ("repeated identical lines", b"same\nsame\nsame\nsame\n"),
    ("prefix only", b"need\nneedle\nne\n"),
];

const PATTERNS: &[&str] = &[
    "needle",
    "a",
    "zzz",
    "a|b",
    "needle|plain",
    "e.",
    "[abc]",
    "[^a]",
    "[0-9]",
    "ne+",
    "ne*",
    "n?e",
    "n{2}",
    "ne+dle",
    ".*",
    ".+",
    "[ab]+",
    "^needle",
    "needle$",
    "^$",
    "^a",
    "e$",
    "^.*$",
    r"\bneedle\b",
    r"\bneed",
    r"\w+",
    r"\s",
    "(ab)",
    "(a|b)",
    "(?=a)",
    "(?!a)",
    "(?<=a)",
    "(?<!a)",
];

const REFUSED: &[&str] = &["(?=a)", "(?!a)", "(?<=a)", "(?<!a)"];

#[test]
fn the_searcher_agrees_with_regex_across_the_matrix() {
    let mut checked = 0usize;
    let mut disagreements = Vec::new();
    let mut skipped = 0usize;

    for pattern in PATTERNS {
        for (name, hay) in HAYSTACKS {
            // A cell is meaningful only if BOTH engines accept the pattern.
            let rgx_ok = ByteRegex::new(pattern.as_bytes()).is_ok();
            let regex_ok = oracle_accepts(pattern);
            if !(rgx_ok && regex_ok) {
                skipped += 1;
                continue;
            }
            match compare(pattern, hay) {
                Ok(()) => checked += 1,
                Err(why) => disagreements.push(format!("[{name}] {why}")),
            }
        }
    }

    assert!(
        disagreements.is_empty(),
        "{} of the cells that both engines accept disagree:\n\n{}",
        disagreements.len(),
        disagreements.join("\n\n")
    );
    // A matrix that silently compared almost nothing is a vacuous test.
    assert!(
        checked >= 200,
        "only {checked} cells were compared; the matrix has degenerated"
    );
    assert!(
        skipped > 0,
        "no cell was skipped, so the refusal cases are not being exercised"
    );
}

#[test]
fn the_reader_path_agrees_with_the_slice_path_across_the_matrix() {
    let mut checked = 0usize;
    let mut disagreements = Vec::new();
    for pattern in PATTERNS {
        if ByteRegex::new(pattern.as_bytes()).is_err() {
            continue;
        }
        for (name, hay) in HAYSTACKS {
            let Some(slice) = rgx_lines(pattern.as_bytes(), hay) else {
                continue;
            };
            for chunk in [1usize, 2, 7, 64, 4096] {
                let reader = rgx_lines_reader(pattern.as_bytes(), hay, chunk);
                if reader != slice {
                    disagreements.push(format!(
                        "[{name}] chunk={chunk} pattern={pattern:?}\n  slice={slice:?}\n  reader={reader:?}"
                    ));
                } else {
                    checked += 1;
                }
            }
        }
    }
    assert!(
        disagreements.is_empty(),
        "{} of the slice/reader pairs disagree:\n\n{}",
        disagreements.len(),
        disagreements.join("\n\n")
    );
    assert!(
        checked >= 200,
        "only {checked} slice/reader pairs were compared; the matrix has degenerated"
    );
}

#[test]
fn lookaround_is_refused_rather_than_mis_evaluated() {
    for p in REFUSED {
        assert!(
            ByteRegex::new(p.as_bytes()).is_err(),
            "{p:?} must be refused — the byte engine has no lookaround, and \
             accepting it would answer wrongly instead of not at all"
        );
    }
}

#[test]
fn the_oracle_matrix_is_ascii_so_the_comparison_is_valid() {
    for (name, hay) in HAYSTACKS {
        assert!(
            hay.is_ascii(),
            "haystack {name:?} holds a byte above 0x7f, which is where the byte \
             engine and `regex` are specified to disagree"
        );
    }
    for p in PATTERNS {
        assert!(p.is_ascii(), "pattern {p:?} is not ASCII");
    }
}

#[test]
fn unicode_mode_is_what_would_break_the_comparison_not_the_input_alone() {
    let non_ascii = "a\u{00e9}b"; // 4 bytes, 3 codepoints
    let bytes = non_ascii.as_bytes();
    assert_eq!(bytes.len(), 4, "the premise: 4 bytes");
    assert_eq!(non_ascii.chars().count(), 3, "…over 3 codepoints");

    // `.` is where the two modes part company.
    let uni = RegexBuilder::new(".").unicode(true).build().unwrap();
    let byte_mode = RegexBuilder::new(".").unicode(false).build().unwrap();
    assert_eq!(
        uni.find_iter(bytes).count(),
        3,
        "unicode mode: a, é, b — three matches"
    );
    assert_eq!(
        byte_mode.find_iter(bytes).count(),
        4,
        "byte mode: a, the two bytes of é, b — which is what rgx sees"
    );
    // The engine agrees with byte mode, not Unicode mode.
    let re = ByteRegex::new(b".").unwrap();
    let mut hits = 0usize;
    let mut at = 0usize;
    while let Some(next) = re.find_at(bytes, at) {
        hits += 1;
        at = next + 1;
        if at >= bytes.len() {
            break;
        }
    }
    assert_eq!(hits, 4, "rgx counts bytes, like the byte-mode oracle");
}
