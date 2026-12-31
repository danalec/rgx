// SPDX-License-Identifier: AGPL-3.0-only

//! Line-oriented searcher tests covering slice/reader parity, context lines,
//! binary detection, candidate streaming, buffer skips, and per-candidate jumps.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use super::*;
use crate::regex::ByteRegex;

/// Records what a search reported, so a test can assert on it.
#[derive(Default, Debug, PartialEq, Eq)]
struct Recorded {
    matched: Vec<Vec<u8>>,
    context: Vec<Vec<u8>>,
    binary: Option<u64>,
    line_numbers: Vec<Option<u64>>,
}

impl Recorded {
    /// Lines handed to `matched`, as strings, for readable assertions.
    fn matched_lines(&self) -> Vec<String> {
        self.matched
            .iter()
            .map(|b| String::from_utf8_lossy(b).to_string())
            .collect()
    }

    /// Lines handed to `context`, as strings.
    fn context_lines(&self) -> Vec<String> {
        self.context
            .iter()
            .map(|b| String::from_utf8_lossy(b).to_string())
            .collect()
    }
}

impl Sink for Recorded {
    type Error = fmt::Error;

    fn matched(&mut self, mat: &SinkMatch<'_>) -> Result<bool, fmt::Error> {
        self.matched.push(mat.bytes.to_vec());
        self.line_numbers.push(mat.line_number);
        Ok(true)
    }

    fn context(&mut self, ctx: &SinkContext<'_>) -> Result<bool, fmt::Error> {
        self.context.push(ctx.bytes.to_vec());
        Ok(true)
    }

    fn finish(&mut self, fin: &SinkFinish<'_>) -> Result<(), fmt::Error> {
        self.binary = fin.binary_byte_offset;
        Ok(())
    }
}

/// A sink that stops the search on the first match — how `-q` works.
struct QuitOnMatch(Recorded);

impl Sink for QuitOnMatch {
    type Error = fmt::Error;

    fn matched(&mut self, mat: &SinkMatch<'_>) -> Result<bool, fmt::Error> {
        self.0.matched.push(mat.bytes.to_vec());
        Ok(false)
    }

    fn context(&mut self, _ctx: &SinkContext<'_>) -> Result<bool, fmt::Error> {
        Ok(true)
    }

    fn finish(&mut self, fin: &SinkFinish<'_>) -> Result<(), fmt::Error> {
        self.0.binary = fin.binary_byte_offset;
        Ok(())
    }
}

fn cfg_default() -> Config {
    Config {
        binary: BinaryDetection::None,
        ..Config::default()
    }
}

fn run(pattern: &[u8], hay: &[u8], config: Config) -> Recorded {
    let re = ByteRegex::new(pattern).unwrap();
    let s = Searcher::new(&re, config);
    let mut rec = Recorded::default();
    s.search_slice(hay, &mut rec).expect("search");
    rec
}

#[test]
fn reports_the_matching_line_with_its_terminator() {
    let got = run(b"beta", b"alpha\nbeta\ngamma\n", cfg_default());
    assert_eq!(got.matched_lines(), vec!["beta\n"]);
}

#[test]
fn a_final_line_without_a_terminator_is_still_a_line() {
    let got = run(b"beta", b"alpha\nbeta", cfg_default());
    assert_eq!(
        got.matched_lines(),
        vec!["beta"],
        "no trailing newline, still a line"
    );
}

#[test]
fn several_matches_on_one_line_report_the_line_once() {
    // The search advances by the LINE, not by the match, so a line with
    // three matches is reported once.
    let got = run(b"a", b"xxaxxaxxa\n", cfg_default());
    assert_eq!(got.matched_lines(), vec!["xxaxxaxxa\n"]);
}

#[test]
fn a_match_in_the_last_line_of_a_buffer_with_no_terminator_is_found() {
    let got = run(b"needle", b"no trailing terminator needle", cfg_default());
    assert_eq!(got.matched_lines(), vec!["no trailing terminator needle"]);
}

#[test]
fn an_empty_haystack_reports_nothing() {
    let got = run(b"a", b"", cfg_default());
    assert!(got.matched_lines().is_empty());
    assert!(got.context_lines().is_empty());
}

#[test]
fn inverted_match_reports_the_complement_lines() {
    let got = run(
        b"beta",
        b"alpha\nbeta\ngamma\n",
        Config {
            invert: true,
            ..cfg_default()
        },
    );
    assert_eq!(got.matched_lines(), vec!["alpha\n", "gamma\n"]);
}

#[test]
fn after_context_is_reported_as_context_not_as_a_match() {
    let got = run(
        b"b",
        b"a\nb\nc\nd\n",
        Config {
            after: 2,
            ..cfg_default()
        },
    );
    assert_eq!(got.matched_lines(), vec!["b\n"]);
    assert_eq!(got.context_lines(), vec!["c\n", "d\n"]);
}

#[test]
fn after_context_stops_at_the_end_of_the_buffer() {
    // Asks for 5 after-context lines, none remain.
    let got = run(
        b"b",
        b"a\nb\n",
        Config {
            after: 5,
            ..cfg_default()
        },
    );
    assert!(got.context_lines().is_empty());
}

#[test]
fn quit_after_bounds_reported_matches() {
    let got = run(
        b"a",
        b"a\na\na\na\n",
        Config {
            quit_after: Some(2),
            ..cfg_default()
        },
    );
    assert_eq!(got.matched_lines().len(), 2, "-m 2 reports two lines");
}

#[test]
fn a_sink_returning_false_stops_the_search() {
    // This is `-q`: the sink asks to stop, and the searcher honours it at
    // once rather than draining the buffer.
    let re = ByteRegex::new(b"a").unwrap();
    let s = Searcher::new(&re, cfg_default());
    let mut rec = QuitOnMatch(Recorded::default());
    let keep_going = s.search_slice(b"a\na\na\n", &mut rec).unwrap();
    assert!(!keep_going, "a false from the sink stops the search");
    assert_eq!(
        rec.0.matched_lines(),
        vec!["a\n"],
        "exactly one line reached the sink"
    );
}

#[test]
fn line_numbers_count_from_one() {
    let got = run(
        b"c",
        b"a\nb\nc\n",
        Config {
            line_numbers: true,
            ..cfg_default()
        },
    );
    assert_eq!(got.line_numbers, vec![Some(3)], "c is the third line");
}

#[test]
fn line_numbers_are_reported_when_context_needs_them_and_skipped_otherwise() {
    let got = run(
        b"b",
        b"a\nb\n",
        Config {
            after: 1,
            ..Config::default()
        },
    );
    assert_eq!(
        got.line_numbers,
        vec![Some(2)],
        "with -A the separator needs the number even without -n"
    );

    let got = run(b"b", b"a\nb\n", cfg_default());
    assert_eq!(
        got.line_numbers,
        vec![None],
        "without -n or context the number is never counted"
    );

    let got = run(
        b"b",
        b"a\nb\n",
        Config {
            line_numbers: true,
            ..Config::default()
        },
    );
    assert_eq!(got.line_numbers, vec![Some(2)], "-n reports the number");
}

#[test]
fn binary_quit_ends_the_search_at_a_nul() {
    let got = run(
        b"x",
        b"x\nx\n\0x\n",
        Config {
            binary: BinaryDetection::Quit(0),
            ..Config::default()
        },
    );
    assert!(
        got.matched_lines().is_empty(),
        "a NUL inside the first 64 KiB reports nothing, got {:?}",
        got.matched_lines()
    );
    assert_eq!(got.binary, Some(4), "the NUL offset is reported");
}

#[test]
fn binary_quit_searches_the_prefix_when_the_nul_is_past_the_probe() {
    let mut hay = vec![b'x', b'\n'];
    hay.resize(crate::searcher::BINARY_PROBE + 1, b'y');
    hay.push(b'\0');
    hay.extend_from_slice(b"x\n");
    let got = run(
        b"x",
        &hay,
        Config {
            binary: BinaryDetection::Quit(0),
            ..Config::default()
        },
    );
    assert_eq!(got.matched_lines(), vec!["x\n"], "the line before the NUL");
    assert_eq!(got.binary, Some(BINARY_PROBE as u64 + 1));
}

#[test]
fn binary_quit_finds_nothing_when_no_line_precedes_the_nul() {
    let got = run(
        b"a",
        b"\0a\n",
        Config {
            binary: BinaryDetection::Quit(0),
            ..Config::default()
        },
    );
    assert!(
        got.matched_lines().is_empty(),
        "the NUL precedes every byte, got {:?}",
        got.matched_lines()
    );
    assert_eq!(got.binary, Some(0));
}

#[test]
fn binary_quit_is_a_no_op_when_there_is_no_nul() {
    let got = run(
        b"alpha",
        b"alpha\nbeta\n",
        Config {
            binary: BinaryDetection::Quit(b'Z'),
            ..Config::default()
        },
    );
    assert_eq!(
        got.matched_lines(),
        vec!["alpha\n"],
        "no NUL, so the search is normal"
    );
    assert_eq!(got.binary, None);
}

#[test]
fn binary_convert_reports_the_nul_and_searches_the_bytes_as_they_are() {
    let got = run(
        b"beta",
        b"alpha\n\0beta\n",
        Config {
            binary: BinaryDetection::Convert(0),
            ..Config::default()
        },
    );
    assert_eq!(
        got.matched_lines(),
        vec!["\0beta\n"],
        "the line reaches the sink with its NUL, the way the reference's does"
    );
    assert_eq!(got.binary, Some(6), "the NUL is still reported as binary");

    let got = run(
        b"gamma",
        b"alpha\n\0beta\ngamma\n",
        Config {
            binary: BinaryDetection::Convert(0),
            line_numbers: true,
            ..Config::default()
        },
    );
    assert_eq!(
        got.matched_lines(),
        vec!["gamma\n"],
        "three lines, and the third is the third"
    );
    assert_eq!(
        got.line_numbers,
        vec![Some(3)],
        "the NUL is not a line boundary"
    );
}

#[test]
fn binary_none_treats_a_nul_as_an_ordinary_byte() {
    let got = run(b"beta", b"alpha\n\0beta\n", cfg_default());
    assert_eq!(got.matched_lines(), vec!["\0beta\n"]);
    assert_eq!(got.binary, None);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    kind: ContextKind,
    line: Option<u64>,
    text: String,
}

/// A sink that records what it was told, in order.
struct Typed {
    seen: Vec<Seen>,
}

impl Sink for Typed {
    type Error = fmt::Error;

    fn matched(&mut self, m: &SinkMatch<'_>) -> Result<bool, fmt::Error> {
        self.seen.push(Seen {
            kind: ContextKind::Other,
            line: m.line_number,
            text: String::from_utf8_lossy(m.bytes).to_string(),
        });
        Ok(true)
    }

    fn context(&mut self, c: &SinkContext<'_>) -> Result<bool, fmt::Error> {
        self.seen.push(Seen {
            kind: c.kind,
            line: c.line_number,
            text: String::from_utf8_lossy(c.bytes).to_string(),
        });
        Ok(true)
    }

    fn finish(&mut self, _f: &SinkFinish<'_>) -> Result<(), fmt::Error> {
        Ok(())
    }
}

fn run_typed(pattern: &[u8], hay: &[u8], config: Config) -> Typed {
    let re = ByteRegex::new(pattern).unwrap();
    let s = Searcher::new(&re, config);
    let mut t = Typed { seen: Vec::new() };
    s.search_slice(hay, &mut t).expect("search");
    t
}

#[test]
fn quit_after_still_emits_the_after_context_of_the_last_match() {
    let hay = b"needle\nafter1\nafter2\n";
    let t = run_typed(
        b"needle",
        hay,
        Config {
            after: 2,
            quit_after: Some(1),
            line_numbers: true,
            ..cfg_default()
        },
    );
    let texts: Vec<String> = t.seen.iter().map(|e| e.text.clone()).collect();
    assert_eq!(
        texts,
        vec![
            String::from("needle\n"),
            String::from("after1\n"),
            String::from("after2\n"),
        ],
        "the match and its full after-context, despite -m 1"
    );
    // A limit that exceeds the matches must not truncate anything.
    let t2 = run_typed(
        b"needle",
        hay,
        Config {
            after: 2,
            quit_after: Some(5),
            ..cfg_default()
        },
    );
    assert_eq!(t2.seen.len(), 3, "-m 5 with one match changes nothing");
}

#[test]
fn quit_after_with_before_context_emits_the_before_context_of_the_first_match() {
    let hay = b"before\nneedle\n";
    let t = run_typed(
        b"needle",
        hay,
        Config {
            before: 1,
            quit_after: Some(1),
            ..cfg_default()
        },
    );
    let kinds: Vec<ContextKind> = t.seen.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![ContextKind::Before, ContextKind::Other],
        "before-context then the match"
    );
}

#[test]
fn before_context_precedes_the_match_and_is_tagged_before() {
    let hay = b"a\nb\nc\nMATCH\nz\n";
    let t = run_typed(
        b"MATCH",
        hay,
        Config {
            before: 2,
            ..cfg_default()
        },
    );
    let got: Vec<(String, ContextKind, Option<u64>)> = t
        .seen
        .iter()
        .map(|e| (e.text.clone(), e.kind, e.line))
        .collect();
    assert_eq!(
        got,
        vec![
            (String::from("b\n"), ContextKind::Before, Some(2)),
            (String::from("c\n"), ContextKind::Before, Some(3)),
            (String::from("MATCH\n"), ContextKind::Other, Some(4)),
        ],
        "two before-context lines, oldest first, then the match"
    );
}

#[test]
fn before_context_respects_the_configured_count() {
    let hay = b"a\nb\nc\nd\nMATCH\n";
    let t = run_typed(
        b"MATCH",
        hay,
        Config {
            before: 1,
            ..cfg_default()
        },
    );
    // Only the line immediately before the match.
    assert_eq!(t.seen.len(), 2, "one before-context plus the match");
    assert_eq!(t.seen[0].text, "d\n");
    assert_eq!(t.seen[0].kind, ContextKind::Before);
}

#[test]
fn before_context_is_none_when_the_match_is_first() {
    let t = run_typed(
        b"MATCH",
        b"MATCH\nnext\n",
        Config {
            before: 3,
            ..cfg_default()
        },
    );
    assert_eq!(t.seen.len(), 1, "no preceding lines to report");
    assert_eq!(t.seen[0].kind, ContextKind::Other);
}

#[test]
fn before_and_after_context_are_tagged_distinctly() {
    let hay = b"a\nb\nMATCH\nc\nd\n";
    let t = run_typed(
        b"MATCH",
        hay,
        Config {
            before: 1,
            after: 1,
            ..cfg_default()
        },
    );
    let kinds: Vec<ContextKind> = t.seen.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![ContextKind::Before, ContextKind::Other, ContextKind::After],
        "before, match, after"
    );
}

#[test]
fn two_nearby_matches_do_not_reprint_the_shared_line() {
    // The line between two matches is one match's after-context and the
    // other's before-context. It must appear exactly once, tagged `After`
    // (it is emitted first, while scanning forward).
    let hay = b"M1\nmid\nM2\n";
    let t = run_typed(
        b"M[12]",
        hay,
        Config {
            before: 1,
            after: 1,
            ..cfg_default()
        },
    );
    let mid_count = t.seen.iter().filter(|e| e.text == "mid\n").count();
    assert_eq!(mid_count, 1, "the shared context line is reported once");
}

#[test]
fn before_context_carries_line_numbers_when_enabled() {
    // rgx's HitSink prints ctx.line_number(), so a `None` here would make
    // `-B -n` print line 0 for every context line.
    let hay = b"a\nb\nMATCH\n";
    let t = run_typed(
        b"MATCH",
        hay,
        Config {
            before: 2,
            line_numbers: true,
            ..cfg_default()
        },
    );
    let before: Vec<Option<u64>> = t
        .seen
        .iter()
        .filter(|e| e.kind == ContextKind::Before)
        .map(|e| e.line)
        .collect();
    assert_eq!(
        before,
        vec![Some(1), Some(2)],
        "a\n is line 1, b\n is line 2"
    );
}

/// Candidate source yielding every offset in `0..=hay.len()`.
struct EveryOffset;

impl CandidateSource for EveryOffset {
    fn candidates<'a>(&'a self, hay: &'a [u8], out: &'a mut Vec<usize>) -> Candidates<'a> {
        out.clear();
        out.extend(0..=hay.len());
        Candidates::of(out)
    }
}

/// A candidate source that reports nothing.
struct None2;

impl CandidateSource for None2 {
    fn candidates<'a>(&'a self, _hay: &'a [u8], out: &'a mut Vec<usize>) -> Candidates<'a> {
        out.clear();
        Candidates::of(out)
    }
}

#[test]
fn a_candidate_stream_finds_the_same_lines_as_the_per_line_path() {
    let hay = b"alpha\nbeta\ngamma\ndelta\n";
    let re = ByteRegex::new(b"delta").unwrap();
    let cands = EveryOffset;

    let mut plain = Recorded::default();
    Searcher::new(&re, cfg_default())
        .search_slice(hay, &mut plain)
        .unwrap();

    let mut via_cands = Recorded::default();
    Searcher::with_candidates(&re, &cands, cfg_default())
        .search_slice(hay, &mut via_cands)
        .unwrap();

    assert_eq!(plain.matched_lines(), via_cands.matched_lines());
    assert_eq!(plain.matched_lines(), vec!["delta\n"]);
}

#[test]
fn a_candidate_stream_that_reports_nothing_finds_nothing() {
    let re = ByteRegex::new(b"beta").unwrap();
    let mut rec = Recorded::default();
    Searcher::with_candidates(&re, &None2, cfg_default())
        .search_slice(b"alpha\nbeta\n", &mut rec)
        .unwrap();
    assert!(rec.matched_lines().is_empty());
}

/// Byte slice reader returning at most `chunk` bytes per call.
struct Chunks<'a> {
    data: &'a [u8],
    chunk: usize,
}

impl<'a> Chunks<'a> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, fmt::Error> {
        if self.data.is_empty() {
            return Ok(0);
        }
        let n = core::cmp::min(core::cmp::min(buf.len(), self.chunk), self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn the_reader_path_agrees_with_the_slice_path_on_a_small_input() {
    // A haystack that fits in one buffer must produce the same lines either
    // way: the roll's first obligation is to change nothing until it has to.
    let hay = b"alpha\nbeta\ngamma\n";
    let re = ByteRegex::new(b"beta").unwrap();
    let cfg = cfg_default();

    let mut sliced = Recorded::default();
    Searcher::new(&re, cfg.clone())
        .search_slice(hay, &mut sliced)
        .unwrap();

    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: hay,
        chunk: 7,
    }; // 7 bytes: many fills
    let mut read = Recorded::default();
    let mut rd = |b: &mut [u8]| src.read(b);
    Searcher::new(&re, cfg)
        .search_reader(&mut rd, &mut read, &mut lb)
        .unwrap();

    assert_eq!(
        sliced.matched_lines(),
        read.matched_lines(),
        "one buffer, same lines"
    );
}

#[test]
fn a_match_across_a_buffer_boundary_survives_the_roll() {
    // The roll buffer exists so a needle straddling a fill is not lost.
    // With a 64 KiB buffer the needle is placed so it crosses the edge.
    let edge = 64 * 1024;
    let mut hay = vec![b'x'; edge - 2];
    hay.extend_from_slice(b"NEEDLE");
    hay.extend(core::iter::repeat_n(b'y', 200));

    let re = ByteRegex::new(b"NEEDLE").unwrap();
    let cfg = cfg_default();
    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: &hay,
        chunk: 8 * 1024,
    };
    let mut rec = Recorded::default();
    let mut rd = |b: &mut [u8]| src.read(b);
    Searcher::new(&re, cfg)
        .search_reader(&mut rd, &mut rec, &mut lb)
        .unwrap();

    assert!(
        rec.matched
            .iter()
            .any(|l| l.windows(6).any(|w| w == b"NEEDLE")),
        "a needle across a buffer boundary must still match; got {} lines",
        rec.matched.len()
    );
}

#[test]
fn the_reader_path_finds_many_lines_across_many_fills() {
    let mut hay = Vec::new();
    for i in 0..500 {
        hay.extend_from_slice(format!("line{i} alpha\n").as_bytes());
    }
    let re = ByteRegex::new(b"alpha").unwrap();
    let cfg = cfg_default();
    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: &hay,
        chunk: 1000,
    };
    let mut rec = Recorded::default();
    let mut rd = |b: &mut [u8]| src.read(b);
    Searcher::new(&re, cfg)
        .search_reader(&mut rd, &mut rec, &mut lb)
        .unwrap();
    assert_eq!(rec.matched.len(), 500, "every line across many fills");
}

#[test]
fn a_reader_binary_nul_stops_the_search_at_the_first_buffer() {
    let hay = b"alpha\nbeta\n\0gamma\n";
    let re = ByteRegex::new(b"beta").unwrap();
    let cfg = Config {
        binary: BinaryDetection::Quit(0),
        ..Config::default()
    };
    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: hay,
        chunk: 1000,
    };
    let mut rec = Recorded::default();
    let mut rd = |b: &mut [u8]| src.read(b);
    Searcher::new(&re, cfg)
        .search_reader(&mut rd, &mut rec, &mut lb)
        .unwrap();
    assert_eq!(rec.matched_lines(), vec!["beta\n"]);
}

#[test]
fn a_needle_in_a_line_longer_than_the_buffer_is_found() {
    let mut hay = vec![b'x'; 3 * 1024 * 1024];
    hay.extend_from_slice(b"NEEDLE");
    hay.extend(core::iter::repeat_n(b'y', 64));

    let re = ByteRegex::new(b"NEEDLE").unwrap();
    let cfg = cfg_default();
    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: &hay,
        chunk: 64 * 1024,
    };
    let mut rec = Recorded::default();
    let mut rd = |b: &mut [u8]| src.read(b);
    Searcher::new(&re, cfg)
        .search_reader(&mut rd, &mut rec, &mut lb)
        .unwrap();

    assert!(
        rec.matched
            .iter()
            .any(|l| l.windows(6).any(|w| w == b"NEEDLE")),
        "a needle in a 3 MiB line must be found; got {} lines",
        rec.matched.len()
    );
}

#[test]
fn a_pattern_that_can_match_the_terminator_does_not_match_the_line() {
    assert_eq!(
        run(b"[^a-z]", b"al pha\n", cfg_default()).matched_lines(),
        vec!["al pha\n".to_string()]
    );
    assert!(
        run(b"[^a-z]", b"alpha\nbeta\n", cfg_default())
            .matched_lines()
            .is_empty(),
        "an all-letter line must not match on its terminator"
    );
    assert_eq!(
        run(b"[^a-z]+", b"al pha\n", cfg_default()).matched_lines(),
        vec!["al pha\n".to_string()]
    );
}

#[test]
fn a_pattern_that_is_only_the_terminator_matches_nothing() {
    let hay = b"alpha\nbeta\n";
    for pat in [&b"\n"[..], &b"alpha\n"[..]] {
        assert!(
            run(pat, hay, cfg_default()).matched_lines().is_empty(),
            "{:?} must not match a line",
            String::from_utf8_lossy(pat)
        );
    }
}

#[test]
fn a_match_may_end_on_the_last_content_byte() {
    for pat in [&b"a"[..], &b"pha"[..], &b"al pha"[..]] {
        assert_eq!(
            run(pat, b"al pha\n", cfg_default()).matched_lines(),
            vec!["al pha\n".to_string()],
            "{:?} ends inside the line and must still match",
            String::from_utf8_lossy(pat)
        );
    }
    assert_eq!(
        run(b"a", b"al pha\nal pha\n", cfg_default()).matched_lines(),
        vec!["al pha\n".to_string(), "al pha\n".to_string()]
    );
}

#[test]
fn a_greedy_pattern_that_would_swallow_the_terminator_still_matches() {
    for pat in [&b"[^a-z]+"[..], &b"[0-9]+"[..]] {
        assert_eq!(
            run(pat, b"123\n", cfg_default()).matched_lines(),
            vec!["123\n".to_string()],
            "{:?} over an all-non-letter line",
            String::from_utf8_lossy(pat)
        );
    }
    assert_eq!(
        run(b"[^a-z]+", b"al pha\nend-\n123\n", cfg_default()).matched_lines(),
        vec![
            "al pha\n".to_string(),
            "end-\n".to_string(),
            "123\n".to_string()
        ]
    );
    assert_eq!(
        run(b"[0-9]+", b"al pha\nend-\n123\n", cfg_default()).matched_lines(),
        vec!["123\n".to_string()]
    );
}

#[test]
fn anchors_are_line_anchors() {
    assert_eq!(
        run(b"a$", b"al pha\nbetb\n", cfg_default()).matched_lines(),
        vec!["al pha\n".to_string()]
    );
    assert_eq!(
        run(b"^pub", b"  pub fn a\npub fn b\n", cfg_default()).matched_lines(),
        vec!["pub fn b\n".to_string()]
    );
    assert_eq!(
        run(b"^[0-9]", b"a\n1b\n2c\n", cfg_default()).matched_lines(),
        vec!["1b\n".to_string(), "2c\n".to_string()]
    );
}

#[test]
fn a_nullable_pattern_matches_every_line() {
    for pat in [
        &b"x*"[..],
        &b"x?"[..],
        &b"x{0,3}"[..],
        &b"(x)*"[..],
        &b""[..],
    ] {
        let got = run(pat, b"abc\ndef\n", cfg_default()).matched_lines();
        assert_eq!(
            got,
            vec!["abc\n".to_string(), "def\n".to_string()],
            "{:?} matches empty, so it matches every line",
            String::from_utf8_lossy(pat)
        );
    }
    assert_eq!(
        run(b"x*y", b"abc\ny\nzz\n", cfg_default()).matched_lines(),
        vec!["y\n".to_string()]
    );
}

/// Matcher confirming from candidate offsets while counting `find_span_at` calls.
struct ConfirmsNeedle {
    needle: Vec<u8>,
    span_calls: core::sync::atomic::AtomicUsize,
}

impl ConfirmsNeedle {
    fn new(needle: &[u8]) -> Self {
        Self {
            needle: needle.to_vec(),
            span_calls: core::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl Matcher for ConfirmsNeedle {
    fn find_at(&self, hay: &[u8], at: usize) -> Option<usize> {
        self.find_span_at(hay, at).map(|r| r.start)
    }

    fn find_span_at(&self, hay: &[u8], at: usize) -> Option<core::ops::Range<usize>> {
        use core::sync::atomic::Ordering;
        self.span_calls.fetch_add(1, Ordering::Relaxed);
        let n = self.needle.len();
        (at..hay.len().saturating_sub(n) + 1)
            .find(|&i| hay.get(i..i + n) == Some(&self.needle[..]))
            .map(|i| i..i + n)
    }

    fn is_match_at(&self, hay: &[u8], at: usize) -> bool {
        let n = self.needle.len();
        hay.get(at..at + n) == Some(&self.needle[..])
    }

    fn matches_empty(&self) -> bool {
        false
    }

    fn any_match_in(&self, line: &[u8], cands: LineCandidates<'_>, origin: Origin) -> bool {
        let Origin::Fixed(origin) = origin else {
            return self.needle.is_empty();
        };
        let n = self.needle.len();
        cands.any(|at| {
            line.get(at.saturating_sub(origin)..at.saturating_sub(origin) + n)
                == Some(&self.needle[..])
        })
    }
}

#[test]
fn a_line_is_confirmed_from_the_stream_and_never_rescanned() {
    let mut hay = Vec::new();
    for i in 0..500 {
        hay.extend_from_slice(format!("line {i} is ordinary text\n").as_bytes());
    }
    hay.extend_from_slice(b"line 500 holds the needle\n");
    for i in 501..900 {
        hay.extend_from_slice(format!("line {i} is ordinary text\n").as_bytes());
    }

    let m = ConfirmsNeedle::new(b"needle");
    let mut rec = Recorded::default();
    Searcher::with_candidates(&m, &EveryOffset, cfg_default())
        .search_slice(&hay, &mut rec)
        .unwrap();

    assert_eq!(rec.matched_lines(), vec!["line 500 holds the needle\n"]);
    assert_eq!(
        m.span_calls.load(core::sync::atomic::Ordering::Relaxed),
        0,
        "the line was confirmed from the stream, so the matcher was never asked \
         to scan a line: the buffer is meant to be scanned once, not once per line"
    );
}

#[test]
fn the_stream_hands_each_offset_to_exactly_one_line() {
    let offsets: Vec<usize> = vec![0, 1, 5, 6, 7, 12, 20];
    let lines: [(usize, usize); 4] = [(0, 6), (6, 12), (12, 20), (20, 25)];
    let mut cands = Candidates::of(&offsets);
    let mut flat: Vec<usize> = Vec::new();
    for (start, end) in lines {
        let rel: Vec<usize> = cands.in_line(start, end).collect();
        assert!(
            rel.windows(2).all(|w| w[0] < w[1]) && rel.iter().all(|&o| o < end - start),
            "line {start}..{end} took {rel:?}"
        );
        flat.extend(rel.into_iter().map(|o| o + start));
    }
    flat.extend(cands.in_line(0, 40));
    assert_eq!(flat, offsets, "every offset, once, in ascending order");
}

#[test]
fn an_every_offset_stream_agrees_with_a_reported_one() {
    for len in [0usize, 1, 2, 7, 33, 64] {
        let reported: Vec<usize> = (0..len).collect();
        for start in 0..=len + 1 {
            for end in start..=len + 1 {
                let mut a = Candidates::of(&reported);
                let mut b = Candidates::every(len);
                let x: Vec<usize> = a.in_line(start, end).collect();
                let y: Vec<usize> = b.in_line(start, end).collect();
                assert_eq!(x, y, "len={len} start={start} end={end}");
                let later: Vec<usize> = b.in_line(end, len + 1).collect();
                let want: Vec<usize> = (end..len).map(|o| o - end).collect();
                assert_eq!(later, want, "len={len} start={start} end={end}");
            }
        }
    }
}

#[test]
fn a_byte_stream_agrees_with_a_reported_one() {
    for len in [0usize, 1, 2, 7, 33, 64, 200] {
        for needle in [b'e', b'a', b'\n', 0xff] {
            let hay: Vec<u8> = (0..len)
                .map(|i| if i % 3 == 0 { needle } else { b'x' })
                .collect();
            let reported: Vec<usize> = crate::memchr::memchr_iter(needle, &hay).collect();
            for start in 0..=len + 1 {
                for end in start..=len + 1 {
                    let mut a = Candidates::of(&reported);
                    let mut b = Candidates::of_byte(&hay, needle);
                    let x: Vec<usize> = a.in_line(start, end).collect();
                    let y: Vec<usize> = b.in_line(start, end).collect();
                    assert_eq!(x, y, "len={len} needle={needle:#x} start={start} end={end}");
                    let mut c = Candidates::of_byte(&hay, needle);
                    let line = c.in_line(start, end);
                    assert_eq!(
                        line.is_empty(),
                        reported.iter().all(|&o| o < start || o >= end)
                    );
                    let later: Vec<usize> = c.in_line(end, len + 1).collect();
                    let want: Vec<usize> = reported
                        .iter()
                        .copied()
                        .filter(|&o| o >= end)
                        .map(|o| o - end)
                        .collect();
                    assert_eq!(
                        later, want,
                        "len={len} needle={needle:#x} start={start} end={end}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_byte_occurrence_on_the_terminator_is_not_a_candidate_for_the_line() {
    let hay = b"alpha\nbeta\n";
    let mut cands = Candidates::of_byte(hay, b'\n');
    assert!(
        cands.in_line(0, 5).is_empty(),
        "line 1 has no newline in its content"
    );
    assert!(
        cands.in_line(6, 10).is_empty(),
        "line 2 has no newline in its content"
    );
    let mut whole = Candidates::of_byte(hay, b'\n');
    assert_eq!(whole.in_line(0, 11).collect::<Vec<_>>(), vec![5, 10]);
}

#[test]
fn a_match_has_to_fit_inside_the_line_that_offers_it() {
    let re = ByteRegex::new(b"needle").unwrap();
    let mut at_end = Recorded::default();
    Searcher::with_candidates(&re, &re, cfg_default())
        .search_slice(b"a needle", &mut at_end)
        .unwrap();
    assert_eq!(at_end.matched_lines(), vec!["a needle"]);

    let mut straddle = Recorded::default();
    Searcher::with_candidates(&re, &re, cfg_default())
        .search_slice(b"xxneed\nle\n", &mut straddle)
        .unwrap();
    assert!(
        straddle.matched_lines().is_empty(),
        "a match may not run into the terminator; got {:?}",
        straddle.matched_lines()
    );
}

#[test]
fn a_matcher_with_no_prefilter_still_finds_every_line() {
    let hay = b"alpha1\nbeta22\ngamma333\ndelta\n";
    for pat in [&b"[0-9]+"[..], &b"a.a"[..], &b"^be"[..], &b"a$"[..]] {
        let re = ByteRegex::new(pat).unwrap();
        let mut plain = Recorded::default();
        Searcher::new(&re, cfg_default())
            .search_slice(hay, &mut plain)
            .unwrap();
        let mut streamed = Recorded::default();
        Searcher::with_candidates(&re, &re, cfg_default())
            .search_slice(hay, &mut streamed)
            .unwrap();
        assert_eq!(
            plain.matched_lines(),
            streamed.matched_lines(),
            "{:?}",
            String::from_utf8_lossy(pat)
        );
    }
}

#[test]
fn the_reader_path_agrees_with_the_slice_path_with_a_stream() {
    let mut hay = Vec::new();
    for i in 0..3000 {
        hay.extend_from_slice(format!("line {i} of the haystack\n").as_bytes());
    }
    for at in [0usize, 1, 60, 4095, 4096, 4097, 8191, 65535, 65536, 65537] {
        if at + 6 <= hay.len() {
            hay[at..at + 6].copy_from_slice(b"needle");
        }
    }
    const NEWLINE: u8 = 10;
    let lines_with_one = hay
        .split(|&b| b == NEWLINE)
        .filter(|l| l.windows(6).any(|w| w == b"needle"))
        .count();
    let re = ByteRegex::new(b"needle").unwrap();
    let cfg = cfg_default();

    let mut sliced = Recorded::default();
    Searcher::with_candidates(&re, &re, cfg.clone())
        .search_slice(&hay, &mut sliced)
        .unwrap();

    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: &hay,
        chunk: 4096,
    };
    let mut read = Recorded::default();
    let mut rd = |b: &mut [u8]| src.read(b);
    Searcher::with_candidates(&re, &re, cfg)
        .search_reader(&mut rd, &mut read, &mut lb)
        .unwrap();

    assert_eq!(sliced.matched_lines(), read.matched_lines());
    assert_eq!(
        sliced.matched.len(),
        lines_with_one,
        "every planted needle is found, and only on the line that holds it"
    );
    assert!(lines_with_one >= 5, "the fixture has to straddle fills");
}

#[test]
fn a_sparse_stream_over_many_lines_finds_every_needle() {
    let mut hay = Vec::new();
    let mut want = 0;
    for i in 0..5000 {
        if i % 977 == 0 {
            hay.extend_from_slice(format!("line {i} needle here\n").as_bytes());
            want += 1;
        } else {
            hay.extend_from_slice(format!("line {i} ordinary text\n").as_bytes());
        }
    }
    let re = ByteRegex::new(b"needle").unwrap();
    let mut rec = Recorded::default();
    Searcher::with_candidates(&re, &re, cfg_default())
        .search_slice(&hay, &mut rec)
        .unwrap();
    assert_eq!(rec.matched.len(), want, "every sparse needle is reported");
}

fn run_counted(pattern: &[u8], hay: &[u8], config: Config) -> (Recorded, u64) {
    let re = ByteRegex::new(pattern).unwrap();
    let s = Searcher::with_candidates(&re, &re, config);
    let mut rec = Recorded::default();
    s.search_slice(hay, &mut rec).expect("search");
    (rec, s.skipped_buffers())
}

fn run_reader_counted(pattern: &[u8], hay: &[u8], config: Config, chunk: usize) -> (Recorded, u64) {
    let re = ByteRegex::new(pattern).unwrap();
    let s = Searcher::with_candidates(&re, &re, config.clone());
    let mut rec = Recorded::default();
    let mut lb = LineBuffer::new(&config);
    let mut src = Chunks { data: hay, chunk };
    let mut read = |b: &mut [u8]| src.read(b);
    s.search_reader(&mut read, &mut rec, &mut lb)
        .expect("search");
    (rec, s.skipped_buffers())
}

/// A haystack of `lines` ordinary lines, with `needle` planted on the lines
/// whose index is in `at`. Big enough to fill many 64 KiB reader buffers.
fn sparse(lines: usize, at: &[usize]) -> Vec<u8> {
    let mut hay = Vec::new();
    for i in 0..lines {
        if at.contains(&i) {
            hay.extend_from_slice(format!("line {i} needle here\n").as_bytes());
        } else {
            hay.extend_from_slice(format!("line {i} ordinary text\n").as_bytes());
        }
    }
    hay
}

#[test]
fn a_buffer_the_anchor_finds_nothing_in_is_skipped() {
    let hay = b"alpha\nbeta\ngamma\n";
    let (rec, skipped) = run_counted(b"needle", hay, cfg_default());
    assert!(rec.matched_lines().is_empty());
    assert_eq!(skipped, 1, "the whole buffer was proven empty and skipped");
}

#[test]
fn a_buffer_the_anchor_finds_something_in_is_not_skipped() {
    let (rec, skipped) = run_counted(b"beta", b"alpha\nbeta\ngamma\n", cfg_default());
    assert_eq!(rec.matched_lines(), vec!["beta\n"]);
    assert_eq!(skipped, 0, "a buffer holding the literal is never skipped");
}

#[test]
fn a_dense_buffer_is_never_skipped() {
    let hay = b"a\na\na\na\na\n";
    let (rec, skipped) = run_counted(b"a", hay, cfg_default());
    assert_eq!(rec.matched.len(), 5);
    assert_eq!(skipped, 0);
}

#[test]
fn a_pattern_with_no_required_literal_is_never_skipped() {
    assert!(!ByteRegex::new(b"a*b").unwrap().has_prefilter());
    assert!(ByteRegex::new(b"a*bc").unwrap().has_prefilter());
    let (rec, skipped) = run_counted(b"a*b", b"nothing here\nnor here\n", cfg_default());
    assert!(rec.matched_lines().is_empty());
    assert_eq!(
        skipped, 0,
        "a pattern with no required literal has no anchor to be absent"
    );
}

#[test]
fn a_pattern_that_matches_an_empty_line_is_never_skipped() {
    for pat in [&b"^"[..], b".*", b"x*", b"a?", b"", b"(a|)"] {
        let Ok(re) = ByteRegex::new(pat) else {
            continue;
        };
        let cfg = cfg_default();
        let s = Searcher::with_candidates(&re, &re, cfg);
        let mut rec = Recorded::default();
        s.search_slice(b"alpha\n\nbeta\n", &mut rec)
            .expect("search");
        assert_eq!(
            s.skipped_buffers(),
            0,
            "{:?} matches the empty line and must be walked",
            String::from_utf8_lossy(pat)
        );
        assert_eq!(
            rec.matched_lines(),
            vec!["alpha\n", "\n", "beta\n"],
            "{:?} must still report the blank line",
            String::from_utf8_lossy(pat)
        );
    }
}

#[test]
fn an_inverted_search_is_never_skipped() {
    let cfg = Config {
        invert: true,
        ..cfg_default()
    };
    let (rec, skipped) = run_counted(b"needle", b"alpha\nbeta\ngamma\n", cfg);
    assert_eq!(rec.matched_lines(), vec!["alpha\n", "beta\n", "gamma\n"]);
    assert_eq!(skipped, 0, "-v must walk every line");
}

#[test]
fn a_buffer_with_after_context_still_owed_is_not_skipped() {
    let hay = sparse(12000, &[0, 6000, 11999]);
    let cfg = Config {
        after: 5,
        ..cfg_default()
    };
    let (rec, skipped) = run_reader_counted(b"needle", &hay, cfg, 64 * 1024);
    let after: Vec<String> = rec
        .context
        .iter()
        .map(|b| String::from_utf8_lossy(b).to_string())
        .collect();
    assert_eq!(
        &after[..5],
        &[
            "line 1 ordinary text\n",
            "line 2 ordinary text\n",
            "line 3 ordinary text\n",
            "line 4 ordinary text\n",
            "line 5 ordinary text\n",
        ],
        "the after-context of the first match survives the early exit"
    );
    assert!(
        skipped >= 1,
        "the trailing ordinary buffers must still be skipped"
    );
}

#[test]
fn counting_and_quiet_are_unaffected_by_the_skip() {
    let hay = sparse(6000, &[4000, 4001, 4002]);

    let re = ByteRegex::new(b"needle").unwrap();
    let cfg = cfg_default();
    let mut filtered = Recorded::default();
    let s = Searcher::with_candidates(&re, &re, cfg.clone());
    s.search_slice(&hay, &mut filtered).expect("search");
    let mut plain = Recorded::default();
    Searcher::new(&re, cfg.clone())
        .search_slice(&hay, &mut plain)
        .expect("search");
    assert_eq!(filtered.matched.len(), 3);
    assert_eq!(plain.matched.len(), 3, "the skip changed the count");

    let mut quiet = QuitOnMatch(Recorded::default());
    Searcher::with_candidates(&re, &re, cfg)
        .search_slice(&hay, &mut quiet)
        .expect("search");
    assert_eq!(quiet.0.matched.len(), 1, "-q stops at the first match");
}

#[test]
fn line_numbers_survive_a_skipped_reader_buffer() {
    let hay = sparse(4000, &[3000, 3001]);
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, skipped) = run_reader_counted(b"needle", &hay, cfg, 64 * 1024);
    assert!(
        skipped >= 1,
        "the fixture must produce at least one skippable buffer"
    );
    assert_eq!(
        rec.line_numbers,
        vec![Some(3001), Some(3002)],
        "the two needles are on lines 3001 and 3002 whatever was skipped"
    );
}

#[test]
fn a_slice_is_skipped_whole_or_not_at_all() {
    let empty = sparse(4000, &[]);
    let (rec, skipped) = run_counted(
        b"needle",
        &empty,
        Config {
            line_numbers: true,
            ..cfg_default()
        },
    );
    assert!(rec.matched_lines().is_empty());
    assert_eq!(skipped, 1, "one buffer, no candidate, skipped whole");

    let one = sparse(4000, &[3000]);
    let (rec, skipped) = run_counted(
        b"needle",
        &one,
        Config {
            line_numbers: true,
            ..cfg_default()
        },
    );
    assert_eq!(skipped, 0, "one buffer, one candidate, walked");
    assert_eq!(rec.line_numbers, vec![Some(3001)]);
}

#[test]
fn a_skipped_buffer_with_no_final_newline_still_counts_its_last_line() {
    let mut hay = Vec::new();
    for i in 0..2999 {
        hay.extend_from_slice(format!("ordinary line {i}\n").as_bytes());
    }
    assert_eq!(hay.iter().filter(|&&b| b == b'\n').count(), 2999);
    hay.extend_from_slice(b"needle at the end");
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, _) = run_counted(b"needle", &hay, cfg);
    assert_eq!(rec.matched_lines(), vec!["needle at the end"]);
    assert_eq!(rec.line_numbers, vec![Some(3000)]);
}

#[test]
fn an_empty_file_is_skipped_and_reports_nothing() {
    let (rec, skipped) = run_counted(b"needle", b"", cfg_default());
    assert!(rec.matched_lines().is_empty());
    assert_eq!(skipped, 1);
}

#[test]
fn a_one_byte_file_is_handled_either_way() {
    let (rec, skipped) = run_counted(b"needle", b"n", cfg_default());
    assert!(rec.matched_lines().is_empty());
    assert_eq!(skipped, 1);

    let (rec, skipped) = run_counted(b"n", b"n", cfg_default());
    assert_eq!(rec.matched_lines(), vec!["n"]);
    assert_eq!(skipped, 0, "a buffer holding the needle is never skipped");
}

#[test]
fn a_match_on_the_last_byte_of_a_buffer_is_found() {
    for (pat, hay) in [
        (&b"needle"[..], &b"ordinary text needle"[..]),
        (b"ee", b"ordinary text needle"),
        (b"dle", b"ordinary text needle"),
        (b"n", b"qqqqqqqqqqqqn"),
        (b"e", b"qqqqqqqqqqqqe"),
    ] {
        let (rec, skipped) = run_counted(pat, hay, cfg_default());
        assert_eq!(
            rec.matched_lines(),
            vec![String::from_utf8_lossy(hay)],
            "pat={:?}",
            String::from_utf8_lossy(pat)
        );
        assert_eq!(skipped, 0, "pat={:?}", String::from_utf8_lossy(pat));
    }
    for pat in [&b"needle"[..], b"ee", b"dle"] {
        let (rec, skipped) = run_counted(pat, b"ordinary text\nneedle\n", cfg_default());
        assert_eq!(rec.matched_lines(), vec!["needle\n"]);
        assert_eq!(skipped, 0);
    }
}

#[test]
fn a_match_across_the_64_kib_fill_boundary_is_found() {
    let mut hay: Vec<u8> = Vec::new();
    let mut i = 0u32;
    while hay.len() + 40 <= 65_534 {
        hay.extend_from_slice(format!("{i:0>39}\n").as_bytes());
        i += 1;
    }
    let pad = 65_534 - hay.len();
    assert!((8..=39).contains(&pad), "the fixture drifted: pad={pad}");
    hay.resize(65_534, b'0');
    assert_eq!(hay.len(), 65_534);
    hay.extend_from_slice(b"needle\n");
    for _ in 0..5 {
        hay.extend_from_slice(b"trailing ordinary line\n");
    }

    let (rec, skipped) = run_reader_counted(b"needle", &hay, cfg_default(), 64 * 1024);
    assert_eq!(rec.matched.len(), 1, "the straddling needle was found");
    assert!(
        rec.matched[0].windows(6).any(|w| w == b"needle"),
        "the whole match is inside the reported line: {:?}",
        String::from_utf8_lossy(&rec.matched[0])
    );
    assert!(
        skipped >= 1,
        "the fill that ends before the needle holds none of it and is skipped"
    );
}

#[test]
fn before_context_reaches_back_into_a_skipped_buffer() {
    let mut hay = Vec::new();
    for i in 0..3000 {
        hay.extend_from_slice(format!("ordinary line {i}\n").as_bytes());
    }
    hay.extend_from_slice(b"needle here\n");
    let cfg = Config {
        before: 2,
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, _) = run_reader_counted(b"needle", &hay, cfg, 64 * 1024);
    let before: Vec<String> = rec
        .context
        .iter()
        .map(|b| String::from_utf8_lossy(b).to_string())
        .collect();
    assert_eq!(
        before,
        vec!["ordinary line 2998\n", "ordinary line 2999\n"],
        "the two lines before the match, from the buffer that was skipped"
    );
    assert_eq!(rec.line_numbers, vec![Some(3001)]);
}

#[test]
fn the_byte_count_covers_skipped_buffers() {
    let hay = sparse(4000, &[]);
    let re = ByteRegex::new(b"needle").unwrap();
    let s = Searcher::with_candidates(&re, &re, cfg_default());
    let mut rec = ByteCount(0);
    s.search_slice(&hay, &mut rec).expect("search");
    assert_eq!(rec.0, hay.len() as u64, "every byte is accounted for");
    assert_eq!(s.skipped_buffers(), 1);
}

struct ByteCount(u64);

impl Sink for ByteCount {
    type Error = fmt::Error;
    fn matched(&mut self, _: &SinkMatch<'_>) -> Result<bool, fmt::Error> {
        Ok(true)
    }
    fn context(&mut self, _: &SinkContext<'_>) -> Result<bool, fmt::Error> {
        Ok(true)
    }
    fn finish(&mut self, fin: &SinkFinish<'_>) -> Result<(), fmt::Error> {
        self.0 = fin.byte_count;
        Ok(())
    }
}

#[test]
fn a_sparse_reader_search_finds_every_needle_with_the_skip_active() {
    let at: Vec<usize> = (0..40_000).step_by(5000).collect();
    let hay = sparse(40_000, &at);
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, skipped) = run_reader_counted(b"needle", &hay, cfg, 64 * 1024);
    assert_eq!(rec.matched.len(), at.len());
    for (i, line) in at.iter().enumerate() {
        assert_eq!(
            rec.line_numbers[i],
            Some(*line as u64 + 1),
            "needle #{i} on line {}",
            line + 1
        );
    }
    assert!(skipped >= 1, "the optimisation must actually have run");
}

fn jumped_and_walked(
    pattern: &[u8],
    hay: &[u8],
    config: Config,
    chunk: usize,
) -> (Recorded, u64, u64) {
    let re = ByteRegex::new(pattern).expect("the fixture patterns compile");
    let s = Searcher::with_candidates(&re, &re, config.clone());
    let mut jumped = Recorded::default();
    let mut lb = LineBuffer::new(&config);
    let mut src = Chunks { data: hay, chunk };
    let mut read = |b: &mut [u8]| src.read(b);
    s.search_reader(&mut read, &mut jumped, &mut lb)
        .expect("search");

    let plain = Searcher::new(&re, config.clone());
    let mut walked = Recorded::default();
    let mut lb = LineBuffer::new(&config);
    let mut src = Chunks { data: hay, chunk };
    let mut read = |b: &mut [u8]| src.read(b);
    plain
        .search_reader(&mut read, &mut walked, &mut lb)
        .expect("search");

    assert_eq!(
        jumped,
        walked,
        "the jump changed the answer for {:?}",
        String::from_utf8_lossy(pattern)
    );
    (jumped, s.jumped_gaps(), s.jumped_lines())
}

fn two_needles(lines: usize, at: &[usize]) -> Vec<u8> {
    let mut hay = Vec::with_capacity(lines * 31);
    for i in 0..lines {
        if at.contains(&i) {
            hay.extend_from_slice(format!("line {i:0>24} needle\n").as_bytes());
        } else {
            hay.extend_from_slice(format!("line {i:0>24} plain \n").as_bytes());
        }
    }
    hay
}

#[test]
fn the_jump_agrees_with_the_line_walk_and_actually_fires() {
    let hay = two_needles(1700, &[10, 1600]);
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, gaps, lines) = jumped_and_walked(b"needle", &hay, cfg, 64 * 1024);
    assert_eq!(rec.matched.len(), 2, "both needles survive the jump");
    assert_eq!(rec.line_numbers, vec![Some(11), Some(1601)]);
    assert!(gaps >= 1, "the jump must have fired: gaps={gaps}");
    assert!(
        lines > 1500,
        "two needles in one fill of 1700 lines means most were stepped over, got {lines}"
    );
}

#[test]
fn the_jump_fires_on_slice_searches() {
    let hay = two_needles(1700, &[10, 1600]);
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let re = ByteRegex::new(b"needle").expect("pattern compiles");
    let s = Searcher::with_candidates(&re, &re, cfg);
    let mut jumped = Recorded::default();
    s.search_slice(&hay, &mut jumped).expect("search");
    assert_eq!(jumped.matched.len(), 2);
    assert_eq!(jumped.line_numbers, vec![Some(11), Some(1601)]);
    assert!(
        s.jumped_gaps() >= 1,
        "the jump must have fired on slice: gaps={}",
        s.jumped_gaps()
    );
    assert!(
        s.jumped_lines() > 1500,
        "two needles in 1700 lines means slice stepped over most lines, got {}",
        s.jumped_lines()
    );
}

#[test]
fn a_match_is_never_lost_or_duplicated_across_a_jump() {
    let hay = two_needles(4000, &[0, 1, 2, 3, 3997, 3998, 3999]);
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, gaps, _) = jumped_and_walked(b"needle", &hay, cfg, 64 * 1024);
    assert_eq!(rec.matched.len(), 7);
    assert_eq!(
        rec.line_numbers,
        vec![
            Some(1),
            Some(2),
            Some(3),
            Some(4),
            Some(3998),
            Some(3999),
            Some(4000)
        ]
    );
    assert!(gaps >= 1, "adjacent matches must still go through the jump");
}

#[test]
fn a_jumped_line_is_numbered_from_its_own_offset_not_the_buffers() {
    let hay = b"pub fn\npub f\npub fn";
    for chunk in [3usize, 6, 7, 12, 13, 19, 64] {
        let cfg = Config {
            line_numbers: true,
            ..cfg_default()
        };
        let re = ByteRegex::new(b"pub fn").unwrap();
        let s = Searcher::with_candidates(&re, &re, cfg.clone());
        let mut rec = Recorded::default();
        let mut lb = LineBuffer::new(&cfg);
        let mut src = Chunks { data: hay, chunk };
        let mut read = |b: &mut [u8]| src.read(b);
        s.search_reader(&mut read, &mut rec, &mut lb)
            .expect("search");
        assert_eq!(
            rec.line_numbers,
            vec![Some(1), Some(3)],
            "chunk={chunk}: the jumped line's number came from the wrong offset"
        );
    }
}

#[test]
fn before_and_after_context_survive_a_jump() {
    for (before, after) in [(0usize, 0usize), (1, 0), (0, 1), (2, 2), (3, 1)] {
        let hay = two_needles(6000, &[100, 5000]);
        let cfg = Config {
            before,
            after,
            line_numbers: true,
            ..cfg_default()
        };
        let (rec, gaps, _) = jumped_and_walked(b"needle", &hay, cfg, 64 * 1024);
        assert_eq!(rec.matched.len(), 2, "before={before} after={after}");
        assert_eq!(
            rec.line_numbers,
            vec![Some(101), Some(5001)],
            "before={before} after={after}"
        );
        assert_eq!(
            rec.context.len(),
            2 * (before + after),
            "before={before} after={after}: a context run is the wrong length"
        );
        assert!(
            gaps >= 1,
            "before={before} after={after}: the jump never fired"
        );
    }
}

#[test]
fn context_around_a_jumped_gap_is_the_right_lines() {
    let hay = two_needles(3000, &[50, 2500]);
    let cfg = Config {
        before: 2,
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, gaps, _) = jumped_and_walked(b"needle", &hay, cfg, 64 * 1024);
    assert!(gaps >= 1, "the jump must have fired");
    assert_eq!(rec.matched.len(), 2);
    let ctx: Vec<String> = rec.context_lines();
    assert_eq!(ctx.len(), 4, "two runs of two, oldest first: {ctx:?}");
    assert!(ctx[0].contains("48"), "line 49, not 49: {ctx:?}");
    assert!(ctx[1].contains("49"), "{ctx:?}");
    assert!(ctx[2].contains("2498"), "{ctx:?}");
    assert!(ctx[3].contains("2499"), "{ctx:?}");
}

#[test]
fn an_inverted_search_never_jumps_and_still_prints_everything() {
    for (before, after) in [(0usize, 0usize), (2, 0), (0, 2), (1, 1)] {
        let hay = two_needles(3000, &[10, 20, 2500]);
        let cfg = Config {
            invert: true,
            before,
            after,
            line_numbers: true,
            ..cfg_default()
        };
        let (rec, gaps, _) = jumped_and_walked(b"needle", &hay, cfg, 64 * 1024);
        assert_eq!(gaps, 0, "-v must never jump: before={before} after={after}");
        assert_eq!(rec.matched.len(), 2997, "before={before} after={after}");
        assert!(
            !rec.matched
                .iter()
                .any(|l| l.windows(6).any(|w| w == b"needle")),
            "-v printed a line that matches: {:?}",
            String::from_utf8_lossy(&rec.matched[0])
        );
    }
}

#[test]
fn a_pattern_with_no_required_literal_is_explicitly_out_of_reach() {
    let mut hay = Vec::new();
    for i in 0..2000 {
        hay.extend_from_slice(format!("row {i:0>8} quiet zone\n").as_bytes());
    }
    assert!(
        !ByteRegex::new(b"w*z").unwrap().has_prefilter(),
        "the fixture's premise: `w*z` requires nothing"
    );
    let (rec, gaps, jumped_lines) = jumped_and_walked(b"w*z", &hay, cfg_default(), 64 * 1024);
    assert_eq!(
        gaps, 0,
        "no anchor means no jump, not a jump that finds nothing"
    );
    assert_eq!(jumped_lines, 0);
    assert_eq!(
        rec.matched.len(),
        2000,
        "the walk still has to find them all, got {}",
        rec.matched.len()
    );
    let sparse = two_needles(1700, &[10, 1600]);
    let (rec, gaps, _) = jumped_and_walked(b"needle", &sparse, cfg_default(), 64 * 1024);
    assert_eq!(rec.matched.len(), 2);
    assert!(gaps >= 1, "`needle` has an anchor and must jump");
}

#[test]
fn a_nullable_pattern_is_explicitly_out_of_reach() {
    let mut hay = two_needles(2000, &[5, 1500]);
    for i in 0..50 {
        hay.extend_from_slice(format!("blank filler {i}\n\n").as_bytes());
    }
    for pat in [&b"^"[..], b".*", b"a?", b"(a|)"] {
        let cfg = Config {
            line_numbers: true,
            ..cfg_default()
        };
        let (rec, gaps, _) = jumped_and_walked(pat, &hay, cfg, 64 * 1024);
        assert_eq!(
            gaps,
            0,
            "{:?} must never jump",
            String::from_utf8_lossy(pat)
        );
        assert_eq!(
            rec.matched.len(),
            2100,
            "{:?}",
            String::from_utf8_lossy(pat)
        );
        assert!(
            rec.matched.iter().any(|l| l == b"\n"),
            "{:?} lost the blank lines",
            String::from_utf8_lossy(pat)
        );
    }
}

#[test]
fn a_file_with_no_final_newline_is_numbered_through_its_last_line() {
    let mut hay = two_needles(3000, &[1, 2999]);
    let last = hay.len() - 1;
    assert_eq!(hay[last], b'\n');
    let tail = hay[last - 36..last].to_vec();
    hay.truncate(last);
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, gaps, _) = jumped_and_walked(b"needle", &hay, cfg, 64 * 1024);
    assert!(gaps >= 1, "the jump must have fired");
    assert_eq!(rec.matched.len(), 2);
    assert_eq!(rec.line_numbers, vec![Some(2), Some(3000)]);
    assert_eq!(
        rec.matched[1], tail,
        "the final unterminated line is reported whole"
    );
}

#[test]
fn an_empty_file_and_a_one_byte_file_are_both_uneventful() {
    for (hay, expect) in [
        (&b""[..], 0usize),
        (b"n", 0),
        (b"needle", 1),
        (b"\n", 0),
        (b"\n\n", 0),
    ] {
        let cfg = Config {
            line_numbers: true,
            ..cfg_default()
        };
        let (rec, _, _) = jumped_and_walked(b"needle", hay, cfg, 64 * 1024);
        assert_eq!(rec.matched.len(), expect, "hay={hay:?}");
    }
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, gaps, _) = jumped_and_walked(b"n", b"n", cfg, 64 * 1024);
    assert_eq!(rec.matched, vec![b"n".to_vec()]);
    assert_eq!(rec.line_numbers, vec![Some(1)]);
    assert_eq!(gaps, 0, "there is no line to step over");
}

#[test]
fn a_match_on_the_last_byte_of_the_buffer_is_found() {
    for (pat, hay) in [
        (&b"needle"[..], &b"ordinary text needle"[..]),
        (b"ee", b"ordinary text needle"),
        (b"dle", b"ordinary text needle"),
        (b"n", b"qqqqqqqqqqqqn"),
        (b"e", b"qqqqqqqqqqqqe"),
    ] {
        let cfg = Config {
            line_numbers: true,
            ..cfg_default()
        };
        let (rec, _, _) = jumped_and_walked(pat, hay, cfg, 64 * 1024);
        assert_eq!(
            rec.matched,
            vec![hay.to_vec()],
            "pat={:?}",
            String::from_utf8_lossy(pat)
        );
        assert_eq!(rec.line_numbers, vec![Some(1)]);
    }
}

#[test]
fn a_match_across_the_64_kib_fill_boundary_is_found_by_the_jump() {
    let mut hay: Vec<u8> = Vec::new();
    let mut i = 0u32;
    while hay.len() + 40 <= 65_534 {
        hay.extend_from_slice(format!("{i:0>39}\n").as_bytes());
        i += 1;
    }
    let pad = 65_534 - hay.len();
    assert!((8..=39).contains(&pad), "the fixture drifted: pad={pad}");
    hay.resize(65_534, b'0');
    hay.extend_from_slice(b"needle\n");
    for i in 0..8 {
        hay.extend_from_slice(format!("trailing ordinary line {i:0>8}\n").as_bytes());
    }
    hay.extend_from_slice(b"needle\n");
    for i in 0..8 {
        hay.extend_from_slice(format!("more ordinary line {i:0>10}\n").as_bytes());
    }
    let cfg = Config {
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, gaps, _) = jumped_and_walked(b"needle", &hay, cfg, 64 * 1024);
    assert_eq!(rec.matched.len(), 2, "both needles are found");
    assert!(
        rec.matched[0].windows(6).any(|w| w == b"needle"),
        "the whole match is inside the reported line: {:?}",
        String::from_utf8_lossy(&rec.matched[0])
    );
    assert!(gaps >= 1, "the jump must have fired somewhere in this file");
}

#[test]
fn before_context_reaches_back_across_a_jumped_gap() {
    let mut hay = two_needles(4000, &[]);
    hay.extend_from_slice(b"needle at the end\n");
    let cfg = Config {
        before: 2,
        line_numbers: true,
        ..cfg_default()
    };
    let (rec, gaps, _) = jumped_and_walked(b"needle", &hay, cfg, 64 * 1024);
    assert!(gaps >= 1, "the jump must have fired");
    let ctx = rec.context_lines();
    assert_eq!(ctx.len(), 2, "the two lines before the match: {ctx:?}");
    assert!(ctx[0].contains("3998"), "the wrong line: {ctx:?}");
    assert!(ctx[1].contains("3999"), "the wrong line: {ctx:?}");
    assert_eq!(rec.line_numbers, vec![Some(4001)]);
}

#[test]
fn the_byte_count_covers_jumped_regions() {
    let hay = two_needles(5000, &[0, 2500, 4999]);
    for chunk in [31usize, 512, 4096, 64 * 1024] {
        let re = ByteRegex::new(b"needle").unwrap();
        let cfg = cfg_default();
        let s = Searcher::with_candidates(&re, &re, cfg.clone());
        let mut bc = ByteCount(0);
        let mut lb = LineBuffer::new(&cfg);
        let mut src = Chunks { data: &hay, chunk };
        let mut read = |b: &mut [u8]| src.read(b);
        s.search_reader(&mut read, &mut bc, &mut lb)
            .expect("search");
        assert_eq!(bc.0, hay.len() as u64, "chunk={chunk}");
    }
}

#[test]
fn counting_is_unaffected_by_the_jump() {
    let hay = two_needles(6000, &[1000, 1001, 4000]);
    let cfg = Config {
        count: true,
        line_numbers: true,
        ..cfg_default()
    };
    let re = ByteRegex::new(b"needle").unwrap();

    let s = Searcher::with_candidates(&re, &re, cfg.clone());
    let mut rec = Recorded::default();
    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: &hay,
        chunk: 64 * 1024,
    };
    let mut read = |b: &mut [u8]| src.read(b);
    s.search_reader(&mut read, &mut rec, &mut lb)
        .expect("search");
    assert_eq!(rec.matched.len(), 0, "-c suppresses matched()");
    assert!(s.jumped_gaps() >= 1, "the jump must have fired");
    assert!(
        s.jumped_lines() > 0,
        "and it must have stepped over something"
    );

    let plain = Searcher::new(&re, cfg.clone());
    let mut bc = ByteCount(0);
    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: &hay,
        chunk: 64 * 1024,
    };
    let mut read = |b: &mut [u8]| src.read(b);
    plain
        .search_reader(&mut read, &mut bc, &mut lb)
        .expect("search");
    assert_eq!(
        bc.0,
        hay.len() as u64,
        "the walk counted the whole file and the jump must agree"
    );
}

/// Matcher whose `any_match_in` always returns `false`, verifying deciding masks settle lines directly.
struct DeafMatcher(ByteRegex);

impl crate::matcher::Matcher for DeafMatcher {
    fn find_at(&self, hay: &[u8], at: usize) -> Option<usize> {
        self.0.find_at(hay, at)
    }
    fn find_span_at(&self, hay: &[u8], at: usize) -> Option<core::ops::Range<usize>> {
        self.0.find_span_at(hay, at)
    }
    fn is_match_at(&self, hay: &[u8], at: usize) -> bool {
        self.0.is_match_at(hay, at)
    }
    fn any_match_in(&self, _line: &[u8], _cands: LineCandidates<'_>, _origin: Origin) -> bool {
        false
    }
}

impl CandidateSource for DeafMatcher {
    fn candidates<'b>(&'b self, hay: &'b [u8], out: &'b mut Vec<usize>) -> Candidates<'b> {
        self.0.candidates(hay, out)
    }
    fn map_candidates(&self, hay: &[u8], out: &mut crate::scan::BitMap) -> Option<Origin> {
        self.0.map_candidates(hay, out)
    }
    fn map_is_match_mask(&self, hay: &[u8]) -> Option<(usize, usize)> {
        self.0.map_is_match_mask(hay)
    }
}

#[test]
fn a_match_mask_settles_a_line_from_its_bits_with_no_confirm() {
    let hay = b"pub \nfn x\npub y\nfn\nxpub \nfn  x\npub x\nxfn x\nfn x\n";
    let re = ByteRegex::new(b"(pub|fn) [a-z]+").unwrap();
    let m = DeafMatcher(re);
    assert_eq!(
        m.map_is_match_mask(hay),
        Some((4, 5)),
        "the source has to offer the cut (4, the `fn ` branch) and the span \
         (5, the `pub ` branch) for this test to mean anything"
    );
    let cfg = cfg_default();
    let mut rec = Recorded::default();
    let mut lb = LineBuffer::new(&cfg);
    let mut src = Chunks {
        data: hay,
        chunk: 64 * 1024,
    };
    let mut read = |b: &mut [u8]| src.read(b);
    Searcher::with_candidates(&m, &m, cfg)
        .search_reader(&mut read, &mut rec, &mut lb)
        .expect("search");
    assert_eq!(
        rec.matched_lines(),
        vec!["fn x\n", "pub y\n", "pub x\n", "xfn x\n", "fn x\n"],
        "only lines holding a bit that a whole match fits in"
    );
}

#[test]
fn a_line_shorter_than_the_mask_offers_nothing_and_one_exactly_its_width_offers_one_bit() {
    let hay = b"xxxxxxx\nxxxxxxx\n";
    let mut bits = crate::scan::BitMap::new();
    crate::scan::byte_bits(b"xxx", 1, hay, &mut bits);
    assert!(bits.any_set(0, 4), "the map is a bit set at every `x`");

    let mut c = Candidates::of_mask(&bits, 4, 4);
    assert!(c.decides(), "a cuttable mask settles its lines");
    assert_eq!(c.mask_width(), 4);
    assert_eq!(c.in_line(0, 4).collect::<Vec<_>>(), vec![0]);
    assert_eq!(c.in_line(0, 3).collect::<Vec<_>>(), vec![]);
    assert_eq!(c.in_line(0, 0).collect::<Vec<_>>(), vec![]);
    assert_eq!(c.in_line(0, 7).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
    assert_eq!(c.in_line(8, 15).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
    let mut plain = Candidates::of_bits(&bits);
    assert!(!plain.decides());
    assert_eq!(plain.in_line(0, 4).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
    assert_eq!(plain.in_line(0, 0).collect::<Vec<_>>(), vec![]);
}

#[test]
fn a_terminator_map_too_short_to_cover_the_region_falls_back_instead_of_reading_past_it() {
    let term = b'\n';

    let mut buf = vec![b'x'; 512];
    for i in 0..32 {
        buf[i * 16] = term;
    }

    let expected = Core::count_lines(&buf, 0, buf.len(), term, None);
    assert_eq!(
        expected, 33,
        "32 terminators plus the trailing unterminated line"
    );

    let mut bm = crate::scan::BitMap::new();
    crate::scan::term_bits(term, &buf, &mut bm);
    let full = bm.words();
    assert_eq!(
        full.len(),
        buf.len().div_ceil(64),
        "the map covers the buffer"
    );
    assert_eq!(
        Core::count_lines(&buf, 0, buf.len(), term, Some(full)),
        expected,
        "a map long enough must agree with the no-map path"
    );

    for len in [0usize, 1, 2, 4, 7] {
        let short = alloc::vec![0u64; len];
        assert_eq!(
            Core::count_lines(&buf, 0, buf.len(), term, Some(&short)),
            expected,
            "a {len}-word map must not be read past its end and must agree \
             with the no-map path"
        );
    }

    for len in [0usize, 1, 3, 6] {
        let short = alloc::vec![0u64; len];
        assert_eq!(
            Core::count_lines(&buf, 256, buf.len(), term, Some(&short)),
            Core::count_lines(&buf, 256, buf.len(), term, None),
            "an offset region over a {len}-word map must agree with no map"
        );
    }
}

#[test]
fn no_core_drops_the_whole_buffer_rather_than_retaining_it() {
    let buf: Vec<u8> = alloc::vec![b'x'; 4096];
    let drop = drop_before_next_fill(None, &buf, 0, b'\n', 0);
    assert_eq!(
        drop,
        buf.len(),
        "with no Core nothing is owed, so the whole buffer must be dropped; \
         retained = seen.len() - drop would otherwise be the whole buffer"
    );
    assert_eq!(
        buf.len() - drop,
        0,
        "nothing may be retained before the first match"
    );
    assert_eq!(drop_before_next_fill(None, &[], 0, b'\n', 0), 0);
    for ctx in [0usize, 1, 4, 64] {
        assert_eq!(
            drop_before_next_fill(None, &buf, ctx, b'\n', 0),
            buf.len(),
            "max_context={ctx} must not change the no-Core answer"
        );
    }
}

fn utf8_len(b: u8) -> usize {
    match b {
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => 1,
    }
}

/// [`UnicodeMatcher`] matching `e` followed by two UTF-8 codepoints while counting delegate calls.
struct AskedDelegate<'a> {
    asked: &'a core::sync::atomic::AtomicUsize,
}

impl crate::hybrid::UnicodeMatcher for AskedDelegate<'_> {
    fn find_span(&self, line: &[u8], at: usize) -> Option<core::ops::Range<usize>> {
        self.asked
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let mut i = at;
        while i < line.len() {
            if line[i] == b'e' {
                let mut j = i + 1;
                let mut whole = true;
                for _ in 0..2 {
                    if j >= line.len() {
                        whole = false;
                        break;
                    }
                    let n = utf8_len(line[j]);
                    if j + n > line.len() {
                        whole = false;
                        break;
                    }
                    j += n;
                }
                if whole {
                    return Some(i..j);
                }
            }
            i += 1;
        }
        None
    }
}

#[test]
fn a_mask_bit_does_not_settle_a_line_the_byte_engine_may_not_decide() {
    use crate::hybrid::HybridMatcher;
    use core::sync::atomic::{AtomicUsize, Ordering};

    let re = ByteRegex::new(b"e.{2}").unwrap();
    let asked = AtomicUsize::new(0);
    let hyb = HybridMatcher::new(&re, AskedDelegate { asked: &asked });
    let hay = "zz\neab\ne\u{e9}\ne\u{e9}a\nxa\n".as_bytes();
    assert!(
        CandidateSource::map_is_match_mask(&hyb, hay).is_some(),
        "the mask settle must be engaged on this fixture"
    );
    let mut rec = Recorded::default();
    Searcher::with_candidates(&hyb, &hyb, cfg_default())
        .search_slice(hay, &mut rec)
        .unwrap();
    assert_eq!(
        rec.matched_lines(),
        alloc::vec!["eab\n".to_string(), "e\u{e9}a\n".to_string()],
        "the delegate owns both non-ASCII lines: its reject must win over \
         the byte engine's bit and its accept must survive it"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "exactly the two non-ASCII lines may reach the delegate"
    );
}

#[test]
fn a_clean_line_without_a_candidate_is_not_a_match() {
    use crate::hybrid::HybridMatcher;
    use core::sync::atomic::AtomicUsize;

    let re = ByteRegex::new(b"e.{2}").unwrap();
    let asked = AtomicUsize::new(0);
    let hyb = HybridMatcher::new(&re, AskedDelegate { asked: &asked });
    let mut hay: Vec<u8> = Vec::new();
    for i in 0..200 {
        if i == 100 {
            hay.extend_from_slice(b"zz\n");
        } else {
            hay.extend_from_slice(b"eab\n");
        }
    }
    let mut rec = Recorded::default();
    Searcher::with_candidates(&hyb, &hyb, cfg_default())
        .search_slice(&hay, &mut rec)
        .unwrap();
    let matched = rec.matched_lines();
    assert_eq!(matched.len(), 199, "every `eab` and not the `zz` line");
    assert!(
        !matched.iter().any(|l| l == "zz\n"),
        "a line with no candidate and no bit must not settle as a match"
    );
}

#[test]
fn a_clean_match_window_settles_a_non_ascii_line_without_the_delegate() {
    use crate::hybrid::HybridMatcher;
    use core::sync::atomic::{AtomicUsize, Ordering};

    let re = ByteRegex::new(b"e.{2}").unwrap();
    let asked = AtomicUsize::new(0);
    let hyb = HybridMatcher::new(&re, AskedDelegate { asked: &asked });
    let hay = "e\u{e9}eab\n".as_bytes();
    let mut rec = Recorded::default();
    Searcher::with_candidates(&hyb, &hyb, cfg_default())
        .search_slice(hay, &mut rec)
        .unwrap();
    assert_eq!(
        rec.matched_lines(),
        alloc::vec!["e\u{e9}eab\n".to_string()],
        "the clean window at `eab` proves the line matches in both engines"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a line with a clean match window never reaches the delegate"
    );
}

#[test]
fn search_windows_decodes_utf16_bom_and_honours_early_stop() {
    use crate::encoding::Bom;

    let text = "first line\nsecond needle\nthird needle\n";
    let mut utf16 = alloc::vec![0xFFu8, 0xFEu8];
    for u in text.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    let mut raw_no_bom = alloc::vec::Vec::new();
    for u in text.encode_utf16() {
        raw_no_bom.extend_from_slice(&u.to_le_bytes());
    }

    let re = ByteRegex::new(b"needle").unwrap();
    let mut scratch = Scratch::new();
    let mut offsets = alloc::vec::Vec::new();

    // Sniffed BOM in search_windows.
    let mut cfg_sniff = cfg_default();
    cfg_sniff.bom_sniffing = true;
    let mut rec = Recorded::default();
    let keep = Searcher::new(&re, cfg_sniff)
        .search_windows(&utf16, &mut rec, &mut scratch, &mut offsets)
        .unwrap();
    assert!(keep);
    assert_eq!(
        rec.matched_lines(),
        alloc::vec!["second needle\n", "third needle\n"]
    );

    // Forced BOM without leading BOM bytes.
    let mut cfg_forced = cfg_default();
    cfg_forced.forced_bom = Some(Bom::Utf16Le);
    let mut rec_forced = Recorded::default();
    Searcher::new(&re, cfg_forced)
        .search_windows(&raw_no_bom, &mut rec_forced, &mut scratch, &mut offsets)
        .unwrap();
    assert_eq!(
        rec_forced.matched_lines(),
        alloc::vec!["second needle\n", "third needle\n"]
    );

    // Returning Ok(false) when the sink stops early.
    struct StopOnFirst;
    impl Sink for StopOnFirst {
        type Error = core::convert::Infallible;
        fn matched(&mut self, _m: &SinkMatch<'_>) -> Result<bool, Self::Error> {
            Ok(false)
        }
        fn context(&mut self, _c: &SinkContext<'_>) -> Result<bool, Self::Error> {
            Ok(true)
        }
        fn finish(&mut self, _f: &SinkFinish<'_>) -> Result<(), Self::Error> {
            Ok(())
        }
    }
    let keep_stop = Searcher::new(&re, cfg_default())
        .search_windows(
            b"one needle\ntwo needle\n",
            &mut StopOnFirst,
            &mut scratch,
            &mut offsets,
        )
        .unwrap();
    assert!(!keep_stop);
}

#[test]
fn search_reader_byte_count_does_not_double_count_retained_bytes_on_roll() {
    let input = b"ctx1\nctx2\nneedle1\npad1\npad2\npad3\nctx3\nctx4\nneedle2\n";
    let re = ByteRegex::new(b"needle").unwrap();
    let mut cfg = cfg_default();
    cfg.before = 2;
    cfg.buffer_capacity = 16;

    #[derive(Default)]
    struct ByteCounter {
        matches: usize,
        byte_count: u64,
    }
    impl Sink for ByteCounter {
        type Error = core::convert::Infallible;
        fn matched(&mut self, _m: &SinkMatch<'_>) -> Result<bool, Self::Error> {
            self.matches += 1;
            Ok(true)
        }
        fn context(&mut self, _c: &SinkContext<'_>) -> Result<bool, Self::Error> {
            Ok(true)
        }
        fn finish(&mut self, f: &SinkFinish<'_>) -> Result<(), Self::Error> {
            self.byte_count = f.byte_count;
            Ok(())
        }
    }

    let mut rec = ByteCounter::default();
    let mut rest: &[u8] = input;
    let mut read = |b: &mut [u8]| -> Result<usize, core::fmt::Error> {
        let n = core::cmp::min(b.len(), rest.len());
        b[..n].copy_from_slice(&rest[..n]);
        rest = &rest[n..];
        Ok(n)
    };
    let mut lb = LineBuffer::new(&cfg);
    Searcher::new(&re, cfg)
        .search_reader(&mut read, &mut rec, &mut lb)
        .unwrap();
    assert_eq!(rec.matches, 2);
    assert_eq!(rec.byte_count, input.len() as u64);
}

#[test]
fn simd_bitmap_popcount_and_prev_term_match_scalar() {
    // 64 words = 4096 bits, exercising 32-word (2048-bit) AVX-512 unroll,
    // 8-word AVX-512 tail, 4/8-word AVX2, NEON, and all partial-word edges.
    let mut lcg = 0xCAFE_BABE_DEAD_BEEFu64;
    let mut words = alloc::vec![0u64; 64];
    for (i, w) in words.iter_mut().enumerate() {
        if i % 9 == 0 {
            *w = 0; // sparse zero gaps for prev_term vector skip
        } else if i % 11 == 0 {
            *w = u64::MAX; // saturated words for popcount overflow checks
        } else {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *w = lcg;
        }
    }
    let total_bits = words.len() * 64;

    let points = [
        0usize, 1, 7, 63, 64, 65, 127, 128, 255, 256, 511, 512, 1024, 2047, 2048, 2113, 3072, 4095,
        4096,
    ];
    for &from in &points {
        for &to in &points {
            if to > total_bits {
                continue;
            }
            let want = scalar_count_set_in(&words, from, to);
            assert_eq!(
                count_set_in(&words, from, to),
                want,
                "count_set_in({from}..{to})"
            );
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            {
                if crate::detect::avx512_vpopcntdq() {
                    let got = unsafe { avx512_count_set_in(&words, from, to) };
                    assert_eq!(got, want, "avx512_count_set_in({from}..{to})");
                }
                if crate::detect::avx2() {
                    let got = unsafe { avx2_count_set_in(&words, from, to) };
                    assert_eq!(got, want, "avx2_count_set_in({from}..{to})");
                }
            }
        }
    }

    // Also verify sparse single-bit patterns for prev_term across 8-word and 4-word boundaries.
    let mut sparse = alloc::vec![0u64; 64];
    sparse[3] = 1u64 << 42;
    sparse[19] = 1u64 << 0;
    sparse[40] = 1u64 << 63;

    for bm in [&words, &sparse, &alloc::vec![0u64; 64]] {
        for from in (0..=total_bits).step_by(17) {
            let want = scalar_prev_term(bm, from);
            assert_eq!(prev_term(bm, from), want, "prev_term({from})");
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            {
                if crate::detect::avx512bw() {
                    let got = unsafe { avx512_prev_term(bm, from) };
                    assert_eq!(got, want, "avx512_prev_term({from})");
                }
                if crate::detect::avx2() {
                    let got = unsafe { avx2_prev_term(bm, from) };
                    assert_eq!(got, want, "avx2_prev_term({from})");
                }
            }
        }
    }
}
