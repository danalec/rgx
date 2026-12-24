// SPDX-License-Identifier: AGPL-3.0-only

//! Unit tests for `ByteRegex` ranged pre-confirm checks, anchor selection,
//! cost-model crossovers, glob flags, escaping, and replacement expansion.

use super::*;

fn fast(re: &ByteRegex) -> &FastLiteral {
    assert!(
        re.fast.is_some(),
        "the pattern has no prefilter at all, so there is nothing to test"
    );
    re.fast.as_ref().expect("checked above")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn a_variable_length_prefix_builds_a_ranged_check() {
    let re = ByteRegex::new(b"(pub|fn) [a-z]+").expect("compiles");
    let rs = &fast(&re).ranged;
    assert_eq!(
        rs.len(),
        1,
        "the space after the alternation is the one ranged entry there is"
    );
    assert_eq!(
        (rs[0].lo, rs[0].hi),
        (2, 3),
        "`fn ` puts the space at offset 2 and `pub ` at offset 3, and the \
         range has to be both"
    );
    assert_eq!(
        rs[0].bits[usize::from(b' ' >> 6)] >> (b' ' & 63) & 1,
        1,
        "and it is a space"
    );
}

#[test]
fn a_pattern_with_nothing_to_range_over_gets_no_ranged_check() {
    for (pat, why) in [
        (&b"e[0-9]"[..], "exact offsets only"),
        (b"foo.*bar", "`bar` is at 3 or later and `.*` never ends"),
        (b"\\w+", "no required byte at an unknown offset"),
        (b"a*bc", "the `b` is at 0 or later, unbounded"),
        (b"^a.*b$", "same, and behind an assertion"),
        (b"pub fn", "a whole-pattern literal is its own confirm"),
    ] {
        let re = ByteRegex::new(pat).expect("compiles");
        let got = re.fast.as_ref().map_or(0, |f| f.ranged.len());
        assert_eq!(
            got,
            0,
            "{:?} should build no ranged check ({why})",
            text(pat)
        );
    }
}

#[test]
fn a_ranged_check_never_rejects_a_position_the_vm_accepts() {
    let re = ByteRegex::new(b"(pub|fn) [a-z]+").expect("compiles");
    let f = re.fast.as_ref().expect("has a prefilter");
    let r = &f.ranged[0];
    let mut line = Vec::new();
    let mut checked = 0usize;
    for head in [
        "", "p", "pu", "pub", "pubb", "f", "fn", "zz", "fn(", "pub(", "fn x", "pub  y",
    ] {
        for tail in ["", " ", "x ", "  ", "x  ", "xy ", " x", "  y"] {
            line.clear();
            line.extend_from_slice(head.as_bytes());
            line.extend_from_slice(tail.as_bytes());
            line.extend_from_slice(b"abcd");
            for s in 0..=line.len() {
                let held = r.holds(&line, s);
                if !held {
                    assert!(
                        !vm::matches_at(&re.prog, &line, s),
                        "the check rejected a real match at {s} of {:?}",
                        text(&line)
                    );
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 500, "the fixture has to actually cover positions");
}

#[test]
fn a_ranged_check_never_reads_past_the_end_of_a_line() {
    let re = ByteRegex::new(b"(pub|fn) [a-z]+").expect("compiles");
    let r = &fast(&re).ranged[0];
    for len in 0..12usize {
        let line = vec![b'a'; len];
        for s in 0..=line.len() {
            assert!(
                !r.holds(&line, s),
                "a line of {len} `a`s held the space check at {s}"
            );
        }
    }
    assert!(!r.holds(b"", 0));
    assert!(!r.holds(b"f", 0));
    assert!(!r.holds(b"fn", 0), "offset 3 is past the end of `fn`");
    assert!(!r.holds(b"pub", 0), "offset 3 is past the end of `pub`");
    assert!(r.holds(b"fn ", 0), "the space is at 2, inside the line");
    assert!(r.holds(b"pub ", 0), "and at 3");
    assert!(
        r.holds(b"pub z", 0),
        "with a match at the last byte of the line"
    );
}

#[test]
fn a_substring_anchor_is_only_built_once_and_only_known_when_its_offset_is() {
    let re = ByteRegex::new(b"foo.*bar").expect("compiles");
    let f = fast(&re);
    let subs: alloc::vec::Vec<(usize, bool, alloc::vec::Vec<u8>)> = f
        .anchors
        .iter()
        .filter_map(|a| match &a.scan {
            FastScan::Sub { needle } => Some((a.at, a.known, needle.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(subs.len(), 1, "one literal, one substring anchor");
    assert!(subs[0].1, "and it is the known one");
    assert_eq!(subs[0].0, 0, "sitting at offset 0");
    assert_eq!(subs[0].2, b"foo".to_vec());

    let re2 = ByteRegex::new(br"\d+xx").expect("compiles");
    let f2 = fast(&re2);
    let subs2: alloc::vec::Vec<(bool, alloc::vec::Vec<u8>)> = f2
        .anchors
        .iter()
        .filter_map(|a| match &a.scan {
            FastScan::Sub { needle } => Some((a.known, needle.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(subs2.len(), 1);
    assert!(
        !subs2[0].0,
        "an unknown-offset literal stays unknown; reading it as known is the \
         false negative the guard in `search` exists for"
    );
    assert_eq!(subs2[0].1, b"xx".to_vec());
}

#[test]
fn a_caseless_literal_never_becomes_a_known_substring_anchor() {
    for pat in [
        &b"(?i)pub fn"[..],
        b"(?i)foo.bar",
        b"(?i)Er.",
        b"(?i)[ab]cd",
        b"(?i)needle",
    ] {
        let re = ByteRegex::new(pat).expect("compiles");
        let Some(f) = re.fast.as_ref() else { continue };
        let known_sub = f
            .anchors
            .iter()
            .any(|a| a.known && matches!(a.scan, FastScan::Sub { .. }));
        assert!(
            !(known_sub && re.is_case_insensitive()),
            "{:?} built a known-offset `Sub` while case folding, which would \
             find one spelling of the literal and not the other",
            text(pat)
        );
    }
}

#[test]
fn a_substring_scan_reports_every_occurrence_including_overlapping_ones() {
    for len in 1..=8usize {
        let needle: alloc::vec::Vec<u8> = (0..len).map(|i| b'a' + (i % 3) as u8).collect();
        for repeats in 1..=4usize {
            let hay: alloc::vec::Vec<u8> = needle.repeat(repeats);
            let mut want: alloc::vec::Vec<usize> = Vec::new();
            for p in 0..=hay.len().saturating_sub(len) {
                if hay[p..p + len] == needle[..] {
                    want.push(p);
                }
            }
            assert!(
                want.len() >= repeats,
                "the fixture must produce overlapping occurrences for len={len} \
                 repeats={repeats}, got {want:?}"
            );
            let got: alloc::vec::Vec<usize> = sub_offsets(&hay, &needle).collect();
            assert_eq!(
                got, want,
                "len={len} repeats={repeats}: a lost occurrence is a lost match"
            );
            let mut padded: alloc::vec::Vec<u8> = b"zz".to_vec();
            padded.extend_from_slice(&hay);
            padded.extend_from_slice(b"zz");
            let want2: alloc::vec::Vec<usize> = (0..=padded.len() - len)
                .filter(|&p| padded[p..p + len] == needle[..])
                .collect();
            let got2: alloc::vec::Vec<usize> = sub_offsets(&padded, &needle).collect();
            assert_eq!(got2, want2, "len={len} repeats={repeats}, padded");
        }
    }
}

#[test]
fn an_overlapping_required_literal_is_still_a_candidate() {
    use crate::matcher::Matcher as _;
    let re = ByteRegex::new(b"xx[0-9]zz").expect("compiles");
    let parsed = crate::syntax::parse(b"xx[0-9]zz").expect("parses");
    let prog = crate::nfa::compile(&parsed.ast, parsed.groups);
    let mut hay: alloc::vec::Vec<u8> = Vec::new();
    while hay.len() < 8 * 1024 + 6 {
        hay.extend_from_slice(b"xxx7zz");
    }
    let mut out: Vec<usize> = Vec::new();
    re.fast_candidates(&hay, &mut out);

    let mut starts = 0usize;
    for at in 0..hay.len() {
        if vm::matches_at(&prog, &hay, at) {
            starts += 1;
            assert!(
                out.binary_search(&at).is_ok(),
                "the match at {at} is not a candidate, so nothing will \
                 confirm it"
            );
        }
    }
    assert!(
        starts > 1000,
        "the fixture must contain matches, got {starts}"
    );

    let chosen = re.chosen_anchor(&hay).expect("has an anchor");
    let want: Vec<usize> = (0..=hay.len() - 2)
        .filter(|&p| &hay[p..p + 2] == b"xx")
        .collect();
    let overlapping = want.windows(2).filter(|w| w[1] == w[0] + 1).count();
    assert!(
        overlapping > 1000,
        "the fixture must produce overlapping occurrences, got {overlapping}"
    );
    if chosen.kind == "sub" {
        assert_eq!(
            out, want,
            "every `xx` is a candidate, including the second `xx` of a `xxx`"
        );
    }
    for at in 0..hay.len() {
        assert_eq!(
            re.is_match_at(&hay, at),
            vm::matches_at(&prog, &hay, at),
            "at {at}"
        );
    }
}

#[test]
fn an_overlapping_literal_behind_an_unknown_offset_is_still_a_candidate() {
    let re = ByteRegex::new(br"\d+xx").expect("compiles");
    let mut hay: alloc::vec::Vec<u8> = Vec::new();
    while hay.len() < 8 * 1024 + 4 {
        hay.extend_from_slice(b"1xxx");
    }
    let chosen = re.chosen_anchor(&hay).expect("has an anchor");
    assert_eq!(
        chosen.kind,
        "sub",
        "this fixture exists to put the engine on the unknown-offset \
         substring scan, and it did not; anchors were {:?}",
        re.anchor_info()
    );
    assert!(
        !chosen.known,
        "and it has to be the UNKNOWN one -- a known offset would confirm \
         anchored and the whole-line confirm would not be in play"
    );
    let mut out: Vec<usize> = Vec::new();
    re.fast_candidates(&hay, &mut out);
    let want: Vec<usize> = (0..=hay.len() - 2)
        .filter(|&p| &hay[p..p + 2] == b"xx")
        .collect();
    assert_eq!(
        out, want,
        "every `xx` is a candidate, including the two that overlap"
    );
    let overlapping = want.windows(2).filter(|w| w[1] == w[0] + 1).count();
    assert!(
        overlapping > 1000,
        "the fixture must produce overlapping occurrences, got {overlapping}"
    );
}

#[test]
fn a_pattern_with_no_ranged_path_still_answers_every_position() {
    use crate::matcher::Matcher as _;
    let cases: &[(&[u8], &[u8], &[usize])] = &[
        (b"\\w+", b"ab", &[0, 1]),
        (b"\\w+", b"a b", &[0, 2]),
        (b"\\w+", b"", &[]),
        (b"a?b", b"ab", &[0, 1]),
        (b"a?b", b"b", &[0]),
        (b"a?b", b"zzb", &[2]),
        (b"a?b", b"", &[]),
        (b"a*b", b"aaab", &[0, 1, 2, 3]),
        (b"a*b", b"b", &[0]),
        (b"a*b", b"", &[]),
        (b"a*b", b"aaa", &[]),
        (b".", b"a", &[0]),
        (b".", b"", &[]),
    ];
    for (pat, hay, starts) in cases {
        let re = ByteRegex::new(pat).expect("compiles");
        assert_eq!(
            re.fast.as_ref().map_or(0, |f| f.ranged.len()),
            0,
            "{:?} must not use the ranged path",
            text(pat)
        );
        let got: alloc::vec::Vec<usize> = (0..=hay.len())
            .filter(|&at| re.is_match_at(hay, at))
            .collect();
        assert_eq!(&got[..], *starts, "{:?} over {:?}", text(pat), text(hay));
    }
}

/// Cheapest anchor at swept confirm price `p` (`matchmask` and `premask` carry fixed self-prices).
fn argmin_rows(rows: &[AnchorCost], p: f64) -> &'static str {
    let mut best = 0usize;
    let mut best_score = f64::INFINITY;
    for (i, r) in rows.iter().enumerate() {
        let swept = !matches!(r.info.kind, "matchmask" | "premask");
        let score = if swept {
            r.cost - r.density * r.confirm_ns + r.density * p
        } else {
            r.cost
        };
        if score < best_score {
            best_score = score;
            best = i;
        }
    }
    rows[best].info.kind
}

#[test]
fn the_confirm_price_moves_exactly_the_anchors_it_is_supposed_to() {
    fn corpus() -> alloc::vec::Vec<u8> {
        let mut s = String::new();
        let mut i = 0usize;
        while s.len() < 200_000 {
            i += 1;
            s.push_str("pub fn ");
            s.push_str(&alloc::format!("{i}"));
            s.push_str("(&self, value: Option<u32>) -> Result<u32, Error> {\n");
            s.push_str("    let mut total = 0u32; // compute every value\n");
            s.push_str("    Err(Error { code: 7 })\n}\n");
            s.push_str("the quick brown fox jumps over the lazy dog\n");
        }
        s.into_bytes()
    }
    let hay = corpus();

    // (pattern, expected anchor kind, crossover confirm price floor in ns)
    let cases: &[(&[u8], &str, f64)] = &[
        (b"e", "byte", 0.0),
        (b"fn main", "sub", 0.0),
        (b"pub fn", "sub", 0.0),
        (b"let mut", "sub", 0.0),
        (b"e.", "byte", 0.0),
        (b"a|b|c", "matchmask", 0.10),
        (b"e[0-9]", "mask2", 0.46),
        (b"foo.*bar", "sub", 0.0),
        (b"(pub|fn) [a-z]+", "matchmask", 12.02),
    ];

    for &(pat, want, floor) in cases {
        let re = ByteRegex::new(pat).expect("compiles");
        let chosen = re
            .chosen_anchor(&hay)
            .unwrap_or_else(|| panic!("{:?} has no anchor", text(pat)));
        assert_eq!(
            chosen.kind,
            want,
            "{:?} chose {} -- if the price constants moved, this is the \
             failure that says so",
            text(pat),
            chosen.kind
        );

        let shipped = re.confirm_price();
        assert!(
            shipped > floor,
            "{:?}: the price assertion is vacuous",
            text(pat)
        );
        let rows = re.anchor_costs_sampled(&hay, Sampling::Spread16);
        assert_eq!(
            argmin_rows(&rows, shipped),
            want,
            "{:?}: the model and the measurement disagree at the shipped              price, so the floor below is measuring a different decision",
            text(pat)
        );
        let argmin_at = |p: f64| argmin_rows(&rows, p);
        let mut moves_at = f64::NEG_INFINITY;
        let mut p = shipped;
        while p > 0.0 {
            p -= 0.01;
            if argmin_at(p) != want {
                moves_at = p + 0.01;
                break;
            }
        }
        assert!(
            moves_at <= floor + 0.011,
            "{:?}: lowering the price to {moves_at:.2} ns moves it off {want} -- \
             this test says the floor is {floor:.2} ns, and the shipped price \
             is {shipped:.1} ns",
            text(pat),
        );
    }
}

#[test]
fn the_remembered_plan_is_the_measured_plan() {
    let hay: alloc::vec::Vec<u8> = std::iter::repeat_n(
        b"pub fn e7 x1 the quick brown fox jumps over the lazy dog\n".as_slice(),
        2000,
    )
    .flatten()
    .copied()
    .collect();
    for pat in [&b"e."[..], b"e[0-9]", b"foo.*bar", b"(pub|fn) [a-z]+"] {
        let re = ByteRegex::new(pat).expect("compiles");
        let first = re.chosen_anchor(&hay).expect("an anchor");
        let second = re.chosen_anchor(&hay).expect("an anchor");
        assert_eq!(first.kind, second.kind, "{:?}", text(pat));
        let other = ByteRegex::new(pat).expect("compiles");
        assert_eq!(
            other.chosen_anchor(&hay).expect("an anchor").kind,
            first.kind,
            "{:?} is not reproducible from the bytes",
            text(pat)
        );
    }
}

#[test]
fn e_09_candidates_are_a_tie_the_prices_break() {
    let line = b"pub fn e7 x1 the quick brown fox jumps over the lazy dog\n";
    let mut code: alloc::vec::Vec<u8> = alloc::vec::Vec::with_capacity(line.len() * 2000);
    for _ in 0..2000 {
        code.extend_from_slice(line);
    }
    let re = ByteRegex::new(b"e[0-9]").expect("compiles");
    let rows = re.anchor_costs_sampled(&code, Sampling::Whole);
    let hits = re.anchor_hits(&code);
    let (mask2, mmask) = (
        rows.iter().position(|r| r.info.kind == "mask2"),
        rows.iter().position(|r| r.info.kind == "matchmask"),
    );
    let (Some(m2), Some(mm)) = (mask2, mmask) else {
        panic!("e[0-9] no longer offers both a two-position mask and a match mask");
    };

    assert!(
        hits[m2].abs_diff(hits[mm]) <= 4,
        "e[0-9]'s two-position mask fires {} times and its match mask {} --          they test the same two bytes, and a larger gap means one of them is          no longer the anchor this claim is about",
        hits[m2],
        hits[mm]
    );
    assert_eq!(rows[m2].density, rows[mm].density, "the tie is not exact");

    let (n2, n1) = (rows[m2].ns_per_byte, rows[mm].ns_per_byte);
    let (p2, p1) = (rows[m2].confirm_ns, rows[mm].confirm_ns);
    let m2m = rows[m2].materialise_ns;
    let denom = (p2 + m2m - p1).max(1e-9);
    let crossing = (n1 - n2) / denom;
    assert!(
        crossing > 0.0,
        "the two anchors cannot be separated by density at all:          ns/byte {n2} vs {n1}, price {p2} + materialise {m2m} vs {p1}"
    );
    assert!(
        crossing > 3.21e-3,
        "the crossover is {crossing:.2e}, which the hex-table fill's own          3.21e-3 density crosses -- the plan will follow the outlier"
    );
    let pick_at = |d: f64| {
        re.anchor_costs_at(&[0.0, d, d])
            .iter()
            .enumerate()
            .filter(|(_, r)| r.info.kind == "mask2" || r.info.kind == "matchmask")
            .min_by(|a, b| a.1.cost.total_cmp(&b.1.cost))
            .map(|(i, _)| re.anchor_info()[i].kind)
            .unwrap_or_default()
    };
    assert_eq!(
        alloc::string::ToString::to_string(&pick_at(crossing * 0.5)),
        "mask2",
        "below the crossing the two-position mask must win"
    );
    assert_eq!(
        alloc::string::ToString::to_string(&pick_at(crossing * 4.0)),
        "matchmask",
        "above the crossing the match mask must win -- and this haystack, at          {:.2e}, is above it",
        rows[m2].density
    );
    assert!(
        rows[mm].cost < rows[m2].cost,
        "this haystack is at {:.2e}, above the {:.2e} crossing, so the match          mask is the cheaper of the two here and the test's premise is          wrong rather than the model",
        rows[m2].density,
        crossing
    );
}

#[test]
fn an_unrepresentative_fill_pools_rather_than_replaces() {
    let code: alloc::vec::Vec<u8> = std::iter::repeat_n(
        b"pub fn e7 x1 the quick brown fox jumps over the lazy dog\n".as_slice(),
        2000,
    )
    .flatten()
    .copied()
    .collect();
    let mut table: alloc::vec::Vec<u8> = Vec::new();
    while table.len() < code.len() * REPLAN {
        table.extend_from_slice(b"    0x3c00, 0x3c00, 0x0000, 0x1e00, 0x3c00, 0x0e07,\r");
    }
    let alone = ByteRegex::new(b"(pub|fn) [a-z]+").expect("compiles");
    assert_eq!(
        alone.chosen_anchor(&table).expect("an anchor").kind,
        "masked",
        "the hex-table fill is no longer adversarial; make it barer"
    );
    let re = ByteRegex::new(b"(pub|fn) [a-z]+").expect("compiles");
    let first = re.chosen_anchor(&code).expect("an anchor");
    assert_eq!(first.kind, "matchmask");
    let second = re.chosen_anchor(&table).expect("an anchor");
    assert_eq!(
        second.kind, "matchmask",
        "the hex-table fill overturned a plan made on representative bytes"
    );
}

#[test]
fn unicode_mode_flags_parse_as_no_ops() {
    for pat in [
        &b"(?-u)^src/.*\\.rs$"[..],
        b"(?u)^a$",
        b"(?-u)(?i)^Abc$",
        b"(?-u:a)b",
    ] {
        ByteRegex::new(pat).unwrap_or_else(|e| panic!("{pat:?} must compile: {e:?}"));
    }
    let re = ByteRegex::new(b"(?-u)^.$").expect("compiles");
    assert!(re.search(b"x", 0).is_some());
    assert!(
        re.search(b"\xe2", 0).is_some(),
        "a byte engine matches one byte"
    );
    let plain = ByteRegex::new(b"^.$").expect("compiles");
    assert_eq!(
        re.search(b"\xe2", 0).map(|m| (m.start, m.end)),
        plain.search(b"\xe2", 0).map(|m| (m.start, m.end)),
    );
}

#[test]
fn translated_globs_run_against_the_oracle() {
    for (pat, hit, miss) in [
        (b"(?-u)^src/.*$" as &[u8], &b"src/main.rs"[..], &b"src"[..]),
        (
            b"(?-u)^(?:/?|.*/)Cargo\\.toml$",
            b"a/b/Cargo.toml",
            b"a/b/CargoXtoml",
        ),
        (b"(?-u)^[^/]*\\.rs$", b"main.rs", b"dir/main.rs"),
        (b"(?-u)^(?:a|b)\\.txt$", b"b.txt", b"c.txt"),
        (
            b"(?-u)^(?:/|/.*/)node_modules$",
            b"/x/y/node_modules",
            b"x/node_modules",
        ),
    ] {
        let ours = ByteRegex::new(pat).unwrap_or_else(|e| panic!("{pat:?}: {e:?}"));
        let theirs =
            regex::bytes::Regex::new(core::str::from_utf8(pat).expect("glob patterns are ASCII"))
                .expect("the oracle accepts what the translator emits");
        {
            let h = hit;
            let got = ours.is_match_at(h, 0);
            assert!(got, "{pat:?} should match {h:?}");
            assert_eq!(
                got,
                theirs.is_match(h),
                "{pat:?} on {h:?}: oracle disagrees"
            );
        }
        {
            let m = miss;
            let got = ours.is_match_at(m, 0);
            assert!(!got, "{pat:?} should NOT match {m:?}");
            assert_eq!(
                got,
                theirs.is_match(m),
                "{pat:?} on {m:?}: oracle disagrees"
            );
        }
    }
}

#[test]
fn escape_round_trips_the_literal_bytes() {
    for input in [
        &b"plain word_42"[..],
        b"a.b",
        b"a*b+c?d(e)f|g",
        b"^$[]{}-",
        b"back\\slash",
        b"tab\there",
        b"\x00\x1b\x7f",
        b"a[0-9]{2}(b|c)+$",
    ] {
        let quoted = super::escape(input);
        let re = ByteRegex::new(&quoted)
            .unwrap_or_else(|e| panic!("escape({input:?}) = {quoted:?} must compile: {e:?}"));
        assert!(
            re.is_match_at(input, 0),
            "escape({input:?}) = {quoted:?} must match the input"
        );
        if input.len() > 1 {
            let mut almost = input.to_vec();
            almost[0] = if almost[0] == b'a' { b'b' } else { b'a' };
            assert!(
                !re.is_match_at(&almost, 0),
                "escape({input:?}) = {quoted:?} also matched {almost:?}"
            );
        }
    }
    assert_eq!(super::escape(b"abc123"), b"abc123");
}

// Ripgrep-compatible `$` expansion: `$$` -> `$`, `${name}`/`${n}` braced references,
// and greedy alphanumeric `$name` (treated as group number only when all-digit).
#[test]
fn replacement_templates_expand_like_rg() {
    fn expand_all(pat: &str, hay: &str, tmpl: &str) -> String {
        let re = ByteRegex::new(pat.as_bytes()).expect("compiles");
        let bytes = hay.as_bytes();
        let mut out: Vec<u8> = Vec::new();
        let mut at = 0usize;
        for m in re.captures_iter(bytes) {
            out.extend_from_slice(&bytes[at..m.start]);
            re.expand(&m, tmpl.as_bytes(), bytes, &mut out);
            at = m.end;
        }
        out.extend_from_slice(&bytes[at..]);
        String::from_utf8(out).expect("utf8 in, utf8 out")
    }
    for (pat, hay, tmpl, want) in [
        (r"(\w+)=(\w+)", "a=1 bb=22", "$2=$1;", "1=a; 22=bb;"),
        (
            r"(?<key>\w+)=(?<val>\w+)",
            "a=1 bb=22",
            "[$val=$key]",
            "[1=a] [22=bb]",
        ),
        (
            r"(?<key>\w+)=(?<val>\w+)",
            "a=1 bb=22",
            "$2 -> $1;",
            "1 -> a; 22 -> bb;",
        ),
        (r"(\w+)", "abc", "<$0>${1}<$1>", "<abc>abc<abc>"),
        (
            r"(\w+)",
            "abc",
            "cost: $$5 ${0} $ end",
            "cost: $5 abc $ end",
        ),
        (r"(a)?b", "b", "x${1}y", "xy"),
        (r"(a)(z)?", "a", "${2}|${1}|$3|${99}", "|a||"),
        (r"(?<w>\w+)-(?<n>\d+)", "id-42", "$n/$w", "42/id"),
        (r"(\w+)", "abc", "X$1X", "X"),
        (r"(\w+)", "abc", "X${1}Y", "XabcY"),
        (r"(\w+)\s*=\s*(\w+)", "a=1", "$1$2$3", "a1"),
        (r"\b\w+\b", "one two", "$0 ", "one  two "),
    ] {
        let got = expand_all(pat, hay, tmpl);
        assert_eq!(got, want, "{pat} over {hay:?} with template {tmpl:?}");
    }
}

#[test]
fn a_grouped_repetition_does_not_pin_what_follows_it() {
    let hay = b"a=1 bb=22";
    let re = ByteRegex::new(b"(\\w+)=(\\w+)").expect("compiles");
    let m = re.search(hay, 3).expect("a match at or after 3");
    assert_eq!(
        (m.start, m.end),
        (4, 9),
        "the leftmost match is `bb=22` at 4, not `b=22` at 5"
    );
    assert_eq!(m.groups, vec![Some((4, 6)), Some((7, 9))]);
    for c in re.anchor_costs(hay) {
        assert_ne!(
            c.info.kind, "matchmask",
            "a mask that places a byte at a repetition's minimum width cannot decide"
        );
    }
}

#[test]
fn the_flagship_mask_still_decides() {
    let re = ByteRegex::new(b"(pub|fn) [a-z]+").expect("compiles");
    let costs = re.anchor_costs(b"pub fn helper");
    assert!(
        costs.iter().any(|c| c.info.kind == "matchmask"),
        "the match mask is gone from (pub|fn) [a-z]+: {:?}",
        costs.iter().map(|c| c.info.kind).collect::<Vec<_>>()
    );
}

#[test]
fn captures_iter_is_non_overlapping() {
    let re = ByteRegex::new(b"a+").expect("compiles");
    let spans: Vec<(usize, usize)> = re
        .captures_iter(b"baaa")
        .map(|m| (m.start, m.end))
        .collect();
    assert_eq!(spans, vec![(1, 4)], "one greedy match then the end");

    let re = ByteRegex::new(b"a*").expect("compiles");
    let spans: Vec<(usize, usize)> = re.captures_iter(b"baa").map(|m| (m.start, m.end)).collect();
    assert_eq!(
        spans,
        vec![(0, 0), (1, 3)],
        "an empty match, then the run -- and then it stops"
    );
}

#[test]
fn foo_dot_star_bar_direct_confirmation_and_quenching() {
    let re = ByteRegex::new(b"foo.*bar").expect("compiles");
    assert!(re.direct.is_some(), "foo.*bar must compile a DirectConfirm");
    let dc = re.direct.as_ref().unwrap();
    assert_eq!(dc.prefix, b"foo");
    assert_eq!(dc.suffix, b"bar");
    assert_eq!(dc.min_gap, 0);
    assert!(!dc.dot_all);

    assert!(re.line_matches(b"foo bar"));
    assert!(re.line_matches(b"123 foo middle text bar 456"));
    assert!(re.line_matches(b"foo___bar"));
    assert!(!re.line_matches(b"foo only"));
    assert!(!re.line_matches(b"bar only"));
    assert!(!re.line_matches(b"bar precedes foo"));
    assert!(!re.line_matches(b"foo\nbar"));

    assert!(re.is_match_at(b"foobar", 0));
    assert!(!re.is_match_at(b"foobar", 1));
    assert!(re.is_match_at(b"xxxfoobar", 3));

    let fl = fast(&re);
    assert!(
        !fl.suffix_checks.is_empty(),
        "foo.*bar prefilter must populate suffix_checks"
    );
    assert_eq!(fl.suffix_checks[0].needle, b"bar");
    assert_eq!(fl.suffix_checks[0].min_offset, 3);
    assert!(!fl.suffix_checks[0].dot_all);

    assert!(!fl.admits(b"bar foo baz", 4));
    assert!(fl.admits(b"foo bar", 0));

    let re_ci = ByteRegex::new_flags(b"(?i)foo.*bar", true).expect("compiles");
    assert!(re_ci.direct.is_some());
    assert!(re_ci.line_matches(b"FOO 123 BAR"));
    assert!(re_ci.line_matches(b"Foo middle Bar"));
    assert!(!re_ci.line_matches(b"Bar middle Foo"));
}

#[test]
fn two_byte_literal_maps_candidates() {
    use crate::searcher::CandidateSource;
    let re = ByteRegex::new(b"fn").expect("compiles");
    let hay = b"pub fn main() {\n    let x = 1;\n    fn helper() {}\n}\n";
    let mut bm = crate::scan::BitMap::new();
    let orig = re.map_candidates(hay, &mut bm);
    assert!(
        orig.is_some(),
        "2-byte literal must produce a candidate map"
    );
    assert!(bm.any_set(0, 10));
    assert!(bm.any_set(30, 45));
    assert!(!bm.any_set(15, 30));
}
