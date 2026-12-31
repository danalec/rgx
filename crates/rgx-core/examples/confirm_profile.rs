// SPDX-License-Identifier: AGPL-3.0-only

//! Benchmarks confirmation engines (`Fixed`, `MatchMask::holds`, and Pike VM)
//! over real candidate streams, per-line confirmation, and VM setup width.
//!
//! ```text
//! cargo run --release -p rgx-core --example confirm_profile -- [corpus-file] [patterns...]
//! ```

use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use rgx_core::fixed::Fixed;
use rgx_core::matcher::Matcher as _;
use rgx_core::regex::ByteRegex;
use rgx_core::scan::{MaskBranch, MaskTerm, MatchMask};
use rgx_core::searcher::{
    BinaryDetection, Candidates, Config, Origin, Searcher, Sink, SinkContext, SinkFinish, SinkMatch,
};

const ROUNDS: usize = 7;
const WARMUP: usize = 2;
const TARGET_MS: f64 = 60.0;

const BLOCK: usize = 64 * 1024;
const CAP: usize = 64 << 20;

const SHAPES: [&str; 8] = [
    "pub fn",
    "fn main",
    "let mut",
    "e[0-9]",
    "e.",
    "a|b|c",
    "foo.*bar",
    "(pub|fn) [a-z]+",
];

/// Alternation ladder over single bytes (increases instruction count while consuming 1 byte).
fn width_ladder() -> Vec<String> {
    const ALPHA: [&str; 6] = ["a", "b", "c", "d", "e", "f"];
    (1..=6)
        .map(|k| {
            let mut s = String::new();
            for b in &ALPHA[..k] {
                if !s.is_empty() {
                    s.push('|');
                }
                s.push_str(b);
            }
            s
        })
        .collect()
}

/// Minimum of `ROUNDS` timed rounds after `WARMUP` warmups, in ns per call.
fn time_ns(mut f: impl FnMut() -> u64) -> f64 {
    for _ in 0..WARMUP {
        black_box(f());
    }
    let t = Instant::now();
    black_box(f());
    let one = t.elapsed().as_secs_f64().max(1e-9);
    let iters = (TARGET_MS / 1e3 / one).clamp(1.0, 1000.0) as usize;
    let mut best = f64::INFINITY;
    for _ in 0..ROUNDS {
        let t = Instant::now();
        let mut sink = 0u64;
        for _ in 0..iters {
            sink = sink.wrapping_add(black_box(f()));
        }
        black_box(sink);
        best = best.min(t.elapsed().as_secs_f64() * 1e9 / iters as f64);
    }
    best
}

fn time_ns_acc(mut f: impl FnMut() -> u64) -> f64 {
    for _ in 0..WARMUP {
        black_box(f());
    }
    let t = Instant::now();
    black_box(f());
    let one = t.elapsed().as_secs_f64().max(1e-9);
    let iters = (TARGET_MS / 1e3 / one).clamp(1.0, 1000.0) as usize;
    let mut best = f64::INFINITY;
    for _ in 0..ROUNDS {
        let t = Instant::now();
        let mut sink = 0u64;
        for _ in 0..iters {
            sink = sink.wrapping_add(black_box(f()));
        }
        black_box(sink);
        best = best.min(t.elapsed().as_secs_f64() * 1e9 / iters as f64);
    }
    best
}

fn count_true(f: impl FnOnce() -> u64) -> u64 {
    black_box(f())
}

struct Gate {
    ok: bool,
    why: String,
}

impl Gate {
    fn pass() -> Self {
        Gate {
            ok: true,
            why: String::new(),
        }
    }

    fn of(labels: &[&str], hits: &[u64]) -> Self {
        let ref_hits = hits[0];
        if ref_hits == 0 {
            return Gate {
                ok: false,
                why: "reference engine matched 0 candidates -- nothing to price".into(),
            };
        }
        for (label, h) in labels.iter().zip(hits) {
            if *h != ref_hits {
                return Gate {
                    ok: false,
                    why: format!("{label} says {h} matches, reference says {ref_hits}"),
                };
            }
        }
        Gate::pass()
    }
}

struct Counter(u64);

impl Sink for Counter {
    type Error = std::convert::Infallible;

    fn matched(&mut self, _: &SinkMatch<'_>) -> Result<bool, Self::Error> {
        self.0 += 1;
        Ok(true)
    }
    fn context(&mut self, _: &SinkContext<'_>) -> Result<bool, Self::Error> {
        Ok(true)
    }
    fn finish(&mut self, _: &SinkFinish<'_>) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// `count: false` keeps `Config::needs_line_output` enabled so lines reach the sink.
fn cfg() -> Config {
    Config {
        count: false,
        binary: BinaryDetection::None,
        ..Config::default()
    }
}

fn mask_of(ast: &rgx_core::syntax::Ast) -> Option<MatchMask> {
    let plan = rgx_core::required::match_mask(ast)?;
    if !plan.decides {
        return None;
    }
    let branches: Vec<MaskBranch> = plan
        .branches
        .iter()
        .map(|b| MaskBranch {
            terms: b
                .iter()
                .map(|s| MaskTerm {
                    class: s.class,
                    shift: s.at,
                })
                .collect::<Vec<MaskTerm>>(),
        })
        .collect();
    MatchMask::new(branches, plan.decides)
}

/// Direct inlined byte comparisons establishing the confirmation floor.
#[inline(always)]
fn hand(pat: &str, hay: &[u8], s: usize) -> bool {
    let g = |i: usize| hay[s + i];
    match pat {
        "e" => g(0) == b'e',
        "e." => g(0) == b'e' && g(1) != b'\n',
        "e[0-9]" => g(0) == b'e' && g(1).is_ascii_digit(),
        "pub fn" => {
            g(0) == b'p'
                && g(1) == b'u'
                && g(2) == b'b'
                && g(3) == b' '
                && g(4) == b'f'
                && g(5) == b'n'
        }
        "fn main" => {
            g(0) == b'f'
                && g(1) == b'n'
                && g(2) == b' '
                && g(3) == b'm'
                && g(4) == b'a'
                && g(5) == b'i'
                && g(6) == b'n'
        }
        "let mut" => {
            g(0) == b'l'
                && g(1) == b'e'
                && g(2) == b't'
                && g(3) == b' '
                && g(4) == b'm'
                && g(5) == b'u'
                && g(6) == b't'
        }
        "a|b|c" => g(0) == b'a' || g(0) == b'b' || g(0) == b'c',
        "foo.*bar" => false,
        "(pub|fn) [a-z]+" => false,
        _ => false,
    }
}

#[inline(never)]
fn hand_fn(pat: &str, hay: &[u8], s: usize) -> bool {
    black_box(pat);
    hand(pat, hay, s)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap_or_else(default_corpus);
    let pats: Vec<String> = args.collect();
    let pats: Vec<String> = if pats.is_empty() {
        SHAPES.iter().map(|s| (*s).to_owned()).collect()
    } else {
        pats
    };

    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            std::process::exit(1);
        }
    };
    let hay = &data[..data.len().min(CAP)];
    let lines = rgx_core::memchr::memchr_iter(b'\n', hay).count() as u64;

    println!("corpus : {path}");
    println!(
        "buffer : {:.1} MiB of the file, {lines} lines, {BLOCK} B fills, min of {ROUNDS} rounds\n",
        hay.len() as f64 / (1024.0 * 1024.0)
    );

    println!("TABLE 1  per-candidate confirm, over the real candidate stream");
    println!("(each engine asked the same question of the same offsets)\n");
    println!(
        "{:<16} {:>8} {:>7} {:>8} {:>10} {:>10} {:>10} {:>11}",
        "pattern", "insts", "cands", "hit rate", "VM bool", "VM find", "Fixed", "MatchMask"
    );
    println!("{}", "-".repeat(90));

    for pat in &pats {
        let Ok(re) = ByteRegex::new(pat.as_bytes()) else {
            println!("{pat:<16} (did not compile)");
            continue;
        };
        let parsed = rgx_core::syntax::parse(pat.as_bytes()).expect("the pattern parses");
        let prog = rgx_core::nfa::compile(&parsed.ast, parsed.groups);
        let fixed = Fixed::compile(&parsed.ast);
        let mask = mask_of(&parsed.ast);

        let mut cands: Vec<usize> = Vec::new();
        re.fast_candidates(hay, &mut cands);
        let n = cands.len();
        if n == 0 {
            println!("{pat:<16} (no candidates in the first {} bytes)", hay.len());
            continue;
        }

        let vm_hits = count_true(|| {
            cands
                .iter()
                .filter(|&&c| rgx_core::vm::matches_at(&prog, hay, c))
                .count() as u64
        });
        let vm_bool_ns = time_ns(|| {
            let mut acc = 0u64;
            for &c in &cands {
                acc += rgx_core::vm::matches_at(&prog, hay, c) as u64;
            }
            acc
        });

        let vm_find_ns = time_ns(|| {
            let mut acc = 0u64;
            for &c in &cands {
                acc += rgx_core::vm::find_at(&prog, hay, c).is_some() as u64;
            }
            acc
        });

        let fixed_row = match &fixed {
            Some(fx) => {
                let hits =
                    count_true(|| cands.iter().filter(|&&c| fx.confirm(hay, c)).count() as u64);
                let g = Gate::of(&["fixed::Fixed", "Pike VM"], &[hits, vm_hits]);
                if g.ok {
                    Some(time_ns(|| {
                        let mut acc = 0u64;
                        for &c in &cands {
                            acc += fx.confirm(hay, c) as u64;
                        }
                        acc
                    }))
                } else {
                    eprintln!("GATE FAIL {pat} fixed: {}", g.why);
                    None
                }
            }
            None => None,
        };

        let mask_row = match &mask {
            Some(m) => {
                let hits = count_true(|| cands.iter().filter(|&&c| m.holds(hay, c)).count() as u64);
                let g = Gate::of(&["MatchMask::holds", "Pike VM"], &[hits, vm_hits]);
                if g.ok {
                    Some(time_ns(|| {
                        let mut acc = 0u64;
                        for &c in &cands {
                            acc += m.holds(hay, c) as u64;
                        }
                        acc
                    }))
                } else {
                    eprintln!("GATE FAIL {pat} mask: {}", g.why);
                    None
                }
            }
            None => None,
        };

        let f = |x: &Option<f64>, n: usize| match x {
            Some(ns) => format!("{:>9.2}ns", ns / n as f64),
            None => format!("{:>10}", "--"),
        };
        println!(
            "{:<16} {:>8} {:>7} {:>7.2}% {:>9.2}ns {:>9.2}ns {} {}",
            pat,
            prog.insts.len(),
            n,
            vm_hits as f64 * 100.0 / n as f64,
            vm_bool_ns / n as f64,
            vm_find_ns / n as f64,
            f(&fixed_row, n),
            f(&mask_row, n),
        );
    }

    println!("\nTABLE 2  per-line: `any_match_in` on real lines that carry a candidate");
    println!("(the unit the binary's searcher charges a confirm on)\n");
    println!(
        "{:<16} {:>9} {:>9} {:>10} {:>12} {:>12}",
        "pattern", "lines+c", "matched", "gate", "ns/line", "ns/cand"
    );
    println!("{}", "-".repeat(74));

    let mut line_bounds: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for p in rgx_core::memchr::memchr_iter(b'\n', hay) {
        line_bounds.push((start, p));
        start = p + 1;
    }
    line_bounds.push((start, hay.len()));

    for pat in &pats {
        let Ok(re) = ByteRegex::new(pat.as_bytes()) else {
            continue;
        };
        let mut all_cands: Vec<usize> = Vec::new();
        re.fast_candidates(hay, &mut all_cands);
        if all_cands.is_empty() {
            println!("{pat:<16} (no candidates)");
            continue;
        }

        let mut rows: Vec<(usize, usize, &[usize])> = Vec::new();
        for (ls, le) in &line_bounds {
            let lo = all_cands.partition_point(|&c| c < *ls);
            let hi = all_cands.partition_point(|&c| c < *le);
            if hi > lo {
                rows.push((*ls, *le, &all_cands[lo..hi]));
            }
        }
        if rows.is_empty() {
            println!("{pat:<16} (no line carries a candidate)");
            continue;
        }
        let n_cand: usize = rows.iter().map(|r| r.2.len()).sum();

        let confirm_line = |re: &ByteRegex, ls: usize, le: usize, c: &[usize]| -> bool {
            let mut cand = Candidates::of(c).with_origin(Origin::Fixed(0));
            let lc = cand.in_line(ls, le);
            re.any_match_in(&hay[ls..le], lc, Origin::Fixed(0))
        };
        let line_hits: u64 = rows
            .iter()
            .filter(|(ls, le, c)| confirm_line(&re, *ls, *le, c))
            .count() as u64;
        let oracle_hits: u64 = count_true(|| {
            let s = Searcher::with_candidates(&re, &re, cfg());
            let mut c = Counter(0);
            s.search_slice(hay, &mut c).ok();
            c.0
        });
        let g = Gate::of(&["any_match_in", "Searcher"], &[line_hits, oracle_hits]);
        if !g.ok {
            println!("{pat:<16} GATE FAIL: {} -- timing suppressed", g.why);
            continue;
        }

        let ns_line = time_ns(|| {
            let mut acc = 0u64;
            for (ls, le, c) in &rows {
                acc += confirm_line(&re, *ls, *le, c) as u64;
            }
            acc
        });
        println!(
            "{:<16} {:>9} {:>9} {:>10} {:>10.2}ns {:>10.2}ns",
            pat,
            rows.len(),
            line_hits,
            "pass",
            ns_line / rows.len() as f64,
            ns_line / n_cand as f64,
        );
    }

    println!("\nTABLE 3  the `fixed.rs` header's 44.9 ns, term by term");
    println!("(a real corpus line, anchored where the engine anchors it)\n");
    println!(
        "{:<16} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "pattern", "hand", "hand_fn", "VM bool", "VM find", "Fixed", "any_match_in"
    );
    println!("{}", "-".repeat(78));

    let hit: Vec<u8> = b"    let mut value = parse_error(x);".to_vec();
    let miss: Vec<u8> = b"    let mut value = parse_ok_no(x);".to_vec();
    for pat in &pats {
        let Ok(re) = ByteRegex::new(pat.as_bytes()) else {
            continue;
        };
        let parsed = rgx_core::syntax::parse(pat.as_bytes()).expect("the pattern parses");
        let prog = rgx_core::nfa::compile(&parsed.ast, parsed.groups);
        let fixed = Fixed::compile(&parsed.ast);
        let anchor = hit.iter().position(|&b| b == b'e').unwrap_or(0);
        let at = match pat.as_str() {
            "pub fn" => hit.windows(7).position(|w| w == b"pub fn").unwrap_or(0),
            "fn main" => 0,
            "let mut" => hit.windows(7).position(|w| w == b"let mut").unwrap_or(0),
            "a|b|c" => hit.iter().position(|&b| b == b'c').unwrap_or(0),
            _ => anchor,
        };
        let per = |f: &mut dyn FnMut() -> bool| -> f64 {
            time_ns(|| {
                let mut c = 0u64;
                for _ in 0..1000 {
                    if f() {
                        c += 1;
                    }
                }
                c
            }) / 1000.0
        };

        let t_hand = per(&mut || hand(pat, black_box(&hit), at));
        let t_hand_fn = per(&mut || hand_fn(pat, black_box(&hit), at));
        let t_bool = per(&mut || rgx_core::vm::matches_at(&prog, black_box(&hit), at));
        let t_find = per(&mut || rgx_core::vm::find_at(&prog, black_box(&hit), at).is_some());
        let t_fixed = fixed
            .as_ref()
            .map_or(f64::NAN, |fx| per(&mut || fx.confirm(black_box(&hit), at)));
        let t_ship = per(&mut || {
            let hay = hit.as_slice();
            let cands = [at];
            let mut c = Candidates::of(&cands).with_origin(Origin::Fixed(0));
            let line = c.in_line(0, hay.len());
            !line.is_empty() && re.any_match_in(hay, line, Origin::Fixed(0))
        });
        let f = |x: f64| {
            if x.is_nan() {
                format!("{:>9}", "--")
            } else {
                format!("{x:>8.2}ns")
            }
        };
        println!(
            "{:<16} {} {} {} {} {} {}",
            pat,
            f(t_hand),
            f(t_hand_fn),
            f(t_bool),
            f(t_find),
            f(t_fixed),
            f(t_ship),
        );
    }
    println!("hit  : {:?}", String::from_utf8_lossy(&hit));
    println!("miss : {:?}", String::from_utf8_lossy(&miss));

    println!("\nTABLE 4  per-call setup: instruction count up, bytes consumed fixed at 1");
    println!("(the VM's table and bitmaps are sized from `prog.insts.len()`)\n");
    println!(
        "{:<12} {:>6} {:>6} {:>12} {:>12} {:>12}",
        "pattern", "insts", "bytes", "VM bool", "VM find", "hand"
    );
    println!("{}", "-".repeat(64));
    for pat in width_ladder() {
        let Ok(_re) = ByteRegex::new(pat.as_bytes()) else {
            println!("{pat:<12} (did not compile)");
            continue;
        };
        let parsed = rgx_core::syntax::parse(pat.as_bytes()).expect("the pattern parses");
        let prog = rgx_core::nfa::compile(&parsed.ast, parsed.groups);
        let at = 0usize;
        let per = |f: &mut dyn FnMut() -> bool| -> f64 {
            time_ns(|| {
                let mut c = 0u64;
                for _ in 0..1000 {
                    if f() {
                        c += 1;
                    }
                }
                c
            }) / 1000.0
        };
        println!(
            "{:<12} {:>6} {:>6} {:>10.2}ns {:>10.2}ns {:>10.2}ns",
            pat,
            prog.insts.len(),
            1,
            per(&mut || rgx_core::vm::matches_at(&prog, black_box(&hit), at)),
            per(&mut || rgx_core::vm::find_at(&prog, black_box(&hit), at).is_some()),
            per(&mut || hand(&pat, black_box(&hit), at)),
        );
    }

    println!("\nTABLE 5  per {BLOCK} B block, through the real Searcher");
    println!("(confirm = total - loop+cand -- the only difference between those two rows");
    println!(" is the matcher, so that delta is clean. `prefilter` is loop+cand - loop2 and");
    println!(" is NEGATIVE when the candidate stream pays for itself by letting the searcher");
    println!(" skip lines it would otherwise have to ask about. The stages are not additive.)");
    println!("loop2 is `loop` measured twice: the gap is this method's noise floor.\n");
    println!(
        "{:<16} {:>6} {:>9} {:>9} {:>9} {:>9} {:>9} {:>8} {:>11} {:>6}",
        "pattern",
        "blocks",
        "total",
        "loop+cand",
        "loop",
        "loop2",
        "confirm",
        "confirm%",
        "prefilter",
        "GB/s"
    );
    println!("{}", "-".repeat(112));

    let nblocks = hay.len() / BLOCK;
    if nblocks == 0 {
        println!("(corpus shorter than one {BLOCK} B block -- need a bigger corpus)");
        return;
    }
    for pat in &pats {
        let Ok(re) = ByteRegex::new(pat.as_bytes()) else {
            continue;
        };
        let nb = nblocks.min(256);
        let blocks: Vec<&[u8]> = (0..nb).map(|i| &hay[i * BLOCK..(i + 1) * BLOCK]).collect();

        let run = |s: &Searcher| -> f64 {
            time_ns_acc(|| {
                let mut acc = 0u64;
                for b in &blocks {
                    let mut c = Counter(0);
                    s.search_slice(black_box(b), &mut c).ok();
                    acc += c.0;
                }
                acc
            })
        };

        let hits = count_true(|| {
            let s = Searcher::with_candidates(&re, &re, cfg());
            let mut acc = 0u64;
            for b in &blocks {
                let mut c = Counter(0);
                s.search_slice(b, &mut c).ok();
                acc += c.0;
            }
            acc
        });
        if hits == 0 {
            println!("{pat:<16} GATE FAIL: matched nothing in {nb} blocks -- timing suppressed");
            continue;
        }
        let t_total = run(&Searcher::with_candidates(&re, &re, cfg()));
        let t_cand = run(&Searcher::with_candidates(&Never, &re, cfg()));
        let t_loop = run(&Searcher::new(&Never, cfg()));
        let t_loop2 = run(&Searcher::new(&Never, cfg()));

        let confirm = t_total - t_cand;
        let noise = (t_loop2 - t_loop).abs();
        let prefil = t_cand - t_loop2;
        let bytes = nb as f64 * BLOCK as f64;
        let prefil_s = if prefil.abs() < noise {
            format!("~{noise:.0}ns")
        } else {
            format!("{:+.0}us", prefil / 1e3)
        };
        println!(
            "{:<16} {:>6} {:>7.0}us {:>7.0}us {:>7.0}us {:>7.0}us {:>7.0}us {:>7.1}% {:>11} {:>6.2}",
            pat,
            nb,
            t_total / 1e3,
            t_cand / 1e3,
            t_loop / 1e3,
            t_loop2 / 1e3,
            confirm / 1e3,
            if t_total > 0.0 {
                confirm / t_total * 100.0
            } else {
                0.0
            },
            prefil_s,
            bytes / 1e9 / (t_total / 1e9),
        );
    }
}

struct Never;

impl rgx_core::matcher::Matcher for Never {
    fn find_at(&self, _: &[u8], _: usize) -> Option<usize> {
        None
    }
    fn is_match_at(&self, _: &[u8], _: usize) -> bool {
        false
    }
    fn find_span_at(&self, _: &[u8], _: usize) -> Option<std::ops::Range<usize>> {
        None
    }
    fn any_match_in(&self, _: &[u8], _: rgx_core::searcher::LineCandidates<'_>, _: Origin) -> bool {
        false
    }
    fn can_match(&self) -> bool {
        true
    }
}

fn default_corpus() -> String {
    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let p = Path::new(&home).join(".rgx-bench").join("big235.rs");
    if p.exists() {
        p.display().to_string()
    } else {
        "crates/rgx-core/src/lib.rs".to_string()
    }
}
