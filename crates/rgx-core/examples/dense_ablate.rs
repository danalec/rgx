// SPDX-License-Identifier: AGPL-3.0-only

//! Dense-input engine ablation benchmark (`cargo run --release -p rgx-core --example dense_ablate -- <corpus-file> [mib]`).

use std::hint::black_box;
use std::time::Instant;

use rgx_core::literal::{Literal, LiteralSet, MAX_FINGERPRINT, build_mask};
use rgx_core::regex::ByteRegex;
use rgx_core::searcher::{Config, Sink, SinkContext, SinkFinish, SinkMatch};
use rgx_core::{hybrid::HybridMatcher, scan};

const ROUNDS: usize = 7;
const WARMUP: usize = 2;
const TARGET_MS: f64 = 60.0;

const PATTERNS: &[&str] = &[
    "e",
    "e.",
    "foo.*bar",
    "e[0-9]",
    "a|b",
    "pub fn",
    "(pub|fn) [a-z]+",
    "a|b|c",
    r"\d+em",
    "[a-z]*xyz",
];

#[derive(Default)]
struct Counter {
    lines: u64,
}

impl Sink for Counter {
    type Error = std::convert::Infallible;

    fn matched(&mut self, _: &SinkMatch<'_>) -> Result<bool, Self::Error> {
        self.lines += 1;
        Ok(true)
    }

    fn context(&mut self, _: &SinkContext<'_>) -> Result<bool, Self::Error> {
        Ok(true)
    }

    fn finish(&mut self, _: &SinkFinish<'_>) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// No-op Unicode fallback delegate for isolating byte-engine and hybrid wrapper overhead.
struct NeverAsks;
impl rgx_core::hybrid::UnicodeMatcher for NeverAsks {
    fn find_span(&self, _: &[u8], _: usize) -> Option<std::ops::Range<usize>> {
        None
    }
}

fn time_ms(f: impl Fn() -> u64) -> f64 {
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
        best = best.min(t.elapsed().as_secs_f64() * 1e3 / iters as f64);
    }
    best
}

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap_or_else(|| {
        format!(
            "{}/.rgx-bench/big.rs",
            std::env::var("USERPROFILE").unwrap_or_default()
        )
    });
    let mib: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(256);

    let data = std::fs::read(&path).unwrap_or_else(|e| {
        eprintln!("cannot read {path}: {e}\npass a corpus file as the first argument");
        std::process::exit(1);
    });
    let n = (mib * 1024 * 1024).min(data.len());
    let hay = &data[..n];
    let lines = rgx_core::memchr::memchr_iter(b'\n', hay).count() as u64;
    let es = rgx_core::memchr::memchr_iter(b'e', hay).count() as u64;

    println!("corpus : {path}");
    println!(
        "buffer : {:.1} MiB, {lines} lines ({:.1} B/line), {es} `e` ({:.1}% of bytes)",
        hay.len() as f64 / (1024.0 * 1024.0),
        hay.len() as f64 / lines as f64,
        es as f64 / hay.len() as f64 * 100.0
    );
    println!("min of {ROUNDS} timed rounds after {WARMUP} discarded warmup rounds\n");
    println!(
        "{:<16} {:>10} {:>10} {:>10}",
        "row", "ms", "GB/s", "ns/line"
    );

    let report = |name: &str, ms: f64, lines: u64| {
        println!(
            "{name:<16} {ms:>10.1} {:>10.2} {:>10.1}",
            n as f64 / 1e9 / (ms / 1e3),
            ms * 1e6 / lines as f64
        );
    };

    let t = time_ms(|| rgx_core::memchr::memchr_iter(b'\n', black_box(hay)).count() as u64);
    report("lines", t, lines);

    let re_1b = ByteRegex::new(b"e").expect("compile e");
    println!(
        "\nByteRegex(\"e\") has_fast_literal = {}, group_count = {}",
        re_1b.has_fast_literal(),
        re_1b.group_count()
    );
    let cfg = Config {
        count: true,
        binary: rgx_core::searcher::BinaryDetection::None,
        ..Config::default()
    };
    let t = time_ms(|| {
        let mut sink = Counter::default();
        let s = rgx_core::searcher::Searcher::with_candidates(&re_1b, &re_1b, cfg.clone());
        s.search_slice(black_box(hay), &mut sink).unwrap();
        sink.lines
    });
    report("searcher-1B", t, lines);

    let re_2b = ByteRegex::new(b"ee").expect("compile ee");
    println!(
        "ByteRegex(\"ee\") has_fast_literal = {}",
        re_2b.has_fast_literal()
    );
    let t = time_ms(|| {
        let mut sink = Counter::default();
        let s = rgx_core::searcher::Searcher::with_candidates(&re_2b, &re_2b, cfg.clone());
        s.search_slice(black_box(hay), &mut sink).unwrap();
        sink.lines
    });
    report("searcher-2B", t, lines);

    let re_sparse = ByteRegex::new(b"pub fn").expect("compile pub fn");
    let t = time_ms(|| {
        let mut sink = Counter::default();
        let s = rgx_core::searcher::Searcher::with_candidates(&re_sparse, &re_sparse, cfg.clone());
        s.search_slice(black_box(hay), &mut sink).unwrap();
        sink.lines
    });
    report("searcher-sparse", t, lines);

    let t = time_ms(|| {
        let mut sink = Counter::default();
        let h = HybridMatcher::new(&re_1b, NeverAsks);
        let s = rgx_core::searcher::Searcher::with_candidates(&h, &h, cfg.clone());
        s.search_slice(black_box(hay), &mut sink).unwrap();
        sink.lines
    });
    report("hybrid-1B", t, lines);

    let re_nopre = ByteRegex::new(b"e.").expect("compile e.");
    println!(
        "ByteRegex(\"e.\") has_fast_literal = {}",
        re_nopre.has_fast_literal()
    );
    let t = time_ms(|| {
        let mut sink = Counter::default();
        let s = rgx_core::searcher::Searcher::with_candidates(&re_nopre, &re_nopre, cfg.clone());
        s.search_slice(black_box(hay), &mut sink).unwrap();
        sink.lines
    });
    report("searcher-nopre", t, lines);

    println!(
        "\n{:<16} {:>5} {:>9} {:>9} {:>9} {:>9} {:>10}",
        "pattern", "pre", "ms", "GB/s", "ns/line", "hyb ms", "matches"
    );
    for pat in PATTERNS {
        let Ok(re) = ByteRegex::new(pat.as_bytes()) else {
            println!("{pat:<16}  (did not compile)");
            continue;
        };
        let t = time_ms(|| {
            let mut sink = Counter::default();
            let s = rgx_core::searcher::Searcher::with_candidates(&re, &re, cfg.clone());
            s.search_slice(black_box(hay), &mut sink).unwrap();
            sink.lines
        });
        let th = time_ms(|| {
            let mut sink = Counter::default();
            let h = HybridMatcher::new(&re, NeverAsks);
            let s = rgx_core::searcher::Searcher::with_candidates(&h, &h, cfg.clone());
            s.search_slice(black_box(hay), &mut sink).unwrap();
            sink.lines
        });
        // 64 KiB chunked reader path (`search_reader`).
        let tgrep = th;
        let tr = time_ms(|| {
            let mut sink = Counter::default();
            let h = HybridMatcher::new(&re, NeverAsks);
            let s = rgx_core::searcher::Searcher::with_candidates(&h, &h, cfg.clone());
            let mut lb = rgx_core::searcher::LineBuffer::new(&cfg);
            let mut at = 0usize;
            let mut read = |b: &mut [u8]| -> Result<usize, std::fmt::Error> {
                let n = b.len().min(64 * 1024).min(hay.len() - at);
                b[..n].copy_from_slice(&hay[at..at + n]);
                at += n;
                Ok(n)
            };
            s.search_reader(&mut read, &mut sink, &mut lb).unwrap();
            sink.lines
        });
        // Untimed line-output pass to collect exact match count (`count: true` bypasses sink).
        let line_cfg = rgx_core::searcher::Config {
            count: false,
            ..cfg.clone()
        };
        let found = {
            let mut sink = Counter::default();
            let s = rgx_core::searcher::Searcher::with_candidates(&re, &re, line_cfg);
            s.search_slice(black_box(hay), &mut sink).unwrap();
            sink.lines
        };
        let pre = if re.has_fast_literal() {
            "lit"
        } else if re.has_prefilter() {
            "ast"
        } else {
            "-"
        };
        println!(
            "{pat:<16} {pre:>5} {t:>9.1} {:>9.2} {:>9.1} {th:>9.1} {tgrep:>9.1} {tr:>9.1} {found:>10}",
            n as f64 / 1e9 / (t / 1e3),
            t * 1e6 / lines as f64,
        );
    }

    let set = LiteralSet::exact(vec![Literal::new(b"ee")]);
    let mask = build_mask(&set, MAX_FINGERPRINT).expect("mask");
    let t = time_ms(|| {
        let scratch = scan::candidates(&mask, black_box(hay));
        scratch.len() as u64
    });
    println!(
        "{:<16} {:>10.1} {:>10.2} {:>10.1}   (allocates the candidate vector)",
        "mask-mat",
        t,
        n as f64 / 1e9 / (t / 1e3),
        t * 1e6 / lines as f64
    );

    let t = time_ms(|| rgx_core::memchr::memchr_iter(b'e', black_box(hay)).count() as u64);
    report("memchr-count", t, lines);

    // Separate candidate-scan vs per-line confirmation timings.
    println!(
        "\n{:<16} {:>10} {:>9} {:>10} {:>9} {:>9}",
        "pattern", "scan ms", "cands", "ns/cand", "confirm ms", "line floor"
    );
    for pat in PATTERNS {
        let Ok(re) = ByteRegex::new(pat.as_bytes()) else {
            continue;
        };
        let mut cands: Vec<usize> = Vec::new();
        let t_scan = time_ms(|| {
            let mut v: Vec<usize> = Vec::new();
            re.fast_candidates(black_box(hay), &mut v);
            v.len() as u64
        });
        re.fast_candidates(hay, &mut cands);
        let n_cand = cands.len() as f64;

        // The offset the candidates must be reduced by, from the same
        // analysis the engine builds its prefilter from.
        let parsed = rgx_core::syntax::parse(pat.as_bytes()).expect("parse");
        let prog = rgx_core::nfa::compile(&parsed.ast, parsed.groups);
        let at = match rgx_core::required::required(&parsed.ast) {
            rgx_core::required::Prefilter::One(r) => r.at,
            rgx_core::required::Prefilter::Alt(a) => a.at,
            rgx_core::required::Prefilter::None => 0,
        };
        let exact = re.has_fast_literal();
        let bounds: Vec<(usize, usize)> = rgx_core::memchr::memchr_iter(b'\n', hay)
            .map(|i| (prev_line_start(hay, i), i))
            .collect();
        let t_confirm = time_ms(|| {
            let mut hits = 0u64;
            let mut ci = 0usize;
            for &(s, e) in black_box(&bounds) {
                let line = &hay[s..e];
                // A cursor, not a filter over the whole vector: the searcher
                // walks the candidates once too, and a filter here would make
                // this row `lines x candidates` and measure nothing else.
                while ci < cands.len() && cands[ci] < s {
                    ci += 1;
                }
                let mut k = ci;
                while k < cands.len() && cands[k] < e {
                    let p = cands[k];
                    k += 1;
                    if exact {
                        hits += u64::from(line.get(p - s).is_some());
                    } else if let Some(x) = p.checked_sub(at + s)
                        && rgx_core::vm::find_at(&prog, line, x).is_some()
                    {
                        hits += 1;
                    }
                }
            }
            hits
        });
        // What is left of the shipped time once the scan and the confirm are
        // paid: the per-line walk, which no prefilter can remove.
        let shipped = time_ms(|| {
            let mut sink = Counter::default();
            let s = rgx_core::searcher::Searcher::with_candidates(&re, &re, cfg.clone());
            s.search_slice(black_box(hay), &mut sink).unwrap();
            sink.lines
        });
        let floor = shipped - t_scan - t_confirm;
        println!(
            "{pat:<16} {t_scan:>10.1} {n_cand:>9.0} {:>9.1} {t_confirm:>10.1} {floor:>9.1} (ship {shipped:.1})",
            if n_cand > 0.0 {
                t_confirm * 1e6 / n_cand
            } else {
                0.0
            },
        );
    }
}

/// The start of the line that ends at `nl`, i.e. the byte after the previous
/// terminator. A candidate at `s..e` is inside the line iff `s <= p < e`.
fn prev_line_start(hay: &[u8], nl: usize) -> usize {
    if nl == 0 {
        return 0;
    }
    rgx_core::memchr::memrchr(b'\n', &hay[..nl - 1]).map_or(0, |i| i + 1)
}
