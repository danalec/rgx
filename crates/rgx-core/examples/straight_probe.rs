// SPDX-License-Identifier: AGPL-3.0-only

//! Benchmarks prototype straight-path predicates against Pike VM confirmation
//! over real searcher candidate streams.
//!
//! ```text
//! cargo run --release -p rgx-core --example straight_probe
//! cargo run --release -p rgx-core --example straight_probe -- "e[0-9]" "~/.rgx-bench/other.rs"
//! ```

use std::hint::black_box;
use std::time::Instant;

use rgx_core::byteclass::ByteSet;
use rgx_core::regex::ByteRegex;
use rgx_core::searcher::CandidateSource as _;

const BLOCK: usize = 64 * 1024;

#[derive(Clone)]
enum Step {
    Byte([u64; 4]),
    Gap([u64; 4]),
}

#[derive(Clone)]
struct Path {
    steps: Vec<Step>,
    fixed_len: Option<Fixed>,
}

#[derive(Clone)]
enum Fixed {
    Lit(Box<[u8]>),
    Classes(usize),
}

struct Straight {
    paths: Vec<Path>,
}

impl Straight {
    #[inline]
    fn confirm(&self, hay: &[u8], s: usize) -> bool {
        self.paths.iter().any(|p| run(p, hay, s))
    }
}

#[inline(always)]
fn in_set(t: &[u64; 4], b: u8) -> bool {
    t[usize::from(b >> 6)] >> (b & 63) & 1 == 1
}

#[inline]
fn run(p: &Path, hay: &[u8], i: usize) -> bool {
    match &p.fixed_len {
        Some(Fixed::Lit(lit)) => hay.get(i..i + lit.len()).is_some_and(|w| w == &lit[..]),
        Some(Fixed::Classes(n)) => {
            let Some(w) = hay.get(i..i + n) else {
                return false;
            };
            p.steps.iter().zip(w).all(|(st, &b)| {
                in_set(
                    match st {
                        Step::Byte(t) => t,
                        Step::Gap(t) => t,
                    },
                    b,
                )
            })
        }
        // Try every legal split point across a variable-length `Gap`.
        None => {
            let Some(k) = p.steps.iter().position(|s| matches!(s, Step::Gap(_))) else {
                return true;
            };
            let gap = match &p.steps[k] {
                Step::Gap(t) => t,
                _ => unreachable!("position matched a gap"),
            };
            let head = &p.steps[..k];
            let tail = &p.steps[k + 1..];
            if !runs(hay, head, i) {
                return false;
            }
            let mut j = i + k;
            loop {
                if runs(hay, tail, j) {
                    return true;
                }
                match hay.get(j) {
                    Some(&b) if in_set(gap, b) => j += 1,
                    _ => return false,
                }
            }
        }
    }
}

fn runs(hay: &[u8], steps: &[Step], mut i: usize) -> bool {
    steps.iter().all(|st| {
        let t = match st {
            Step::Byte(t) => t,
            Step::Gap(t) => t,
        };
        let Some(&b) = hay.get(i) else { return false };
        if !in_set(t, b) {
            return false;
        }
        i += 1;
        true
    })
}

fn tab(set: &ByteSet) -> [u64; 4] {
    let mut t = [0u64; 4];
    for b in set.iter() {
        t[usize::from(b) >> 6] |= 1u64 << (b & 63);
    }
    t
}

fn parse_set(spec: &str) -> ByteSet {
    match spec {
        "lower" => {
            let mut s = ByteSet::empty();
            for b in b'a'..=b'z' {
                s.insert(b);
            }
            s
        }
        "notnl" => ByteSet::any_except_newline(),
        other => {
            let mut s = ByteSet::empty();
            for part in other.split(',') {
                if let Some((a, b)) = part.split_once('-') {
                    let (a, b): (u8, u8) = (
                        u8::from_str_radix(a, 16).unwrap(),
                        u8::from_str_radix(b, 16).unwrap(),
                    );
                    for b in a..=b {
                        s.insert(b);
                    }
                } else {
                    s.insert(u8::from_str_radix(part, 16).unwrap());
                }
            }
            s
        }
    }
}

fn lit(s: &str) -> Vec<Step> {
    s.bytes()
        .map(|b| Step::Byte(tab(&ByteSet::single(b))))
        .collect()
}

fn cls(spec: &str) -> Step {
    Step::Byte(tab(&parse_set(spec)))
}

fn finish(steps: Vec<Step>) -> Path {
    let fixed_len = if steps.iter().all(|s| matches!(s, Step::Byte(_))) {
        let mut lit = Vec::with_capacity(steps.len());
        let mut all_singles = true;
        for st in &steps {
            match st {
                Step::Byte(t) => match single_byte(t) {
                    Some(b) => lit.push(b),
                    None => {
                        all_singles = false;
                        break;
                    }
                },
                Step::Gap(_) => unreachable!("checked above"),
            }
        }
        Some(if all_singles {
            Fixed::Lit(lit.into_boxed_slice())
        } else {
            Fixed::Classes(steps.len())
        })
    } else {
        None
    };
    Path { steps, fixed_len }
}

fn single_byte(t: &[u64; 4]) -> Option<u8> {
    let mut found = None;
    for (wi, &word) in t.iter().enumerate() {
        let mut w = word;
        while w != 0 {
            let bit = w.trailing_zeros() as u8;
            if found.is_some() {
                return None;
            }
            found = Some((wi as u8) << 6 | bit);
            w &= w - 1;
        }
    }
    found
}

fn proto(pat: &str) -> Option<Straight> {
    let paths: Vec<Path> = match pat {
        "(pub|fn) [a-z]+" | "(pub|fn) [a-z]" => {
            let mut a = lit("pub ");
            a.push(cls("lower"));
            let mut b = lit("fn ");
            b.push(cls("lower"));
            vec![finish(a), finish(b)]
        }
        "foo.*bar" => {
            let mut a = lit("foo");
            a.push(Step::Gap(tab(&parse_set("notnl"))));
            a.extend(lit("bar"));
            vec![finish(a)]
        }
        "e[0-9]" => {
            let mut a = lit("e");
            a.push(cls("30-39"));
            vec![finish(a)]
        }
        "e." => {
            let mut a = lit("e");
            a.push(cls("notnl"));
            vec![finish(a)]
        }
        other => {
            eprintln!("(no prototype for {other:?}; VM column only)");
            return None;
        }
    };
    Some(Straight { paths })
}

struct Hit {
    line: Vec<u8>,
    s: usize,
}

fn time_ms(f: impl Fn() -> u64) -> f64 {
    for _ in 0..2 {
        black_box(f());
    }
    let t = Instant::now();
    black_box(f());
    let one = t.elapsed().as_secs_f64().max(1e-9);
    let iters = (60.0 / 1e3 / one).clamp(1.0, 1000.0) as usize;
    let mut best = f64::INFINITY;
    for _ in 0..7 {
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
    let mut path: Option<String> = None;
    let mut pats: Vec<String> = Vec::new();
    for a in std::env::args().skip(1) {
        if path.is_none() && !a.starts_with('-') && std::path::Path::new(&a).is_file() {
            path = Some(a);
        } else {
            pats.push(a);
        }
    }
    let path = path.unwrap_or_else(|| {
        format!(
            "{}/.rgx-bench/big235.rs",
            std::env::var("USERPROFILE").unwrap_or_default()
        )
    });
    if pats.is_empty() {
        pats = ["(pub|fn) [a-z]+", "foo.*bar", "e.", "e[0-9]"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    }

    let hay = std::fs::read(&path).expect("corpus");
    let n = hay.len();
    println!("corpus : {path}  ({:.1} MiB)", n as f64 / 1048576.0);
    println!("walk   : every line of every 64 KiB fill, candidates from rgx's own stream");
    println!("timing : min of 7 rounds, over the entries the real search confirms\n");

    for pat in &pats {
        let re = ByteRegex::new(pat.as_bytes()).expect("compiles");
        let parsed = rgx_core::syntax::parse(pat.as_bytes()).expect("parses");
        let prog = rgx_core::nfa::compile(&parsed.ast, parsed.groups);
        let prot = proto(pat);
        println!("== {pat}");

        let mut entries = 0u64;
        let mut lines_with_entries = 0u64;
        let mut hits = 0u64;
        let mut disagree = 0u64;
        let mut sample: Vec<Hit> = Vec::new();
        let mut disagree_detail: Vec<String> = Vec::new();
        let mut out: Vec<usize> = Vec::new();
        for blk in hay.chunks(BLOCK) {
            let stream = re.candidates(blk, &mut out);
            let origin = match stream.origin() {
                rgx_core::searcher::Origin::Fixed(o) => o,
                rgx_core::searcher::Origin::LineStart | rgx_core::searcher::Origin::Unknown => {
                    eprintln!("  origin not fixed: this harness only models a fixed offset");
                    break;
                }
            };
            let mut ls = 0usize;
            while ls < blk.len() {
                let le = blk[ls..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(blk.len(), |i| ls + i + 1);
                let content_end = if le > ls && blk[le - 1] == b'\n' {
                    le - 1
                } else {
                    le
                };
                let content = &blk[ls..content_end];
                let offs: Vec<usize> = re
                    .candidates(blk, &mut out)
                    .in_line(ls, content_end)
                    .collect();
                ls = le;
                if content.is_empty() || offs.is_empty() {
                    continue;
                }
                lines_with_entries += 1;
                let mut line_hit = false;
                for at in offs {
                    entries += 1;
                    let Some(s) = at.checked_sub(origin) else {
                        continue;
                    };
                    let vm = rgx_core::vm::matches_at(&prog, content, s);
                    if let Some(pr) = &prot {
                        let want = pr.confirm(content, s);
                        if want != vm {
                            disagree += 1;
                            if disagree_detail.len() < 5 {
                                disagree_detail.push(format!(
                                    "s={s} proto={want} vm={vm} line={:?}",
                                    String::from_utf8_lossy(content)
                                ));
                            }
                        }
                    }
                    if vm {
                        line_hit = true;
                        if entries.is_multiple_of(8) && sample.len() < 20000 {
                            sample.push(Hit {
                                line: content.to_vec(),
                                s,
                            });
                        }
                    }
                }
                if line_hit {
                    hits += 1;
                }
            }
        }
        println!(
            "   entries {entries}   lines with entries {lines_with_entries}   matching lines {hits}"
        );
        if let Some(pr) = &prot {
            println!(
                "   prototype vs VM over ALL entries: {} disagreements",
                disagree
            );
            let agrees = disagree == 0;
            for d in &disagree_detail {
                println!("     {d}");
            }
            if !agrees {
                println!("   NOT TIMED: a prototype that disagrees with the VM is a");
                println!("   wrong confirm, and its price is not a price. The disagreement");
                println!("   is the result -- this shape does not lower to a straight path.");
            }
            let vm_ms = time_ms(|| {
                let mut c = 0u64;
                for h in &sample {
                    if rgx_core::vm::matches_at(&prog, black_box(&h.line), h.s) {
                        c += 1;
                    }
                }
                c
            });
            let pr_ms = time_ms(|| {
                let mut c = 0u64;
                for h in &sample {
                    if pr.confirm(black_box(&h.line), h.s) {
                        c += 1;
                    }
                }
                c
            });
            let k = sample.len() as f64;
            println!(
                "   sample {k} entries   vm {vm_ms:.2} ms ({:.1} ns/entry)   straight {pr_ms:.2} ms ({:.1} ns/entry)   {}",
                vm_ms * 1e6 / k,
                pr_ms * 1e6 / k,
                if vm_ms > 0.0 {
                    format!("{:.2}x", vm_ms / pr_ms)
                } else {
                    "-".into()
                }
            );
            let saved_ms = entries as f64 * (vm_ms - pr_ms) / k;
            println!(
                "   projected saving over {entries} entries: {saved_ms:.1} ms   \
                 (rectangle law: same mix, same per-entry price)"
            );
        }
        for a in re.anchor_info() {
            println!("   anchor {} at {} known={}", a.kind, a.at, a.known);
        }
        println!();
    }
}
