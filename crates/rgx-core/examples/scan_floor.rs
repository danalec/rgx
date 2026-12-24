// SPDX-License-Identifier: AGPL-3.0-only

//! Benchmarks `scan` SIMD kernels (`pair_offsets`, `byte_bits`, `pair_bits`,
//! `term_bits`, and `pair_term_bits`) against a raw byte-walk memory floor.
//!
//! ```text
//! cargo run --release -p rgx-core --example scan_floor -- <file>
//! ```

use std::time::Instant;

fn main() {
    let path = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("RGX_BENCH_CORPUS").ok())
        .unwrap_or_else(|| ".rgx-bench/big235.rs".to_string());
    let hay = std::fs::read(&path).expect("read corpus");
    let n = hay.len();
    println!("corpus {path}  {n} bytes");

    let mut warm = 0u64;
    for b in hay.iter().step_by(64) {
        warm = warm.wrapping_add(*b as u64);
    }
    println!("warm: {warm}");

    let rounds = 7;

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut acc = 0u64;
        for b in &hay {
            acc = acc.wrapping_add(*b as u64);
        }
        std::hint::black_box(acc);
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("byte walk (memory floor)", n, lo);

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut out = Vec::new();
        rgx_core::scan::pair_offsets(b"zzz", &hay, &mut out);
        std::hint::black_box(out.len());
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("pair_offsets zzz", n, lo);

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut out = Vec::new();
        rgx_core::scan::pair_offsets(b"zzzzzzz", &hay, &mut out);
        std::hint::black_box(out.len());
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("pair_offsets zzzzzzz", n, lo);

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut bits = rgx_core::scan::BitMap::new();
        rgx_core::scan::byte_bits(&[b'q', 0, 0], 1, &hay, &mut bits);
        std::hint::black_box(bits.count_set(0, n));
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("byte_bits q", n, lo);

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut bits = rgx_core::scan::BitMap::new();
        rgx_core::scan::pair_bits(b"zzz", &hay, &mut bits);
        std::hint::black_box(bits.count_set(0, n));
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("pair_bits zzz", n, lo);

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut bits = rgx_core::scan::BitMap::new();
        rgx_core::scan::pair_bits(b"zzzzzzz", &hay, &mut bits);
        std::hint::black_box(bits.count_set(0, n));
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("pair_bits zzzzzzz", n, lo);

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut bits = rgx_core::scan::BitMap::new();
        rgx_core::scan::term_bits(b'\n', &hay, &mut bits);
        std::hint::black_box(bits.count_set(0, n));
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("term_bits \\n (one call)", n, lo);

    for (label, run) in [("pair_bits zzz /64K", 0u8), ("term_bits \\n /64K", 1u8)] {
        let mut lo = f64::MAX;
        for _ in 0..rounds {
            let t = Instant::now();
            let mut bits = rgx_core::scan::BitMap::new();
            for chunk in hay.chunks(64 * 1024) {
                if run == 0 {
                    rgx_core::scan::pair_bits(b"zzz", chunk, &mut bits);
                } else {
                    rgx_core::scan::term_bits(b'\n', chunk, &mut bits);
                }
                std::hint::black_box(bits.count_set(0, chunk.len()));
            }
            lo = lo.min(t.elapsed().as_secs_f64());
        }
        report(label, n, lo);
    }

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut terms = rgx_core::scan::BitMap::new();
        let mut cands = rgx_core::scan::BitMap::new();
        for chunk in hay.chunks(64 * 1024) {
            rgx_core::scan::term_bits(b'\n', chunk, &mut terms);
            rgx_core::scan::pair_bits(b"zzz", chunk, &mut cands);
            std::hint::black_box(terms.count_set(0, chunk.len()) + cands.count_set(0, chunk.len()));
        }
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("both maps /64K", n, lo);

    let mut lo = f64::MAX;
    for _ in 0..rounds {
        let t = Instant::now();
        let mut terms = rgx_core::scan::BitMap::new();
        let mut cands = rgx_core::scan::BitMap::new();
        for chunk in hay.chunks(64 * 1024) {
            rgx_core::scan::pair_term_bits(b"zzz", b'\n', chunk, &mut cands, &mut terms);
            std::hint::black_box(terms.count_set(0, chunk.len()) + cands.count_set(0, chunk.len()));
        }
        lo = lo.min(t.elapsed().as_secs_f64());
    }
    report("fused pair+term /64K", n, lo);
}

fn report(label: &str, n: usize, secs: f64) {
    let gbs = (n as f64 / 1e9) / secs;
    let ms = secs * 1000.0;
    println!("{label:<28} {ms:7.1} ms  {gbs:6.2} GB/s");
}
