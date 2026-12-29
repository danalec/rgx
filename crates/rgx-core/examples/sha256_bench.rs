// SPDX-License-Identifier: AGPL-3.0-only

//! Benchmarks SHA-256 kernel throughput (`sha256-hw` Intel SHA-NI vs scalar reference).
//!
//! ```text
//! cargo run --release -p rgx-core --features sha256-hw --example sha256_bench
//! ```

#[path = "../src/sha256_ref.rs"]
mod sha256_ref;

use std::time::Instant;

const SAMPLES: usize = 7;

fn best_of<F: FnMut() -> [u8; 32]>(mut f: F) -> f64 {
    let mut best = f64::INFINITY;
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        std::hint::black_box(f());
        best = best.min(t0.elapsed().as_secs_f64());
    }
    best
}

fn mb_per_s(bytes: usize, seconds: f64) -> f64 {
    (bytes as f64 / (1024.0 * 1024.0)) / seconds
}

fn main() {
    #[cfg(feature = "sha256-hw")]
    let hw = rgx_core::sha256_hw::hardware_available();
    #[cfg(not(feature = "sha256-hw"))]
    let hw = false;

    println!("sha256-hw feature : {}", cfg!(feature = "sha256-hw"));
    println!(
        "backend selected  : {}",
        if hw { "Intel SHA-NI" } else { "scalar" }
    );
    println!("samples per cell  : {SAMPLES} (best-of, so a scheduler stall cannot read as a loss)");

    if !hw {
        println!();
        println!("No hardware backend was selected, so both columns below would be the same");
        println!("scalar code and any ratio printed would be meaningless. This machine");
        println!("reports no `sha` extension, or is aarch64 where no backend exists yet --");
        println!("see `detect()` in sha256_hw.rs. The feature is in `default`, so there");
        println!("is nothing to rebuild with.");
        return;
    }

    let sizes: &[usize] = &[64 * 1024, 1024 * 1024, 16 * 1024 * 1024];

    println!();
    println!(
        "{:>12} {:>14} {:>14} {:>10}",
        "bytes", "scalar MB/s", "SHA-NI MB/s", "speedup"
    );
    println!("{:-<12} {:-<14} {:-<14} {:-<10}", "", "", "", "");

    for size in sizes {
        let mut data = vec![0u8; *size];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(37) ^ 0x5a) as u8;
        }

        let _ = sha256_ref::reference_hash(&data);
        let _ = rgx_core::sha256::Sha256::hash(&data);

        let scalar_s = best_of(|| sha256_ref::reference_hash(&data));
        let hw_s = best_of(|| rgx_core::sha256::Sha256::hash(&data));

        let scalar = mb_per_s(*size, scalar_s);
        let accel = mb_per_s(*size, hw_s);

        println!(
            "{:>12} {:>14.1} {:>14.1} {:>9.2}x",
            size,
            scalar,
            accel,
            accel / scalar
        );
    }

    println!();
    println!("None of these sizes corresponds to work rgx does per unit of user-visible");
    println!("time. See the module header for the two call sites that exist.");
}
