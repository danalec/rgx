// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic, seeded structural mutation fuzzer for testing byte-slice parsers under `cargo test`.

use alloc::string::String;
use alloc::vec::Vec;
/// xorshift64* PRNG: deterministic, tiny, good enough for mutation choice.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    pub fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

/// One structural mutation of `base`. The distribution favors corrupting
/// length fields and truncating — the failure modes of length-prefixed
/// binary formats.
pub fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    match rng.below(8) {
        // truncate anywhere (length fields pointing past EOF)
        0 | 1 => v.truncate(rng.below(v.len() + 1)),
        // flip a few bytes (magic survives, body corrupt)
        2 | 3 => {
            for _ in 0..=rng.below(4) {
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] ^= rng.byte() | 1;
                }
            }
        }
        // zero a region (sparse corruption, kills big-endian length words)
        4 => {
            if !v.is_empty() {
                let i = rng.below(v.len());
                let n = (1 + rng.below(v.len() - i)).min(v.len() - i);
                for b in &mut v[i..i + n] {
                    *b = 0;
                }
            }
        }
        // 0xFF a region (kills little-endian length words)
        5 => {
            if !v.is_empty() {
                let i = rng.below(v.len());
                let n = (1 + rng.below(v.len() - i)).min(v.len() - i);
                for b in &mut v[i..i + n] {
                    *b = 0xFF;
                }
            }
        }
        // junk prepend/append (embedded-structure offsets shift)
        6 => {
            let n = rng.below(64);
            let junk: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
            if rng.below(2) == 0 {
                v.splice(0..0, junk);
            } else {
                v.extend_from_slice(&junk);
            }
        }
        // pure random bytes of similar size (magic gone — adapters must bail)
        _ => v = (0..v.len()).map(|_| rng.byte()).collect(),
    }
    v
}

/// Default per-round wall-clock timeout before terminating as hung.
#[cfg(feature = "std")]
pub const ROUND_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// Process exit code emitted when a fuzz round exceeds its watchdog budget.
#[cfg(feature = "std")]
pub const HANG_EXIT_CODE: i32 = 101;

/// Run `rounds` mutated inputs per corpus entry through `f` under a watchdog thread,
/// panicking with hex repro output on panic and exiting with [`HANG_EXIT_CODE`] on timeout.
#[cfg(feature = "std")]
pub fn assert_never_panics(
    corpus: Vec<(&'static str, Vec<u8>)>,
    rounds: usize,
    name: &str,
    f: impl Fn(&[u8]) + Send + Sync + 'static,
) {
    assert_never_panics_within(corpus, rounds, name, ROUND_BUDGET, f)
}

/// [`assert_never_panics`] with a caller-specified per-round timeout `budget`.
#[cfg(feature = "std")]
pub fn assert_never_panics_within(
    corpus: Vec<(&'static str, Vec<u8>)>,
    rounds: usize,
    name: &str,
    budget: std::time::Duration,
    f: impl Fn(&[u8]) + Send + Sync + 'static,
) {
    let mut rng = Rng::new(0x9E37_79B9_7F4A_7C15);
    let f = std::sync::Arc::new(f);
    for (seed_name, data) in &corpus {
        for round in 0..rounds {
            let input = mutate(&mut rng, data);
            let (tx, rx) = std::sync::mpsc::channel();
            let work = input.clone();
            let f = std::sync::Arc::clone(&f);
            let handle = std::thread::spawn(move || {
                f(&work);
                let _ = tx.send(());
            });
            match rx.recv_timeout(budget) {
                Ok(()) => {
                    // propagate a parser panic with the repro input
                    if handle.join().is_err() {
                        panic!(
                            "{name}: panicked on round {round} (seed '{seed_name}')\n\
                             repro hex: {}\n",
                            repro_hex(&input)
                        );
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    // the worker panicked before sending; join to reap it
                    let _ = handle.join();
                    panic!(
                        "{name}: panicked on round {round} (seed '{seed_name}')\n\
                         repro hex: {}\n",
                        repro_hex(&input)
                    );
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    // Rust threads cannot be forcefully killed; print repro and terminate process.
                    std::eprintln!(
                        "{name}: hung on round {round} (seed '{seed_name}')\n\
                         repro hex: {}\n",
                        repro_hex(&input)
                    );
                    std::process::exit(HANG_EXIT_CODE);
                }
            }
        }
    }
}

/// Format up to the first 256 bytes of `data` as hex for failure repro messages.
pub fn repro_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len().min(256) * 2 + 32);
    use core::fmt::Write as _;
    for (i, b) in data.iter().take(256).enumerate() {
        if i > 0 && i % 32 == 0 {
            s.push('\n');
        }
        let _ = write!(s, "{b:02x}");
    }
    if data.len() > 256 {
        let _ = write!(s, "… ({} bytes total)", data.len());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutations_are_deterministic() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let mut r = Rng::new(7);
        let m1 = mutate(&mut r, b"hello world");
        let mut r = Rng::new(7);
        let m2 = mutate(&mut r, b"hello world");
        assert_eq!(m1, m2);
    }

    #[test]
    fn empty_input_is_safe() {
        let mut r = Rng::new(1);
        for _ in 0..64 {
            let _ = mutate(&mut r, b"");
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn parallel_runner_completes() {
        assert_never_panics(vec![("seed", b"abc".to_vec())], 4, "t", |_data| {});
    }

    #[cfg(feature = "std")]
    #[test]
    fn a_hung_round_leaves_no_thread_running() {
        const STILL_RUNNING: i32 = 43;
        const CHILD: &str = "RGX_FUZZKIT_HANG_CHILD";

        if std::env::var_os(CHILD).is_some() {
            let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let counted = std::sync::Arc::clone(&counter);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_never_panics_within(
                    vec![("hang", alloc::vec![1, 2, 3])],
                    1,
                    "hang",
                    std::time::Duration::from_millis(200),
                    move |_data| loop {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    },
                );
            }));
            let before = counter.load(std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(300));
            let after = counter.load(std::sync::atomic::Ordering::SeqCst);
            std::eprintln!("the worker went from {before} to {after}");
            std::process::exit(if after > before { STILL_RUNNING } else { 0 });
        }

        let exe = std::env::current_exe().expect("the test binary");
        let out = std::process::Command::new(exe)
            .arg("--exact")
            .arg("fuzzkit::tests::a_hung_round_leaves_no_thread_running")
            .arg("--nocapture")
            .env(CHILD, "1")
            .output()
            .expect("the child runs");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "the child did not fail");
        assert_ne!(
            out.status.code(),
            Some(STILL_RUNNING),
            "the worker was still running after the timeout:\n{err}"
        );
        assert!(
            err.contains("hung on round 0"),
            "the child did not say which round hung:\n{err}"
        );
        assert!(
            err.contains("repro hex:"),
            "the child did not print the repro:\n{err}"
        );
    }
}
