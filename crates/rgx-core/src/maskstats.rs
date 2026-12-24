// SPDX-License-Identifier: AGPL-3.0-only

//! Opt-in counters for packed-mask candidate scans and confirms.
//!
//! Off by default (one relaxed load per scan). Counters are accumulated in
//! stack locals during a scan and flushed once at the end.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

static ENABLED: AtomicBool = AtomicBool::new(false);

static SCANS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static BLOCKS: AtomicU64 = AtomicU64::new(0);
static CANDIDATES: AtomicU64 = AtomicU64::new(0);
static CONFIRMS: AtomicU64 = AtomicU64::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);

/// One scan's contribution, tallied in locals and flushed together.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScanDelta {
    /// Bytes handed to the first stage.
    pub bytes: u64,
    /// Vector blocks the first stage walked.
    pub blocks: u64,
    /// Offsets the first stage admitted as candidates.
    pub candidates: u64,
    /// Confirm invocations those candidates caused.
    pub confirms: u64,
    /// Confirms that succeeded.
    pub hits: u64,
}

impl ScanDelta {
    /// Add another delta in, so a caller can fold several scans into one.
    pub fn merge(&mut self, other: &ScanDelta) {
        self.bytes += other.bytes;
        self.blocks += other.blocks;
        self.candidates += other.candidates;
        self.confirms += other.confirms;
        self.hits += other.hits;
    }
}

/// What one buffer's scan cost, as counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub scans: u64,
    pub bytes: u64,
    pub blocks: u64,
    pub candidates: u64,
    pub confirms: u64,
    pub hits: u64,
}

impl Stats {
    /// Candidates admitted per vector block.
    pub fn candidates_per_block(&self) -> f64 {
        if self.blocks == 0 {
            0.0
        } else {
            self.candidates as f64 / self.blocks as f64
        }
    }

    /// Upper-bound fraction of vector blocks that admitted at least one candidate.
    pub fn productive_block_fraction(&self) -> f64 {
        if self.blocks == 0 {
            0.0
        } else {
            (self.candidates.min(self.blocks) as f64) / self.blocks as f64
        }
    }

    /// Confirm invocations per admitted candidate.
    pub fn confirms_per_candidate(&self) -> f64 {
        if self.candidates == 0 {
            0.0
        } else {
            self.confirms as f64 / self.candidates as f64
        }
    }

    /// Fraction of confirms that matched.
    pub fn hit_rate(&self) -> f64 {
        if self.confirms == 0 {
            0.0
        } else {
            self.hits as f64 / self.confirms as f64
        }
    }

    pub fn is_empty(&self) -> bool {
        self.blocks == 0 && self.confirms == 0
    }

    /// Formatted human-readable summary of counters and derived ratios.
    pub fn summary(&self) -> alloc::string::String {
        use alloc::format;
        format!(
            "mask: {} scans, {} bytes, {} blocks, {} candidates, {} confirms, {} hits\n\
             mask: {:.3} candidates/block, {:.1}% productive blocks, \
             {:.2} confirms/candidate, {:.2}% confirm hit rate",
            self.scans,
            self.bytes,
            self.blocks,
            self.candidates,
            self.confirms,
            self.hits,
            self.candidates_per_block(),
            self.productive_block_fraction() * 100.0,
            self.confirms_per_candidate(),
            self.hit_rate() * 100.0,
        )
    }
}

/// Turn counting on or off. Off by default; the hot path pays one relaxed
/// load per call site either way.
pub fn enable(on: bool) {
    ENABLED.store(on, Relaxed);
}

pub fn enabled() -> bool {
    #[cfg(test)]
    if LOCAL.with(|c| c.borrow().is_some()) {
        return true;
    }
    ENABLED.load(Relaxed)
}

/// Zero every counter. The flag is left alone.
pub fn reset() {
    for c in [&SCANS, &BYTES, &BLOCKS, &CANDIDATES, &CONFIRMS, &HITS] {
        c.store(0, Relaxed);
    }
}

/// Read the counters.
pub fn snapshot() -> Stats {
    Stats {
        scans: SCANS.load(Relaxed),
        bytes: BYTES.load(Relaxed),
        blocks: BLOCKS.load(Relaxed),
        candidates: CANDIDATES.load(Relaxed),
        confirms: CONFIRMS.load(Relaxed),
        hits: HITS.load(Relaxed),
    }
}

// Thread-local override so parallel unit tests can assert exact deltas without racing globals.
#[cfg(test)]
std::thread_local! {
    static LOCAL: std::cell::RefCell<Option<Stats>> = const { std::cell::RefCell::new(None) };
}

/// Start counting into this thread's own set, ignoring the global one.
#[cfg(test)]
pub fn begin_local() {
    LOCAL.with(|c| *c.borrow_mut() = Some(Stats::default()));
}

#[cfg(test)]
pub fn end_local() -> Stats {
    LOCAL.with(|c| c.borrow_mut().take().unwrap_or_default())
}

pub(crate) fn flush(delta: &ScanDelta) {
    #[cfg(test)]
    {
        let mut taken = false;
        LOCAL.with(|c| {
            if let Some(local) = c.borrow_mut().as_mut() {
                local.scans += 1;
                local.bytes += delta.bytes;
                local.blocks += delta.blocks;
                local.candidates += delta.candidates;
                local.confirms += delta.confirms;
                local.hits += delta.hits;
                taken = true;
            }
        });
        if taken {
            return;
        }
    }
    if !enabled() {
        return;
    }
    SCANS.fetch_add(1, Relaxed);
    BYTES.fetch_add(delta.bytes, Relaxed);
    BLOCKS.fetch_add(delta.blocks, Relaxed);
    CANDIDATES.fetch_add(delta.candidates, Relaxed);
    CONFIRMS.fetch_add(delta.confirms, Relaxed);
    HITS.fetch_add(delta.hits, Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Serializes tests that touch process-global counters.
    static GLOBALS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn globals() -> std::sync::MutexGuard<'static, ()> {
        GLOBALS.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn counters_are_off_by_default_and_count_when_enabled() {
        let _guard = globals();
        enable(false);
        reset();
        assert!(!ENABLED.load(Relaxed), "counting is off by default");
        assert!(!enabled(), "enabled() agrees while no local set is open");

        let before = snapshot();
        flush(&ScanDelta {
            bytes: 1000,
            blocks: 31,
            candidates: 7,
            confirms: 56,
            hits: 2,
        });
        assert_eq!(snapshot(), before, "a disabled counter must not move");
        assert!(snapshot().is_empty());
        assert_eq!(snapshot(), Stats::default());

        begin_local();
        flush(&ScanDelta {
            bytes: 3200,
            blocks: 100,
            candidates: 20,
            confirms: 160,
            hits: 5,
        });
        flush(&ScanDelta {
            bytes: 3200,
            blocks: 100,
            candidates: 20,
            confirms: 160,
            hits: 5,
        });
        let s = end_local();

        assert_eq!(s.scans, 2);
        assert_eq!(s.bytes, 6400);
        assert_eq!(s.blocks, 200);
        assert_eq!(s.candidates, 40);
        assert_eq!(s.confirms, 320);
        assert_eq!(s.hits, 10);
        assert!((s.candidates_per_block() - 0.2).abs() < 1e-12);
        assert!((s.confirms_per_candidate() - 8.0).abs() < 1e-12);
        assert!((s.productive_block_fraction() - 0.2).abs() < 1e-12);
        assert!((s.hit_rate() - 10.0 / 320.0).abs() < 1e-12);
        assert!(s.summary().contains("320 confirms"));

        assert!(
            snapshot().is_empty(),
            "local deltas must not leak into the globals"
        );

        enable(true);
        assert!(ENABLED.load(Relaxed), "enable(true) must open the gate");
        enable(false);
        assert!(!ENABLED.load(Relaxed), "enable(false) must close it again");
    }

    #[test]
    fn local_counting_does_not_disturb_the_globals() {
        let _guard = globals();
        enable(false);
        reset();
        let quiet = snapshot();
        assert!(quiet.is_empty());

        begin_local();
        for _ in 0..100 {
            flush(&ScanDelta {
                bytes: 1,
                blocks: 1,
                candidates: 1,
                confirms: 1,
                hits: 1,
            });
        }
        let s = end_local();

        assert_eq!(s.scans, 100);
        assert_eq!(
            snapshot(),
            quiet,
            "the globals must be untouched while LOCAL is open"
        );
    }

    #[test]
    fn a_neighbours_global_flush_cannot_move_this_threads_totals() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let _guard = globals();
        enable(false);
        reset();
        assert!(snapshot().is_empty(), "globals start at zero");

        let open = Arc::new(AtomicBool::new(false));
        let neighbour = std::thread::spawn({
            let open = Arc::clone(&open);
            move || {
                while !open.load(Relaxed) {
                    std::hint::spin_loop();
                }
                enable(true);
                for _ in 0..20_000 {
                    flush(&ScanDelta {
                        bytes: 1,
                        blocks: 1,
                        candidates: 1,
                        confirms: 1,
                        hits: 1,
                    });
                }
                enable(false);
            }
        });

        open.store(true, Relaxed);
        begin_local();
        flush(&ScanDelta {
            bytes: 3200,
            blocks: 100,
            candidates: 20,
            confirms: 160,
            hits: 5,
        });
        flush(&ScanDelta {
            bytes: 3200,
            blocks: 100,
            candidates: 20,
            confirms: 160,
            hits: 5,
        });
        let s = end_local();
        neighbour.join().unwrap();

        assert_eq!(s.scans, 2, "the neighbour's scans leaked in");
        assert_eq!(s.bytes, 6400);
        assert_eq!(s.blocks, 200);
        assert_eq!(s.candidates, 40);
        assert_eq!(s.confirms, 320);
        assert_eq!(s.hits, 10);
    }

    #[test]
    fn zero_counters_do_not_divide_by_zero() {
        let s = Stats::default();
        assert_eq!(s.candidates_per_block(), 0.0);
        assert_eq!(s.confirms_per_candidate(), 0.0);
        assert_eq!(s.hit_rate(), 0.0);
        assert_eq!(s.productive_block_fraction(), 0.0);
    }

    #[test]
    fn merging_deltas_adds() {
        let mut a = ScanDelta {
            bytes: 1,
            blocks: 1,
            candidates: 1,
            confirms: 2,
            hits: 1,
        };
        a.merge(&ScanDelta {
            bytes: 10,
            blocks: 2,
            candidates: 3,
            confirms: 4,
            hits: 0,
        });
        assert_eq!(a.bytes, 11);
        assert_eq!(a.blocks, 3);
        assert_eq!(a.candidates, 4);
        assert_eq!(a.confirms, 6);
        assert_eq!(a.hits, 1);
    }
}
