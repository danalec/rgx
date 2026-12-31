// SPDX-License-Identifier: AGPL-3.0-only

//! Producer-side member and byte budgets (`RGX_MAX_MEMBERS`, `RGX_MAX_MEMBER_BYTES`, `-M`)
//! enforced via [`MemberSink`] before archive entries are decompressed.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

/// "No process-wide override", so that 0 stays usable as a limit.
const UNSET: u64 = u64::MAX;

/// Maximum examined directory entries per allowed member (bounds failing-entry scans).
const EXAMINED_PER_MEMBER: usize = 4;

static MEMBERS: AtomicU64 = AtomicU64::new(UNSET);
static BYTES: AtomicU64 = AtomicU64::new(UNSET);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub members: usize,
    pub bytes: u64,
}

/// The effective budget: process override via [`set_budget`], else `Ctx::default()`.
pub fn budget() -> Budget {
    #[cfg(test)]
    assert!(
        test_lock::held_by_current_thread(),
        "budget() reads process-global state: run the test under `testing::locked`"
    );
    Budget {
        members: resolve(
            MEMBERS.load(Ordering::Relaxed),
            rgx_core::Ctx::default().max_members as u64,
        ) as usize,
        bytes: resolve(
            BYTES.load(Ordering::Relaxed),
            rgx_core::Ctx::default().max_file_size as u64,
        ),
    }
}

/// Replace the budget for this process. `members` must leave room for the
/// truncation note, so it cannot go below 2.
pub fn set_budget(b: Budget) {
    assert!(b.members >= 2, "member budget below 2 cannot hold a notice");
    assert!(b.bytes >= 1);
    MEMBERS.store(b.members as u64, Ordering::Relaxed);
    BYTES.store(b.bytes, Ordering::Relaxed);
}

/// Drop any override, returning to the environment and `Ctx::default()`.
pub fn reset_budget() {
    MEMBERS.store(UNSET, Ordering::Relaxed);
    BYTES.store(UNSET, Ordering::Relaxed);
}

/// Budget at nesting `depth` (halved per level so total nested expansion stays `< 2x` depth 0).
pub fn budget_for_depth(depth: usize) -> Budget {
    let b = budget();
    let shift = depth.min(usize::BITS as usize - 1);
    Budget {
        members: (b.members >> shift).max(2),
        bytes: (b.bytes >> shift).max(1),
    }
}

fn resolve(override_: u64, default: u64) -> u64 {
    if override_ != UNSET {
        override_
    } else {
        default
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    MemberCount,
    Bytes,
    Examined,
}

/// Virtual path of the member carrying the truncation notice.
pub const TRUNCATION_MEMBER: &str = "rgx-truncated-members.txt";

/// Virtual member path for single-stream decompression truncation notices.
pub const DECOMPRESSION_NOTE: &str = "rgx-truncated-decompression.txt";

/// Virtual member path for unsupported/declined archive entries.
pub const UNSUPPORTED_MEMBER: &str = "rgx-unsupported-members.txt";

/// Build a searchable notice listing `(entry_name, reason)` pairs for declined entries.
pub fn unsupported_note(refused: &[(String, String)]) -> (String, Vec<u8>) {
    let mut text = format!(
        "[rgx: {} archive entries could not be decoded by this build:\n",
        refused.len()
    );
    for (name, why) in refused {
        let _ = writeln!(text, "  {name}: {why}");
    }
    text.push_str(
        "  these entries are absent from the search, not empty; the codec that would \
         read them is not built in\n",
    );
    (UNSUPPORTED_MEMBER.to_string(), text.into_bytes())
}

/// Build a searchable notice when single-stream decompression hits `limit`.
pub fn decompression_note(emitted: u64, limit: u64, declared: Option<u64>) -> (String, Vec<u8>) {
    let declared = match declared {
        Some(n) => format!(" of {n} declared"),
        None => String::new(),
    };
    let text = format!(
        "[rgx: decompression truncated: {emitted} bytes decoded{declared}; byte budget: \
         {limit} bytes; raise RGX_MAX_MEMBER_BYTES to decode the rest]\n"
    );
    (DECOMPRESSION_NOTE.to_string(), text.into_bytes())
}

/// Accumulates extracted archive members under a [`Budget`], prepending a notice on truncation.
pub struct MemberSink {
    out: Vec<(String, Vec<u8>)>,
    limit: Budget,
    used: u64,
    declared: Option<usize>,
    seen: usize,
    emitted: usize,
    stopped: Option<Stopped>,
}

impl MemberSink {
    /// Create a sink scaled for [`rgx_core::current_depth()`] (`budget >> depth`, floored to >= 2 members).
    pub fn new() -> Self {
        Self::with_budget(budget_for_depth(rgx_core::current_depth()))
    }

    pub fn with_budget(limit: Budget) -> Self {
        assert!(
            limit.members >= 2,
            "member budget below 2 cannot hold a notice"
        );
        assert!(limit.bytes >= 1);
        Self {
            out: Vec::new(),
            limit,
            used: 0,
            declared: None,
            seen: 0,
            emitted: 0,
            stopped: None,
        }
    }

    /// Record upfront declared entry count for truncation diagnostics.
    pub fn declare(&mut self, entries: usize) {
        self.declared = Some(entries);
    }

    /// Remaining uncompressed byte allowance.
    pub fn remaining_bytes(&self) -> u64 {
        self.limit.bytes.saturating_sub(self.used)
    }

    /// Check and reserve `declared_size` bytes before decoding a member.
    pub fn reserve(&mut self, declared_size: u64) -> bool {
        self.seen += 1;
        if self.seen > self.limit.members.saturating_mul(EXAMINED_PER_MEMBER) {
            self.stop(Stopped::Examined);
            return false;
        }
        if self.fits(declared_size) {
            return true;
        }
        self.stop_for(declared_size > self.limit.bytes.saturating_sub(self.used));
        false
    }

    fn fits(&self, size: u64) -> bool {
        self.emitted + self.out.len() < self.limit.members
            && self.used.saturating_add(size) <= self.limit.bytes
    }

    /// Account for a streamed member without buffering its bytes. False means
    /// it did not fit and the producer must stop.
    pub fn account(&mut self, len: usize) -> bool {
        let size = len as u64;
        if !self.fits(size) {
            self.stop_for(size > self.limit.bytes.saturating_sub(self.used));
            return false;
        }
        self.used += size;
        self.emitted += 1;
        true
    }

    /// Add a member. False means it did not fit and the producer must stop.
    pub fn push(&mut self, name: String, bytes: Vec<u8>) -> bool {
        let size = bytes.len() as u64;
        if !self.fits(size) {
            self.stop_for(size > self.limit.bytes.saturating_sub(self.used));
            return false;
        }
        self.used += size;
        self.out.push((name, bytes));
        true
    }

    /// Stop reading this archive: at least one entry is going unread.
    pub fn stop(&mut self, reason: Stopped) {
        self.stopped = Some(reason);
    }

    fn stop_for(&mut self, byte_capped: bool) {
        self.stopped = Some(if byte_capped {
            Stopped::Bytes
        } else {
            Stopped::MemberCount
        });
    }

    pub fn finish(mut self) -> Vec<(String, Vec<u8>)> {
        let Some(stopped) = self.stopped else {
            return self.out;
        };
        if self.emitted == 0 && self.out.len() >= self.limit.members {
            self.out.pop();
        }
        let extracted = self.emitted + self.out.len();
        let mut out = Vec::with_capacity(self.out.len() + 1);
        out.push((
            TRUNCATION_MEMBER.to_string(),
            self.note(stopped, extracted).into_bytes(),
        ));
        out.append(&mut self.out);
        out
    }

    fn note(&self, stopped: Stopped, extracted: usize) -> String {
        let declared = match self.declared {
            Some(n) => format!("{n} entries declared"),
            None => String::from("entry count not declared by the container"),
        };
        let reason = match stopped {
            Stopped::Bytes => "member byte",
            Stopped::Examined => "entry scan",
            Stopped::MemberCount => "member count",
        };
        format!(
            "[rgx: archive truncated: {declared}, {extracted} extracted, {} \
             entries examined ({} budget: {} members / {} bytes); raise \
             RGX_MAX_MEMBERS / RGX_MAX_MEMBER_BYTES to extract the rest]\n",
            self.seen, reason, self.limit.members, self.limit.bytes
        )
    }
}

impl Default for MemberSink {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
pub(crate) mod test_lock {
    use core::cell::Cell;

    std::thread_local! {
        static DEPTH: Cell<usize> = const { Cell::new(0) };
    }

    /// Whether the calling thread holds the budget lock.
    pub(crate) fn held_by_current_thread() -> bool {
        DEPTH.with(|d| d.get() > 0)
    }

    /// Run `f` with the budget lock held by this thread. Reentrant: a test
    /// wrapped in `locked` may call `under_budget` inside it.
    pub(crate) fn enter<R>(f: impl FnOnce() -> R) -> R {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        if held_by_current_thread() {
            return f();
        }
        struct Depth;
        impl Drop for Depth {
            fn drop(&mut self) {
                DEPTH.with(|d| d.set(d.get() - 1));
            }
        }
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        DEPTH.with(|d| d.set(d.get() + 1));
        let _depth = Depth;
        f()
    }
}

#[cfg(test)]
pub(crate) mod testing {
    #[cfg(any(feature = "sevenz", feature = "zip"))]
    use super::{Budget, reset_budget, set_budget};
    /// Run `f` holding the test budget lock.
    pub(crate) fn locked<R>(f: impl FnOnce() -> R) -> R {
        super::test_lock::enter(f)
    }

    /// Run `f` under a temporary `(members, bytes)` budget, restoring on unwind.
    #[cfg(any(feature = "sevenz", feature = "zip"))]
    pub(crate) fn under_budget<R>(members: usize, bytes: u64, f: impl FnOnce() -> R) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                reset_budget();
            }
        }
        locked(|| {
            set_budget(Budget { members, bytes });
            let _reset = Reset;
            f()
        })
    }
}

#[cfg(test)]
mod depth_scaling {
    use super::{Budget, budget, budget_for_depth, reset_budget, set_budget};

    fn under<R>(members: usize, bytes: u64, f: impl FnOnce() -> R) -> R {
        super::testing::locked(|| {
            set_budget(Budget { members, bytes });
            let r = f();
            reset_budget();
            r
        })
    }

    #[test]
    fn the_outermost_container_gets_the_whole_budget() {
        under(4096, 1 << 30, || {
            let b = budget();
            assert_eq!(budget_for_depth(0).members, b.members);
            assert_eq!(budget_for_depth(0).bytes, b.bytes);
        });
    }

    #[test]
    fn a_nested_container_gets_a_share_and_the_total_stays_under_twice_the_budget() {
        const MEMBERS: usize = 4096;
        const BYTES: u64 = 1 << 30;
        under(MEMBERS, BYTES, || {
            assert_eq!(budget_for_depth(1).members, MEMBERS / 2);
            assert_eq!(budget_for_depth(1).bytes, BYTES / 2);
            assert_eq!(budget_for_depth(2).members, MEMBERS / 4);

            let total: u64 = (0..=4).map(|d| budget_for_depth(d).members as u64).sum();
            assert!(
                total < 2 * MEMBERS as u64,
                "the tree total {total} must stay under twice the budget {}",
                2 * MEMBERS
            );
        });
    }

    #[test]
    fn a_very_deep_container_still_gets_a_usable_floor() {
        under(4096, 1 << 30, || {
            for d in [8usize, 32, 64, 1_000] {
                let b = budget_for_depth(d);
                assert!(b.members >= 2, "members floor at depth {d}: {}", b.members);
                assert!(b.bytes >= 1, "bytes floor at depth {d}: {}", b.bytes);
            }
        });
    }
}
