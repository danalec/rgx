// SPDX-License-Identifier: AGPL-3.0-only

//! Incremental output byte cap for bounded decompression.

use alloc::vec::Vec;

pub const UNLIMITED: u64 = u64::MAX;

/// Running byte budget for a bounded decode.
#[derive(Clone, Copy, Debug)]
pub struct OutputCap {
    limit: u64,
    used: u64,
    capped: bool,
}

impl OutputCap {
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            used: 0,
            capped: false,
        }
    }

    pub fn unlimited() -> Self {
        Self::new(UNLIMITED)
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    pub fn capped(&self) -> bool {
        self.capped
    }

    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }

    pub fn set_limit(&mut self, limit: u64) {
        self.limit = limit;
    }

    /// Debit `n` emitted bytes; returns `false` and marks `capped` on overflow.
    pub fn take(&mut self, n: u64) -> bool {
        match self.used.checked_add(n) {
            Some(used) if used <= self.limit => {
                self.used = used;
                true
            }
            _ => {
                self.capped = true;
                false
            }
        }
    }

    /// Whether `n` more bytes would fit, without counting them.
    pub fn fits(&self, n: u64) -> bool {
        self.used.saturating_add(n) <= self.limit
    }
}

impl Default for OutputCap {
    fn default() -> Self {
        Self::unlimited()
    }
}

/// Output of a bounded decode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bounded {
    /// Emitted bytes (unverified prefix when `capped` is true).
    pub bytes: Vec<u8>,
    /// Uncompressed size declared by the container, if known.
    pub declared: Option<u64>,
    pub limit: u64,
    pub capped: bool,
}

impl Bounded {
    pub fn complete(bytes: Vec<u8>, declared: Option<u64>, limit: u64) -> Self {
        Self {
            bytes,
            declared,
            limit,
            capped: false,
        }
    }

    pub fn stopped(bytes: Vec<u8>, declared: Option<u64>, limit: u64) -> Self {
        Self {
            bytes,
            declared,
            limit,
            capped: true,
        }
    }
}
