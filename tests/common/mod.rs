// SPDX-License-Identifier: AGPL-3.0-only

//! Process-unique scratch directory helper for integration tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Creates a fresh temporary directory via `create_dir` using PID and a monotonic counter.
pub fn scratch(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    for _ in 0..4096 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("rgx-{tag}-{}-{n}", std::process::id()));
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("cannot create {}: {e}", dir.display()),
        }
    }
    panic!("no free temporary directory name for {tag}");
}
