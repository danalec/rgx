// SPDX-License-Identifier: AGPL-3.0-only

//! Independent reimplementation of memmap2-rs advice enums.

#![allow(clippy::upper_case_acronyms)]

#[cfg(unix)]
mod imp {
    // Linux-only advice constants (`MADV_REMOVE` and `10..=15`) are kept in one
    // cross-platform enum; non-Linux kernels reject them via `is_available`
    // before calling `madvise` (since e.g. 10 is `MADV_PROTECT` on FreeBSD).
    use crate::memmap2::platform::unix_ffi::{
        MADV_DOFORK, MADV_DONTFORK, MADV_DONTNEED, MADV_FREE, MADV_HUGEPAGE, MADV_MERGEABLE,
        MADV_NOHUGEPAGE, MADV_NORMAL, MADV_RANDOM, MADV_REMOVE, MADV_SEQUENTIAL, MADV_UNMERGEABLE,
        MADV_WILLNEED,
    };

    #[repr(i32)]
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub enum Advice {
        Normal = MADV_NORMAL as i32,
        Random = MADV_RANDOM as i32,
        Sequential = MADV_SEQUENTIAL as i32,
        WillNeed = MADV_WILLNEED as i32,
        HugePage = MADV_HUGEPAGE as i32,
        NoHugePage = MADV_NOHUGEPAGE as i32,
        DontFork = MADV_DONTFORK as i32,
        DoFork = MADV_DOFORK as i32,
        Mergeable = MADV_MERGEABLE as i32,
        Unmergeable = MADV_UNMERGEABLE as i32,
    }

    #[repr(i32)]
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub enum UncheckedAdvice {
        DontNeed = MADV_DONTNEED as i32,
        Free = MADV_FREE as i32,
        Remove = MADV_REMOVE as i32,
    }

    /// Linux-only `madvise` constants (`9..=15` in `bits/mman-linux.h`).
    pub const LINUX_ONLY: [i32; 7] = [
        MADV_REMOVE as i32,
        MADV_DONTFORK as i32,
        MADV_DOFORK as i32,
        MADV_MERGEABLE as i32,
        MADV_UNMERGEABLE as i32,
        MADV_HUGEPAGE as i32,
        MADV_NOHUGEPAGE as i32,
    ];

    pub fn is_linux_only(advice: i32) -> bool {
        LINUX_ONLY.contains(&advice)
    }

    /// Returns whether the target OS supports `advice`.
    pub fn is_available(advice: i32) -> bool {
        if is_linux_only(advice) {
            return cfg!(any(target_os = "linux", target_os = "android"));
        }
        true
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
pub(crate) use self::imp::is_available;
#[cfg(unix)]
pub use self::imp::{Advice, UncheckedAdvice};

#[cfg(all(test, unix))]
mod tests {
    use std::io;

    use super::imp::{Advice, LINUX_ONLY, UncheckedAdvice, is_available, is_linux_only};
    use crate::memmap2::MmapOptions;

    const PORTABLE: [Advice; 4] = [
        Advice::Normal,
        Advice::Random,
        Advice::Sequential,
        Advice::WillNeed,
    ];

    const LINUX_VARIANTS: [Advice; 6] = [
        Advice::DontFork,
        Advice::DoFork,
        Advice::Mergeable,
        Advice::Unmergeable,
        Advice::HugePage,
        Advice::NoHugePage,
    ];

    #[test]
    fn the_seven_are_linux_s_own_numbers() {
        assert_eq!(LINUX_ONLY, [9, 10, 11, 12, 13, 14, 15]);
    }

    #[test]
    fn a_portable_advice_is_on_every_unix_kernel() {
        for advice in PORTABLE {
            assert!(
                !is_linux_only(advice as i32),
                "the portable advice {advice:?} was taken for a Linux one"
            );
            assert!(
                is_available(advice as i32),
                "the portable advice {advice:?} was refused"
            );
        }
        assert!(
            !is_linux_only(UncheckedAdvice::DontNeed as i32)
                && is_available(UncheckedAdvice::DontNeed as i32),
            "MADV_DONTNEED is portable across unix kernels"
        );
    }

    #[test]
    fn the_seven_are_available_here_only_on_linux() {
        for advice in LINUX_VARIANTS {
            assert!(
                is_linux_only(advice as i32),
                "the Linux advice {advice:?} was not in the set"
            );
        }
        assert!(
            is_linux_only(UncheckedAdvice::Remove as i32),
            "MADV_REMOVE is Linux's and was not in the set"
        );

        let linux = cfg!(any(target_os = "linux", target_os = "android"));
        for advice in LINUX_VARIANTS {
            assert_eq!(
                is_available(advice as i32),
                linux,
                "the answer for {advice:?} is not the platform's"
            );
        }
        assert_eq!(
            is_available(UncheckedAdvice::Remove as i32),
            linux,
            "the answer for MADV_REMOVE is not the platform's"
        );
    }

    #[test]
    fn advise_refuses_only_what_this_platform_does_not_have() {
        let map = MmapOptions::new().len(4096).map_anon().expect("a mapping");
        let answer = map.advise(Advice::HugePage);

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Err(e) = &answer {
                assert_ne!(
                    e.kind(),
                    io::ErrorKind::Unsupported,
                    "Linux has MADV_HUGEPAGE and the platform refused it"
                );
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let err = answer.expect_err("the platform did not refuse an advice it does not have");
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        }
    }
}
