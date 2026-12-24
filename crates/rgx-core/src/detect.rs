// SPDX-License-Identifier: AGPL-3.0-only

//! `#![no_std]` runtime CPUID + XGETBV feature detection and x86_64 release tier selection.
//!
//! Vector feature queries (`avx2`, `avx512bw`, `avx512dq`, `avx512_vpopcntdq`) verify both the
//! CPUID feature bits and OS XSAVE register state (`XCR0[2:1]` for YMM, `XCR0[7:5]` for ZMM/opmask)
//! and cache each result in an `AtomicU8`.

/// One of the three x86_64 release build tiers supported by `rgx` installers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuTier {
    Portable,
    Avx2,
    Znver4,
}

impl CpuTier {
    pub const ALL: [CpuTier; 3] = [CpuTier::Portable, CpuTier::Avx2, CpuTier::Znver4];

    /// Canonical CLI/installer tier identifier (`"portable"`, `"avx2"`, or `"znver4"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            CpuTier::Portable => "portable",
            CpuTier::Avx2 => "avx2",
            CpuTier::Znver4 => "znver4",
        }
    }

    /// Parse a case-insensitive tier word.
    #[must_use]
    pub fn parse(word: &str) -> Option<CpuTier> {
        CpuTier::ALL
            .into_iter()
            .find(|&tier| word.eq_ignore_ascii_case(tier.name()))
    }
}

/// Decoded host CPU capabilities evaluated by [`decide_tier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuProfile {
    pub authentic_amd: bool,
    pub family: u32,
    pub v3: bool,
    pub zen_avx512: bool,
}

/// Select the fastest x86_64 build tier safe to run for `cpu`.
#[must_use]
pub const fn decide_tier(cpu: CpuProfile) -> CpuTier {
    if !cpu.v3 {
        CpuTier::Portable
    } else if cpu.authentic_amd && cpu.family >= 0x19 && cpu.zen_avx512 {
        CpuTier::Znver4
    } else {
        CpuTier::Avx2
    }
}

/// Probe host CPU vendor/family/ISA capabilities and OS XCR0 state.
#[must_use]
pub fn probe_profile() -> CpuProfile {
    #[cfg(target_arch = "x86_64")]
    {
        x86::probe_profile()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        CpuProfile::default()
    }
}

/// Query the running CPU and return its optimal release tier.
#[must_use]
pub fn cpu_tier() -> CpuTier {
    decide_tier(probe_profile())
}

/// Whether this CPU can run the AVX2 path.
#[must_use]
pub fn avx2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::avx2_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this CPU and OS support `AVX512BW` (`AVX512F` + `AVX512BW` + ZMM state).
#[must_use]
pub fn avx512bw() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::avx512bw_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this CPU supports `PCLMULQDQ`.
#[must_use]
pub fn pclmulqdq() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::pclmulqdq_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this CPU supports Intel SHA extensions (`CPUID.(EAX=7, ECX=0):EBX[29]`).
#[must_use]
pub fn sha() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::sha_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this CPU supports SSE4.1 (`CPUID.(EAX=1):ECX[19]`).
#[must_use]
pub fn sse4_1() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::sse4_1_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this CPU supports SSSE3 (`CPUID.(EAX=1):ECX[9]`).
#[must_use]
pub fn ssse3() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::ssse3_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this CPU supports SSE4.2 (`CPUID.(EAX=1):ECX[20]`).
#[must_use]
pub fn sse4_2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::sse4_2_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this CPU can run AVX-512 doubleword/quadword instructions (`AVX512F` + `AVX512DQ`).
#[must_use]
pub fn avx512dq() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::avx512dq_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this CPU can run AVX-512 vector popcount (`AVX512F` + `AVX512VPOPCNTDQ`).
#[must_use]
pub fn avx512_vpopcntdq() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        x86::avx512_vpopcntdq_cached()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    use core::sync::atomic::{AtomicU8, Ordering};

    const UNKNOWN: u8 = 0;
    const YES: u8 = 1;
    const NO: u8 = 2;

    static AVX2: AtomicU8 = AtomicU8::new(UNKNOWN);
    static AVX512BW: AtomicU8 = AtomicU8::new(UNKNOWN);
    static PCLMULQDQ: AtomicU8 = AtomicU8::new(UNKNOWN);
    static SHA: AtomicU8 = AtomicU8::new(UNKNOWN);
    static SSE4_1: AtomicU8 = AtomicU8::new(UNKNOWN);
    static SSSE3: AtomicU8 = AtomicU8::new(UNKNOWN);
    static SSE4_2: AtomicU8 = AtomicU8::new(UNKNOWN);
    static AVX512DQ: AtomicU8 = AtomicU8::new(UNKNOWN);
    static AVX512VPOPCNTDQ: AtomicU8 = AtomicU8::new(UNKNOWN);

    /// Read `XCR0`, the set of register states the OS saves on a context
    /// switch.
    ///
    /// # Safety
    ///
    /// Requires XSAVE, which is what `CPUID.1:ECX[27]` (OSXSAVE) reports. The
    /// caller must have established it.
    #[target_feature(enable = "xsave")]
    pub(super) unsafe fn xgetbv0() -> u64 {
        // SAFETY: the target feature is this function's contract.
        unsafe { core::arch::x86_64::_xgetbv(0) }
    }

    /// `CPUID.(EAX=1):ECX[1]`.
    #[allow(unused_unsafe)]
    pub(super) fn pclmulqdq() -> bool {
        // SAFETY: __cpuid is safe to call on x86_64.
        unsafe { __cpuid(1) }.ecx & (1 << 1) != 0
    }

    /// `CPUID.(EAX=7, ECX=0):EBX[29]`: the SHA extensions.
    #[allow(unused_unsafe)]
    pub(super) fn sha() -> bool {
        unsafe { __cpuid_count(7, 0) }.ebx & (1 << 29) != 0
    }

    /// `CPUID.(EAX=1):ECX[19]`: SSE4.1.
    #[allow(unused_unsafe)]
    pub(super) fn sse4_1() -> bool {
        unsafe { __cpuid(1) }.ecx & (1 << 19) != 0
    }

    /// `CPUID.(EAX=1):ECX[9]`: SSSE3.
    #[allow(unused_unsafe)]
    pub(super) fn ssse3() -> bool {
        unsafe { __cpuid(1) }.ecx & (1 << 9) != 0
    }

    /// `CPUID.(EAX=1):ECX[20]`: SSE4.2 (CRC32C).
    #[allow(unused_unsafe)]
    pub(super) fn sse4_2() -> bool {
        unsafe { __cpuid(1) }.ecx & (1 << 20) != 0
    }

    /// `CPUID.(EAX=7, ECX=0):EBX[17]` (AVX512DQ) + `EBX[16]` (AVX512F) + OS ZMM state.
    #[allow(unused_unsafe)]
    pub(super) fn avx512dq() -> bool {
        let leaf1 = unsafe { __cpuid(1) };
        let osxsave = leaf1.ecx & (1 << 27) != 0;
        let avx = leaf1.ecx & (1 << 28) != 0;
        let leaf7 = unsafe { __cpuid_count(7, 0) }.ebx;
        if !(leaf7 & (1 << 16) != 0 && leaf7 & (1 << 17) != 0 && osxsave && avx) {
            return false;
        }
        let xcr0 = unsafe { xgetbv0() };
        (xcr0 & 0b1110_0110) == 0b1110_0110
    }

    /// `CPUID.(EAX=7, ECX=0):ECX[14]` (AVX512VPOPCNTDQ) + `EBX[16]` (AVX512F) + OS ZMM state.
    #[allow(unused_unsafe)]
    pub(super) fn avx512_vpopcntdq() -> bool {
        let leaf1 = unsafe { __cpuid(1) };
        let osxsave = leaf1.ecx & (1 << 27) != 0;
        let avx = leaf1.ecx & (1 << 28) != 0;
        let leaf7 = unsafe { __cpuid_count(7, 0) };
        if !(leaf7.ebx & (1 << 16) != 0 && leaf7.ecx & (1 << 14) != 0 && osxsave && avx) {
            return false;
        }
        let xcr0 = unsafe { xgetbv0() };
        (xcr0 & 0b1110_0110) == 0b1110_0110
    }

    // `CPUID.(EAX=7, ECX=0):EBX[5]` + AVX + OSXSAVE + `XCR0[2:1]` YMM state.
    #[allow(unused_unsafe)]
    pub(super) fn avx2() -> bool {
        let leaf1 = unsafe { __cpuid(1) };
        let osxsave = leaf1.ecx & (1 << 27) != 0;
        let avx = leaf1.ecx & (1 << 28) != 0;
        if !(unsafe { __cpuid_count(7, 0) }.ebx & (1 << 5) != 0 && osxsave && avx) {
            return false;
        }
        // SAFETY: `osxsave` (`CPUID.1:ECX[27]`) was verified set.
        let xcr0 = unsafe { xgetbv0() };
        (xcr0 & 0b110) == 0b110
    }

    // `CPUID.(EAX=7, ECX=0):EBX[30]` (AVX512BW) + `EBX[16]` (AVX512F) + OS YMM/ZMM state.
    #[allow(unused_unsafe)]
    pub(super) fn avx512bw() -> bool {
        let leaf1 = unsafe { __cpuid(1) };
        let osxsave = leaf1.ecx & (1 << 27) != 0;
        let avx = leaf1.ecx & (1 << 28) != 0;
        let leaf7 = unsafe { __cpuid_count(7, 0) }.ebx;
        if !(leaf7 & (1 << 16) != 0 && leaf7 & (1 << 30) != 0 && osxsave && avx) {
            return false;
        }
        // SAFETY: `osxsave` (`CPUID.1:ECX[27]`) was verified set.
        let xcr0 = unsafe { xgetbv0() };
        (xcr0 & 0b1110_0110) == 0b1110_0110
    }

    fn cached(slot: &AtomicU8, probe: fn() -> bool) -> bool {
        match slot.load(Ordering::Relaxed) {
            YES => true,
            NO => false,
            _ => {
                let answer = probe();
                slot.store(if answer { YES } else { NO }, Ordering::Relaxed);
                answer
            }
        }
    }

    pub(super) fn avx2_cached() -> bool {
        cached(&AVX2, avx2)
    }

    pub(super) fn avx512bw_cached() -> bool {
        cached(&AVX512BW, avx512bw)
    }

    pub(super) fn pclmulqdq_cached() -> bool {
        cached(&PCLMULQDQ, pclmulqdq)
    }

    pub(super) fn sha_cached() -> bool {
        cached(&SHA, sha)
    }

    pub(super) fn sse4_1_cached() -> bool {
        cached(&SSE4_1, sse4_1)
    }

    pub(super) fn ssse3_cached() -> bool {
        cached(&SSSE3, ssse3)
    }

    pub(super) fn sse4_2_cached() -> bool {
        cached(&SSE4_2, sse4_2)
    }

    pub(super) fn avx512dq_cached() -> bool {
        cached(&AVX512DQ, avx512dq)
    }

    pub(super) fn avx512_vpopcntdq_cached() -> bool {
        cached(&AVX512VPOPCNTDQ, avx512_vpopcntdq)
    }

    #[allow(unused_unsafe)]
    pub(super) fn probe_profile() -> super::CpuProfile {
        let vendor = unsafe { __cpuid(0) };
        let authentic_amd =
            vendor.ebx == 0x6874_7541 && vendor.edx == 0x6974_6e65 && vendor.ecx == 0x444d_4163;

        let leaf1 = unsafe { __cpuid(1) };
        let base_family = (leaf1.eax >> 8) & 0xF;
        let family = if base_family == 0xF {
            base_family + ((leaf1.eax >> 20) & 0xFF)
        } else {
            base_family
        };

        let osxsave = leaf1.ecx & (1 << 27) != 0;
        let (ymm_saved, zmm_saved) = if osxsave {
            let xcr0 = unsafe { xgetbv0() };
            ((xcr0 & 0b110) == 0b110, (xcr0 & 0b1110_0110) == 0b1110_0110)
        } else {
            (false, false)
        };

        let lzcnt = unsafe { __cpuid(0x8000_0000) }.eax >= 0x8000_0001
            && unsafe { __cpuid(0x8000_0001) }.ecx & (1 << 5) != 0;

        let e1 = leaf1.ecx;
        let e7 = unsafe { __cpuid_count(7, 0) };
        let v3 = e1 & (1 << 9) != 0       // SSSE3
            && e1 & (1 << 19) != 0        // SSE4.1
            && e1 & (1 << 20) != 0        // SSE4.2
            && e1 & (1 << 12) != 0        // FMA
            && e1 & (1 << 22) != 0        // MOVBE
            && e1 & (1 << 29) != 0        // F16C
            && e1 & (1 << 26) != 0        // XSAVE
            && e1 & (1 << 28) != 0        // AVX
            && e7.ebx & (1 << 3) != 0     // BMI1
            && e7.ebx & (1 << 5) != 0     // AVX2
            && e7.ebx & (1 << 8) != 0     // BMI2
            && lzcnt
            && ymm_saved;

        let e7s1 = unsafe { __cpuid_count(7, 1) };
        let zen_avx512 = e7.ebx & (1 << 16) != 0    // AVX512F
            && e7.ebx & (1 << 17) != 0    // AVX512DQ
            && e7.ebx & (1 << 28) != 0    // AVX512CD
            && e7.ebx & (1 << 30) != 0    // AVX512BW
            && e7.ebx & (1 << 31) != 0    // AVX512VL
            && e7.ecx & (1 << 1) != 0     // AVX512VBMI
            && e7.ecx & (1 << 6) != 0     // AVX512VBMI2
            && e7.ecx & (1 << 8) != 0     // GFNI
            && e7.ecx & (1 << 9) != 0     // VAES
            && e7.ecx & (1 << 10) != 0    // VPCLMULQDQ
            && e7.ecx & (1 << 11) != 0    // AVX512VNNI
            && e7.ecx & (1 << 12) != 0    // AVX512BITALG
            && e7.ecx & (1 << 14) != 0    // AVX512VPOPCNTDQ
            && e7s1.eax & (1 << 5) != 0   // AVX512BF16
            && zmm_saved;

        super::CpuProfile {
            authentic_amd,
            family,
            v3,
            zen_avx512,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_probe_agrees_with_the_standard_library() {
        assert_eq!(super::avx2(), std::is_x86_feature_detected!("avx2"));
        assert_eq!(super::avx512bw(), std::is_x86_feature_detected!("avx512bw"));
        assert_eq!(
            super::pclmulqdq(),
            std::is_x86_feature_detected!("pclmulqdq")
        );
        assert_eq!(super::sha(), std::is_x86_feature_detected!("sha"));
        assert_eq!(super::sse4_1(), std::is_x86_feature_detected!("sse4.1"));
        assert_eq!(super::ssse3(), std::is_x86_feature_detected!("ssse3"));
        assert_eq!(super::sse4_2(), std::is_x86_feature_detected!("sse4.2"));
        assert_eq!(super::avx512dq(), std::is_x86_feature_detected!("avx512dq"));
        assert_eq!(
            super::avx512_vpopcntdq(),
            std::is_x86_feature_detected!("avx512vpopcntdq")
        );
    }

    #[cfg(not(target_arch = "x86_64"))]
    #[test]
    fn the_probe_agrees_with_the_standard_library() {
        assert!(!super::avx2());
        assert!(!super::avx512bw());
        assert!(!super::pclmulqdq());
        assert!(!super::sha());
        assert!(!super::sse4_1());
        assert!(!super::ssse3());
        assert!(!super::sse4_2());
        assert!(!super::avx512dq());
        assert!(!super::avx512_vpopcntdq());
    }

    #[test]
    fn the_cached_answer_is_the_same_every_time() {
        let first = super::avx2();
        for _ in 0..8 {
            assert_eq!(super::avx2(), first);
        }
        let first = super::avx512bw();
        for _ in 0..8 {
            assert_eq!(super::avx512bw(), first);
        }
        let first = super::sha();
        for _ in 0..8 {
            assert_eq!(super::sha(), first);
        }
        let first = super::sse4_1();
        for _ in 0..8 {
            assert_eq!(super::sse4_1(), first);
        }
        let first = super::ssse3();
        for _ in 0..8 {
            assert_eq!(super::ssse3(), first);
        }
        let first = super::sse4_2();
        for _ in 0..8 {
            assert_eq!(super::sse4_2(), first);
        }
        let first = super::avx512dq();
        for _ in 0..8 {
            assert_eq!(super::avx512dq(), first);
        }
        let first = super::avx512_vpopcntdq();
        for _ in 0..8 {
            assert_eq!(super::avx512_vpopcntdq(), first);
        }
    }

    #[test]
    fn decide_tier_selects_znver4_avx2_or_portable() {
        use super::{CpuProfile, CpuTier, decide_tier};

        assert_eq!(
            decide_tier(CpuProfile {
                authentic_amd: true,
                family: 0x19,
                v3: true,
                zen_avx512: true,
            }),
            CpuTier::Znver4
        );
        assert_eq!(
            decide_tier(CpuProfile {
                authentic_amd: false,
                family: 0x06,
                v3: true,
                zen_avx512: true,
            }),
            CpuTier::Avx2
        );
        assert_eq!(
            decide_tier(CpuProfile {
                authentic_amd: true,
                family: 0x19,
                v3: false,
                zen_avx512: true,
            }),
            CpuTier::Portable
        );
        assert_eq!(CpuTier::parse("ZnVeR4"), Some(CpuTier::Znver4));
        assert_eq!(CpuTier::parse("unknown"), None);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn probe_profile_v3_agrees_with_std() {
        let p = super::probe_profile();
        let std_v3 = std::is_x86_feature_detected!("ssse3")
            && std::is_x86_feature_detected!("sse4.1")
            && std::is_x86_feature_detected!("sse4.2")
            && std::is_x86_feature_detected!("fma")
            && std::is_x86_feature_detected!("movbe")
            && std::is_x86_feature_detected!("f16c")
            && std::is_x86_feature_detected!("xsave")
            && std::is_x86_feature_detected!("avx")
            && std::is_x86_feature_detected!("bmi1")
            && std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("bmi2")
            && std::is_x86_feature_detected!("lzcnt");
        assert_eq!(p.v3, std_v3);
    }
}
