// SPDX-License-Identifier: AGPL-3.0-only

//! Windows Installer custom actions that detect the x86_64 CPU tier (`CpuTier`)
//! and install the matching tuned `rgx.exe` binary (`PutTheBuild`).
//!
//! Embedded in the x64 MSI `Binary` table (`cputier.dll`) and linked with
//! `+crt-static` so clean Windows images without a Visual C++ Redistributable
//! can load it cleanly.

#[cfg(windows)]
use std::ffi::c_void;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

#[cfg(windows)]
#[link(name = "msi", kind = "raw-dylib")]
unsafe extern "system" {
    fn MsiSetPropertyW(h_install: *mut c_void, name: *const u16, value: *const u16) -> u32;
    fn MsiGetPropertyW(
        h_install: *mut c_void,
        name: *const u16,
        value: *mut u16,
        length: *mut u32,
    ) -> u32;
}

/// `ERROR_SUCCESS`.
pub const SUCCESS: u32 = 0;

/// `ERROR_INSTALL_FAILURE`.
pub const INSTALL_FAILURE: u32 = 1603;

/// One of the three x86_64 builds carried in the x64 MSI package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Portable,
    Avx2,
    Znver4,
}

impl Tier {
    pub const ALL: [Tier; 3] = [Tier::Portable, Tier::Avx2, Tier::Znver4];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Tier::Portable => "portable",
            Tier::Avx2 => "avx2",
            Tier::Znver4 => "znver4",
        }
    }

    #[must_use]
    pub fn parse(word: &str) -> Option<Tier> {
        Tier::ALL
            .into_iter()
            .find(|tier| word.eq_ignore_ascii_case(tier.name()))
    }
}

/// Decoded CPU properties used by `decide`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cpu {
    pub authentic_amd: bool,
    pub family: u32,
    pub v3: bool,
    pub zen_avx512: bool,
}

/// Select the fastest x86_64 tier supported by `cpu`.
#[must_use]
pub fn decide(cpu: Cpu) -> Tier {
    if cpu.authentic_amd && cpu.family >= 0x19 && cpu.zen_avx512 {
        Tier::Znver4
    } else if cpu.v3 {
        Tier::Avx2
    } else {
        Tier::Portable
    }
}

/// Query the running CPU and choose its build tier.
#[must_use]
pub fn tier() -> Tier {
    decide(probe())
}

/// Probe host CPU capabilities; returns default on non-x86_64 targets.
#[must_use]
pub fn probe() -> Cpu {
    #[cfg(target_arch = "x86_64")]
    {
        x86::probe()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Cpu::default()
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::Cpu;
    use core::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};

    #[allow(unused_unsafe)]
    fn cpuid(leaf: u32) -> CpuidResult {
        // SAFETY: CPUID is always available on x86_64.
        unsafe { __cpuid(leaf) }
    }

    #[allow(unused_unsafe)]
    fn cpuid_count(leaf: u32, sub_leaf: u32) -> CpuidResult {
        // SAFETY: CPUID is always available on x86_64; unsupported sub-leaves return zero.
        unsafe { __cpuid_count(leaf, sub_leaf) }
    }

    fn osxsave() -> bool {
        cpuid(1).ecx & (1 << 27) != 0
    }

    #[target_feature(enable = "xsave")]
    unsafe fn xcr0() -> u64 {
        // SAFETY: Caller checked OSXSAVE before invoking this function.
        unsafe { core::arch::x86_64::_xgetbv(0) }
    }

    fn ymm_saved() -> bool {
        if !osxsave() {
            return false;
        }
        // SAFETY: OSXSAVE is set.
        (unsafe { xcr0() } & 0b110) == 0b110
    }

    fn zmm_saved() -> bool {
        if !osxsave() {
            return false;
        }
        // SAFETY: OSXSAVE is set.
        (unsafe { xcr0() } & 0b1110_0110) == 0b1110_0110
    }

    fn lzcnt() -> bool {
        cpuid(0x8000_0000).eax >= 0x8000_0001 && cpuid(0x8000_0001).ecx & (1 << 5) != 0
    }

    pub(super) fn probe() -> Cpu {
        let vendor = cpuid(0);
        // "AuthenticAMD" across EBX, EDX, ECX in little-endian order.
        let authentic_amd =
            vendor.ebx == 0x6874_7541 && vendor.edx == 0x6974_6e65 && vendor.ecx == 0x444d_4163;

        let leaf1 = cpuid(1);
        let base_family = (leaf1.eax >> 8) & 0xF;
        let family = if base_family == 0xF {
            base_family + ((leaf1.eax >> 20) & 0xFF)
        } else {
            base_family
        };

        let e1 = leaf1.ecx;
        let e7 = cpuid_count(7, 0);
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
            && lzcnt()
            && ymm_saved();

        let e7s1 = cpuid_count(7, 1);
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
            && zmm_saved();

        Cpu {
            authentic_amd,
            family,
            v3,
            zen_avx512,
        }
    }
}

/// Encode a short ASCII tier name as a null-terminated UTF-16 buffer.
#[must_use]
pub fn wide(word: &str) -> [u16; 9] {
    debug_assert!(word.len() < 9);
    let mut value = [0u16; 9];
    for (slot, byte) in value.iter_mut().zip(word.bytes()) {
        *slot = u16::from(byte);
    }
    value
}

#[cfg(windows)]
unsafe fn property(h_install: *mut c_void, name: &str) -> Option<String> {
    let wide_name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut length = 0u32;
    let code = unsafe {
        MsiGetPropertyW(
            h_install,
            wide_name.as_ptr(),
            std::ptr::null_mut(),
            &mut length,
        )
    };
    if code != SUCCESS || length == 0 {
        return None;
    }
    let mut room = length + 1;
    let mut buffer = vec![0u16; room as usize];
    let code = unsafe {
        MsiGetPropertyW(
            h_install,
            wide_name.as_ptr(),
            buffer.as_mut_ptr(),
            &mut room,
        )
    };
    if code != SUCCESS {
        return None;
    }
    buffer.truncate(room as usize);
    String::from_utf16(&buffer).ok()
}

/// Immediate custom action that writes `RGX_CPU` (`portable`, `avx2`, or `znver4`).
///
/// # Safety
///
/// Must be called only by Windows Installer with a valid MSI session handle.
#[cfg(windows)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CpuTier(h_install: *mut c_void) -> u32 {
    let prop = wide("RGX_CPU");
    let value = wide(tier().name());
    if unsafe { MsiSetPropertyW(h_install, prop.as_ptr(), value.as_ptr()) } == SUCCESS {
        SUCCESS
    } else {
        INSTALL_FAILURE
    }
}

/// Deferred custom action copying `<INSTALLFOLDER>\<tier>\rgx.exe` over `<INSTALLFOLDER>\rgx.exe`.
///
/// # Safety
///
/// Must be called only by Windows Installer with a valid MSI session handle.
#[cfg(windows)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PutTheBuild(h_install: *mut c_void) -> u32 {
    let Some(data) = (unsafe { property(h_install, "CustomActionData") }) else {
        return INSTALL_FAILURE;
    };
    let Some((dir, selected)) = data.rsplit_once('|') else {
        return INSTALL_FAILURE;
    };
    let root = PathBuf::from(dir);
    let from = root.join(selected);
    if !from.is_dir() {
        return SUCCESS;
    }
    if put_the_build(&root, &from).is_err() {
        return INSTALL_FAILURE;
    }
    SUCCESS
}

/// Copy `rgx.exe` from `from` over `root` unless the target already matches byte for byte.
pub fn put_the_build(root: &Path, from: &Path) -> std::io::Result<()> {
    let source = from.join("rgx.exe");
    let target = root.join("rgx.exe");
    if target.is_file() && std::fs::read(&source)? == std::fs::read(&target)? {
        return Ok(());
    }
    std::fs::copy(&source, &target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rgx-cputier-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("znver4")).unwrap();
        dir
    }

    #[test]
    fn zen4_and_later_amd_runs_znver4() {
        assert_eq!(
            decide(Cpu {
                authentic_amd: true,
                family: 0x19,
                v3: true,
                zen_avx512: true,
            }),
            Tier::Znver4
        );
        assert_eq!(
            decide(Cpu {
                authentic_amd: true,
                family: 0x1A,
                v3: true,
                zen_avx512: true,
            }),
            Tier::Znver4
        );
    }

    #[test]
    fn intel_and_zen3_run_avx2() {
        assert_eq!(
            decide(Cpu {
                authentic_amd: false,
                family: 6,
                v3: true,
                zen_avx512: true,
            }),
            Tier::Avx2
        );
        assert_eq!(
            decide(Cpu {
                authentic_amd: true,
                family: 0x17,
                v3: true,
                zen_avx512: false,
            }),
            Tier::Avx2
        );
        assert_eq!(
            decide(Cpu {
                authentic_amd: true,
                family: 0x19,
                v3: true,
                zen_avx512: false,
            }),
            Tier::Avx2
        );
    }

    #[test]
    fn without_v3_runs_portable() {
        assert_eq!(decide(Cpu::default()), Tier::Portable);
        assert_eq!(
            decide(Cpu {
                authentic_amd: true,
                family: 0x19,
                v3: false,
                zen_avx512: false,
            }),
            Tier::Portable
        );
    }

    #[test]
    fn tier_names_and_wide_strings_round_trip() {
        for item in Tier::ALL {
            assert_eq!(Tier::parse(item.name()), Some(item));
            assert_eq!(Tier::parse(&item.name().to_ascii_uppercase()), Some(item));
            let w = wide(item.name());
            assert_eq!(w[8], 0);
        }
        assert_eq!(Tier::parse("v4"), None);
        assert_eq!(Tier::parse(""), None);
    }

    #[test]
    fn put_the_build_copies_and_is_idempotent() {
        let dir = scratch_dir("copy");
        std::fs::write(dir.join("znver4").join("rgx.exe"), b"tuned-bin").unwrap();
        std::fs::write(dir.join("rgx.exe"), b"portable-bin").unwrap();

        put_the_build(&dir, &dir.join("znver4")).unwrap();
        assert_eq!(std::fs::read(dir.join("rgx.exe")).unwrap(), b"tuned-bin");

        // Second run on identical bytes leaves target intact.
        put_the_build(&dir, &dir.join("znver4")).unwrap();
        assert_eq!(std::fs::read(dir.join("rgx.exe")).unwrap(), b"tuned-bin");

        // Missing target file is restored.
        std::fs::remove_file(dir.join("rgx.exe")).unwrap();
        put_the_build(&dir, &dir.join("znver4")).unwrap();
        assert_eq!(std::fs::read(dir.join("rgx.exe")).unwrap(), b"tuned-bin");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn probe_agrees_with_std_on_avx2() {
        let cpu = probe();
        let std_avx2 = std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
            && std::arch::is_x86_feature_detected!("bmi1")
            && std::arch::is_x86_feature_detected!("bmi2")
            && std::arch::is_x86_feature_detected!("lzcnt")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("sse4.2");
        assert_eq!(cpu.v3, std_avx2);
    }
}
