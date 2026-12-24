// SPDX-License-Identifier: AGPL-3.0-only
//! The winget manifests against the MSI release they name.
//!
//! Each release ships per-machine MSIs (`rgx-<version>-x86_64.msi`, which
//! auto-selects the host CPU's SIMD tier via `cputier.dll`, and
//! `rgx-<version>-aarch64.msi`). This test verifies that the version,
//! release URLs, SHA-256 checksums, ProductCodes, and UpgradeCodes across
//! all three `.winget/*.yaml` files are consistent and well-formed.

use std::collections::HashSet;
use std::path::Path;

const X64_UPGRADE_CODE: &str = "'{3F8C2A14-9D5E-4B67-A812-6E4F9C0B3D25}'";
const ARM64_UPGRADE_CODE: &str = "'{7A4E91C3-2B8F-4D56-9E03-8C1A5F7E2B49}'";

fn manifest(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".winget")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!(".winget/{name} is there: {e}"))
}

fn fields(text: &str, key: &str) -> Vec<String> {
    let prefix = format!("{key}: ");
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let trimmed = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if let Some(rest) = trimmed.strip_prefix(prefix.as_str()) {
            out.push(rest.trim().to_string());
        }
    }
    out
}

fn field(text: &str, key: &str) -> Option<String> {
    fields(text, key).into_iter().next()
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());

    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn parse_guid_be(s: &str) -> [u8; 16] {
    let hex: String = s
        .trim_matches(|c| c == '\'' || c == '{' || c == '}' || c == '-')
        .chars()
        .filter(|&c| c != '-')
        .collect();
    assert_eq!(hex.len(), 32, "invalid GUID: {s}");
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn msi_product_code(version: &str, upgrade_code: &str, prefix: &str) -> String {
    // Matches packaging/msi/msi-product-code.ps1 (.NET [guid] reads raw SHA-1 bytes as little-endian).
    let mut input = parse_guid_be(upgrade_code).to_vec();
    input.extend_from_slice(format!("{prefix}/{version}").as_bytes());
    let digest = sha1(&input);
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0F) | 0x50;
    b[8] = (b[8] & 0x3F) | 0x80;
    let d1 = u32::from_le_bytes(b[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(b[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(b[6..8].try_into().unwrap());
    format!(
        "'{{{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}'",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

#[test]
fn the_manifests_name_one_release_and_the_dual_arch_msis() {
    let version_manifest = manifest("danalec.rgx.yaml");
    let installer = manifest("danalec.rgx.installer.yaml");
    let locale = manifest("danalec.rgx.locale.en-US.yaml");

    let version =
        field(&version_manifest, "PackageVersion").expect("the version manifest names a version");
    assert_eq!(
        field(&installer, "PackageVersion").as_deref(),
        Some(version.as_str()),
        "the installer names another version than the version manifest: {version}"
    );
    assert_eq!(
        field(&locale, "PackageVersion").as_deref(),
        Some(version.as_str()),
        "the locale names another version than the version manifest: {version}"
    );
    assert_eq!(
        field(&installer, "InstallerType").as_deref(),
        Some("wix"),
        "winget installer manifest must use Wix MSI type"
    );

    let arches = fields(&installer, "Architecture");
    assert_eq!(
        arches,
        vec!["x64", "arm64"],
        "installer architectures mismatch: {arches:?}"
    );

    let tag = format!("rgx-v{version}");
    let urls = fields(&installer, "InstallerUrl");
    assert_eq!(urls.len(), 2, "expected x64 and arm64 MSI URLs: {urls:?}");
    assert!(
        urls[0].ends_with(&format!("releases/download/{tag}/rgx-{version}-x86_64.msi")),
        "unexpected x64 MSI URL: {}",
        urls[0]
    );
    assert!(
        urls[1].ends_with(&format!(
            "releases/download/{tag}/rgx-{version}-aarch64.msi"
        )),
        "unexpected arm64 MSI URL: {}",
        urls[1]
    );

    let hashes = fields(&installer, "InstallerSha256");
    assert_eq!(
        hashes.len(),
        2,
        "expected x64 and arm64 SHA-256 digests: {hashes:?}"
    );
    for h in &hashes {
        assert_eq!(h.len(), 64, "invalid SHA-256 length: {h}");
        assert!(
            h.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()),
            "SHA-256 must be uppercase hex: {h}"
        );
    }
    let unique: HashSet<&String> = hashes.iter().collect();
    assert_eq!(unique.len(), 2, "x64 and arm64 MSI hashes must be distinct");

    let product_codes = fields(&installer, "ProductCode");
    let expected_product_codes = vec![
        msi_product_code(&version, X64_UPGRADE_CODE, "rgx-machine"),
        msi_product_code(&version, ARM64_UPGRADE_CODE, "rgx-machine-aarch64"),
    ];
    assert_eq!(
        product_codes, expected_product_codes,
        "ProductCodes must match packaging/msi/msi-product-code.ps1"
    );

    let inst_lines: Vec<&str> = installer.lines().map(str::trim).collect();
    let sha_positions: Vec<usize> = inst_lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| l.starts_with("InstallerSha256: ").then_some(i))
        .collect();
    for pos in sha_positions {
        assert!(
            inst_lines
                .get(pos + 1)
                .is_some_and(|l| l.starts_with("ProductCode: ")),
            "ProductCode must immediately follow InstallerSha256"
        );
    }

    let upgrade_codes = fields(&installer, "UpgradeCode");
    assert_eq!(
        upgrade_codes,
        vec![X64_UPGRADE_CODE, ARM64_UPGRADE_CODE],
        "UpgradeCodes must match packaging/msi/build-msi.ps1"
    );

    assert_eq!(
        field(&version_manifest, "ManifestVersion").as_deref(),
        Some("1.28.0"),
        "version manifest must use supported schema 1.28.0"
    );
    assert_eq!(
        field(&installer, "ManifestVersion").as_deref(),
        Some("1.28.0"),
        "installer manifest must use supported schema 1.28.0"
    );
    assert_eq!(
        field(&locale, "ManifestVersion").as_deref(),
        Some("1.28.0"),
        "locale manifest must use supported schema 1.28.0"
    );
    assert!(
        version_manifest.contains("1.28.0.schema.json")
            && installer.contains("1.28.0.schema.json")
            && locale.contains("1.28.0.schema.json"),
        "all three manifests must reference the 1.28.0 schema"
    );

    assert_eq!(
        field(&locale, "PrivacyUrl").as_deref(),
        Some("https://github.com/danalec/rgx/blob/main/PRIVACY.md"),
        "locale manifest must declare PrivacyUrl pointing to PRIVACY.md"
    );
    assert!(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("PRIVACY.md")
            .is_file(),
        "PRIVACY.md must exist at the repository root"
    );

    let notes = field(&locale, "ReleaseNotesUrl").expect("the locale names the release notes");
    assert!(
        notes.ends_with(&format!("releases/tag/{tag}")),
        "the locale names the release notes at {notes}, which is not the release {tag}"
    );
}
