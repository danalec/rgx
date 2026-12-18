// SPDX-License-Identifier: Apache-2.0
//
//! The winget manifests against the MSI release they name.
//!
//! Each release ships per-machine MSIs (`rgx-<version>-x86_64.msi`, which
//! auto-selects the host CPU's SIMD tier via `cputier.dll`, and
//! `rgx-<version>-aarch64.msi`). This test verifies that the version,
//! release URLs, SHA-256 checksums, and UpgradeCodes across all three
//! `.winget/*.yaml` files are consistent and well-formed.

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
