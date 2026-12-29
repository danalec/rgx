// SPDX-License-Identifier: AGPL-3.0-only
//! Validates `Formula/rgx.rb` internal consistency: version tag, 4 platform URLs,
//! and non-placeholder lowercase hex SHA-256 digests.

use std::path::Path;

fn formula() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Formula/rgx.rb");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("Formula/rgx.rb is there: {e}"))
}

fn fields(text: &str, key: &str) -> Vec<String> {
    let prefix = format!("{key} \"");
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix(prefix.as_str()) else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        out.push(rest[..end].to_string());
    }
    out
}

#[test]
fn the_formula_names_one_release_and_the_digests_of_it() {
    let text = formula();

    let versions = fields(&text, "version");
    assert_eq!(
        versions.len(),
        1,
        "the formula names one version: {versions:?}"
    );
    let tag = format!("rgx-v{}", versions[0]);

    let urls = fields(&text, "url");
    assert_eq!(
        urls.len(),
        4,
        "the formula names one archive per OS/architecture: {urls:?}"
    );
    for url in &urls {
        assert!(
            url.starts_with(&format!(
                "https://github.com/danalec/rgx/releases/download/{tag}/"
            )),
            "the url {url} does not name the release the formula declares ({tag})"
        );
    }
    assert!(
        urls.iter().any(|u| u.ends_with("-aarch64-macos.tar.gz")),
        "the formula names no archive for macOS Apple Silicon: {urls:?}"
    );
    assert!(
        urls.iter().any(|u| u.ends_with("-x86_64-macos.tar.gz")),
        "the formula names no archive for macOS Intel: {urls:?}"
    );
    assert!(
        urls.iter().any(|u| u.ends_with("-aarch64-linux.tar.gz")),
        "the formula names no archive for Linux ARM64: {urls:?}"
    );
    assert!(
        urls.iter().any(|u| u.ends_with("-x86_64-linux-gnu.tar.gz")),
        "the formula names no archive for Linux x86_64: {urls:?}"
    );

    let digests = fields(&text, "sha256");
    assert_eq!(
        digests.len(),
        4,
        "the formula carries one digest per archive: {digests:?}"
    );
    for digest in &digests {
        assert_eq!(digest.len(), 64, "the digest {digest} is not a sha256");
        assert!(
            digest
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "the digest {digest} is not lowercase hex"
        );
        assert!(
            !digest.chars().all(|c| c == '0'),
            "the digest {digest} is a placeholder and not the digest of a file"
        );
    }
}
