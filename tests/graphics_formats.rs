// SPDX-License-Identifier: AGPL-3.0-only

//! End-to-end CLI tests for graphics/raster formats (PLT, CGM, CALS, JEDMICS C4)
//! across `Source`, `Render`, and `Both` adapter policies.

use std::path::PathBuf;
use std::process::Command;

mod common;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Render,
    Reveal,
}

struct Case {
    format: &'static str,
    fixture: &'static str,
    adapter: &'static str,
    reach: Reach,
    rendered: &'static str,
    raw: Option<&'static str>,
}

const CASES: &[Case] = &[
    Case {
        format: "PLT (HP-GL)",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.plt",
        adapter: "plt",
        reach: Reach::Render,
        rendered: "polyline (0,11181) (230,11507)",
        raw: Some("PA0,11181"),
    },
    Case {
        format: "CGM",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.cgm",
        adapter: "cgm",
        reach: Reach::Reveal,
        rendered: "polyline: (100,100) (200,200) (300,50)",
        raw: Some("ProfileId:WebCGM"),
    },
    Case {
        format: "CALS Raster",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.cal",
        adapter: "cals",
        reach: Reach::Reveal,
        rendered: "cals: type 1, 1728x2200 pels at 200 dpi",
        raw: Some("srcdocid"),
    },
    Case {
        format: "JEDMICS C4",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.c4",
        adapter: "edmics-c4",
        reach: Reach::Reveal,
        rendered: "c4: 1728x2200 pixels (216 bytes wide), 200 dpi, 20 tiles",
        // A C4 file is a header of numbers and a G4 raster: there is no
        // text in it to find.
        raw: None,
    },
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn scratch_dir() -> PathBuf {
    common::scratch("graphics-test")
}

fn adapter_of(json: &str) -> Option<String> {
    let mut answered = false;
    for line in json.lines() {
        if !line.contains("\"type\":\"match\"") && !line.contains("\"type\":\"context\"") {
            continue;
        }
        answered = true;
        if let Some(rest) = line.split_once("\"adapter\":\"") {
            let (name, _) = rest.1.split_once('"')?;
            return Some(name.to_string());
        }
    }
    if answered {
        Some("raw".to_string())
    } else {
        None
    }
}

fn run(view: Option<&str>, pattern: &str, file: &std::path::Path) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rgx"));
    cmd.args(["--json", "--no-heading", "--fixed-strings", pattern])
        .arg(file);
    match view {
        Some(v) => cmd.env("RGX_ADAPTER_VIEW", v),
        None => cmd.env_remove("RGX_ADAPTER_VIEW"),
    };
    let out = cmd.output().expect("failed to spawn rgx");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bytes_carry(path: &std::path::Path, needle: &str) -> bool {
    let bytes = std::fs::read(path).unwrap();
    let needle = needle.as_bytes();
    !needle.is_empty() && bytes.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn the_default_view_of_a_text_drawing_is_its_own_bytes() {
    let dir = scratch_dir();
    let root = repo_root();
    let mut failures = Vec::new();

    for case in CASES.iter().filter(|c| c.reach == Reach::Render) {
        let src = root.join(case.fixture);
        assert!(
            src.exists(),
            "{}: the fixture {} is missing",
            case.format,
            case.fixture
        );
        let dst = dir.join(src.file_name().unwrap());
        std::fs::copy(&src, &dst).unwrap();

        let raw = case.raw.expect("a text format carries a raw pattern");
        let stdout = run(None, raw, &dst);
        match adapter_of(&stdout) {
            Some(adapter) if adapter == "raw" => {
                if !stdout.contains(raw) {
                    failures.push(format!(
                        "{}: the raw view did not find {:?}",
                        case.format, raw
                    ));
                }
            }
            Some(adapter) => failures.push(format!(
                "{}: the default view was answered by '{}', expected 'raw'",
                case.format, adapter
            )),
            None => failures.push(format!(
                "{}: the default view found nothing ({:?})",
                case.format, raw
            )),
        }
    }

    std::fs::remove_dir_all(&dir).ok();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_rendering_of_a_text_drawing_holds_what_the_file_cannot() {
    let dir = scratch_dir();
    let root = repo_root();
    let mut failures = Vec::new();

    for case in CASES.iter().filter(|c| c.reach == Reach::Render) {
        let src = root.join(case.fixture);
        let dst = dir.join(src.file_name().unwrap());
        std::fs::copy(&src, &dst).unwrap();

        // The file itself must not carry the pattern: if it did, the
        // rendering would be proving nothing.
        if bytes_carry(&dst, case.rendered) {
            failures.push(format!(
                "{}: the file carries {:?}, so the rendering proves nothing",
                case.format, case.rendered
            ));
        }

        let stdout = run(Some("render"), case.rendered, &dst);
        match adapter_of(&stdout) {
            Some(adapter) if adapter == case.adapter => {
                if !stdout.contains(case.rendered) {
                    failures.push(format!(
                        "{}: the adapter '{}' answered but the answer does not carry {:?}",
                        case.format, adapter, case.rendered
                    ));
                }
            }
            Some(adapter) => failures.push(format!(
                "{}: answered by '{}', expected '{}'",
                case.format, adapter, case.adapter
            )),
            None => failures.push(format!(
                "{}: nothing answered the rendering ({:?})",
                case.format, case.rendered
            )),
        }
    }

    std::fs::remove_dir_all(&dir).ok();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn both_views_report_the_file_and_the_rendering() {
    let dir = scratch_dir();
    let root = repo_root();
    let mut failures = Vec::new();

    for case in CASES.iter().filter(|c| c.reach == Reach::Render) {
        let src = root.join(case.fixture);
        let dst = dir.join(src.file_name().unwrap());
        std::fs::copy(&src, &dst).unwrap();

        let raw = case.raw.expect("a text format carries a raw pattern");
        for (what, needle) in [("the rendering", case.rendered), ("the file", raw)] {
            let out = Command::new(env!("CARGO_BIN_EXE_rgx"))
                .args(["--no-heading", "--fixed-strings", needle])
                .arg(&dst)
                .env("RGX_ADAPTER_VIEW", "both")
                .output()
                .expect("failed to spawn rgx");
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.trim().is_empty() {
                failures.push(format!(
                    "{}: under the both policy, {} did not answer {:?}",
                    case.format, what, needle
                ));
            }
        }
    }

    std::fs::remove_dir_all(&dir).ok();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_binary_format_is_answered_by_its_adapter() {
    let dir = scratch_dir();
    let root = repo_root();
    let mut failures = Vec::new();

    for case in CASES.iter().filter(|c| c.reach == Reach::Reveal) {
        let src = root.join(case.fixture);
        assert!(
            src.exists(),
            "{}: the fixture {} is missing",
            case.format,
            case.fixture
        );
        let dst = dir.join(src.file_name().unwrap());
        std::fs::copy(&src, &dst).unwrap();

        // The file itself must not carry the pattern: if it did, the
        // rendering would be proving nothing.
        if bytes_carry(&dst, case.rendered) {
            failures.push(format!(
                "{}: the file carries {:?}, so the rendering proves nothing",
                case.format, case.rendered
            ));
        }

        let stdout = run(None, case.rendered, &dst);
        match adapter_of(&stdout) {
            Some(adapter) if adapter == case.adapter => {
                if !stdout.contains(case.rendered) {
                    failures.push(format!(
                        "{}: the adapter '{}' answered but the answer does not carry {:?}",
                        case.format, adapter, case.rendered
                    ));
                }
            }
            Some(adapter) => failures.push(format!(
                "{}: answered by '{}', expected '{}'",
                case.format, adapter, case.adapter
            )),
            None => failures.push(format!(
                "{}: nothing answered ({:?})",
                case.format, case.rendered
            )),
        }
    }

    std::fs::remove_dir_all(&dir).ok();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
