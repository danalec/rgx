// SPDX-License-Identifier: AGPL-3.0-only

//! End-to-end CLI tests for text CAD formats (DXF, IFC/STEP, IGES, ACIS `.sat`, STL)
//! across `Source`, `Render`, and `Both` adapter policies.

use std::path::PathBuf;
use std::process::Command;

mod common;

struct Case {
    format: &'static str,
    fixture: &'static str,
    adapter: &'static str,
    rendered: &'static str,
    raw: &'static str,
}

const CASES: &[Case] = &[
    Case {
        format: "DXF",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.dxf",
        adapter: "dxf",
        rendered: "entity: LINE on layer",
        raw: "Contrato ACME",
    },
    Case {
        format: "IFC/STEP",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.stp",
        adapter: "step",
        rendered: "#7: IFCWALL",
        raw: "Contrato ACME",
    },
    Case {
        format: "IGES",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.igs",
        adapter: "iges",
        rendered: "entity: 110 (Line)",
        raw: "sample.igs",
    },
    Case {
        format: "ACIS .sat",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.sat",
        adapter: "acis-sat",
        rendered: "entity: transform",
        raw: "transform",
    },
    Case {
        format: "STL",
        fixture: "crates/rgx-adapters-inspect/testdata/sample.stl",
        adapter: "stl",
        rendered: "facet 1: normal",
        raw: "facet",
    },
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn scratch_dir() -> PathBuf {
    common::scratch("cad-test")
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

#[test]
fn the_default_view_of_a_text_cad_file_is_its_own_bytes() {
    let dir = scratch_dir();
    let root = repo_root();
    let mut failures = Vec::new();

    for case in CASES {
        let src = root.join(case.fixture);
        assert!(
            src.exists(),
            "{}: the fixture {} is missing",
            case.format,
            case.fixture
        );
        let dst = dir.join(src.file_name().unwrap());
        std::fs::copy(&src, &dst).unwrap();

        let stdout = run(None, case.raw, &dst);
        match adapter_of(&stdout) {
            Some(adapter) if adapter == "raw" => {
                if !stdout.contains(case.raw) {
                    failures.push(format!(
                        "{}: the raw view did not find {:?}",
                        case.format, case.raw
                    ));
                }
            }
            Some(adapter) => failures.push(format!(
                "{}: the default view was answered by '{}', expected 'raw'",
                case.format, adapter
            )),
            None => failures.push(format!(
                "{}: the default view found nothing ({:?})",
                case.format, case.raw
            )),
        }
    }

    std::fs::remove_dir_all(&dir).ok();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_rendering_of_a_text_cad_file_holds_what_the_file_cannot() {
    let dir = scratch_dir();
    let root = repo_root();
    let mut failures = Vec::new();

    for case in CASES {
        let src = root.join(case.fixture);
        let dst = dir.join(src.file_name().unwrap());
        std::fs::copy(&src, &dst).unwrap();

        // The file itself must not carry the pattern: if it did, the
        // rendering would be proving nothing.
        let raw_file = std::fs::read_to_string(&dst).unwrap_or_default();
        if raw_file.contains(case.rendered) {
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

    for case in CASES {
        let src = root.join(case.fixture);
        let dst = dir.join(src.file_name().unwrap());
        std::fs::copy(&src, &dst).unwrap();

        for (what, needle) in [("the rendering", case.rendered), ("the file", case.raw)] {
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
