// SPDX-License-Identifier: AGPL-3.0-only

//! End-to-end CLI tests for declared multi-byte CJK charsets (`Shift_JIS`, `EUC-JP`,
//! `Big5`, `EUC-KR`, `GB18030`) in MIME emails and HTML `<meta charset>` documents.

use std::path::{Path, PathBuf};
use std::process::Command;

mod common;

struct Case {
    format: &'static str,
    label: &'static str,
    encoded: &'static [u8],
    text: &'static str,
    needle: &'static str,
}

const CASES: &[Case] = &[
    Case {
        format: "Shift_JIS",
        label: "Shift_JIS",
        encoded: include_bytes!("../crates/rgx-core/testdata/charset/shift_jis.bin"),
        text: include_str!("../crates/rgx-core/testdata/charset/shift_jis.expected"),
        needle: "こんにちは、世界。",
    },
    Case {
        format: "EUC-JP",
        label: "EUC-JP",
        encoded: include_bytes!("../crates/rgx-core/testdata/charset/euc_jp.bin"),
        text: include_str!("../crates/rgx-core/testdata/charset/euc_jp.expected"),
        needle: "こんにちは、世界。",
    },
    Case {
        format: "Big5",
        label: "Big5",
        encoded: include_bytes!("../crates/rgx-core/testdata/charset/big5.bin"),
        text: include_str!("../crates/rgx-core/testdata/charset/big5.expected"),
        needle: "你好，世界。",
    },
    Case {
        format: "EUC-KR",
        label: "EUC-KR",
        encoded: include_bytes!("../crates/rgx-core/testdata/charset/euc_kr.bin"),
        text: include_str!("../crates/rgx-core/testdata/charset/euc_kr.expected"),
        needle: "안녕하세요, 세계。",
    },
    Case {
        format: "GB18030",
        label: "GB18030",
        encoded: include_bytes!("../crates/rgx-core/testdata/charset/gb18030.bin"),
        text: include_str!("../crates/rgx-core/testdata/charset/gb18030.expected"),
        needle: "你好，世界。",
    },
];

fn scratch() -> PathBuf {
    common::scratch("cjk-test")
}

fn run(pattern: &str, file: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_rgx"))
        .args(["-a", "-F", "-n", pattern])
        .arg(file)
        .output()
        .expect("rgx runs");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_rendered(pattern: &str, file: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_rgx"))
        .env("RGX_ADAPTER_VIEW", "render")
        .args(["-a", "-F", "-n", pattern])
        .arg(file)
        .output()
        .expect("rgx runs");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn message(case: &Case, charset: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"From: sender@example.com\r\n");
    out.extend_from_slice(b"To: receiver@example.com\r\n");
    out.extend_from_slice(b"Subject: a message in another encoding\r\n");
    match charset {
        Some(label) => out.extend_from_slice(
            format!("Content-Type: text/plain; charset={label}\r\n\r\n").as_bytes(),
        ),
        None => out.extend_from_slice(b"Content-Type: text/plain\r\n\r\n"),
    }
    out.extend_from_slice(case.encoded);
    out
}

#[test]
fn a_declared_multi_byte_encoding_is_read_in_its_own_characters() {
    for case in CASES {
        let dir = scratch();
        let eml = dir.join("message.eml");
        std::fs::write(&eml, message(case, Some(case.label))).unwrap();

        for line in case.text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let out = run(line, &eml);
            assert!(
                out.contains(line),
                "{}: the line {:?} was not found:\n{out}",
                case.format,
                line
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[test]
fn a_declared_multi_byte_encoding_is_read_in_an_html_document() {
    for case in CASES {
        let dir = scratch();
        let html = dir.join("page.html");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(
            format!("<html><head><meta charset=\"{}\"></head><body>", case.label).as_bytes(),
        );
        bytes.extend_from_slice(case.encoded);
        bytes.extend_from_slice(b"</body></html>\n");
        std::fs::write(&html, &bytes).unwrap();

        let out = run_rendered(case.needle, &html);
        assert!(
            out.contains(case.needle),
            "{}: the needle {:?} was not found:\n{out}",
            case.format,
            case.needle
        );
        for line in case.text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let out = run_rendered(line, &html);
            assert!(
                out.contains(line),
                "{}: the line {:?} was not found:\n{out}",
                case.format,
                line
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[test]
fn without_the_declaration_the_characters_are_not_recovered() {
    for case in CASES {
        let dir = scratch();
        let eml = dir.join("message.eml");
        std::fs::write(&eml, message(case, None)).unwrap();

        let out = run(case.needle, &eml);
        assert!(
            !out.contains(case.needle),
            "{}: the needle {:?} was found without a declaration:\n{out}",
            case.format,
            case.needle
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
