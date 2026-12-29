// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end tests: run the real `rgx` binary against a fixture tree.
//!
//! Fixtures are built in a unique temp dir at runtime: a plain text file, a
//! gzipped text file (archive adapter) and a MIME message with an 8-bit
//! text/plain attachment (mail adapter). No network, no external tools.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;

const NEEDLE: &str = "needle";

fn rgx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rgx"))
}

fn fixture_dir() -> PathBuf {
    let dir = common::scratch("cli-test");

    std::fs::write(dir.join("hello.txt"), "hello needle world\nsecond line\n").unwrap();

    let gz_path = dir.join("packed.gz");
    let gz_file = std::fs::File::create(&gz_path).unwrap();
    let mut enc = flate2::write::GzEncoder::new(gz_file, flate2::Compression::fast());
    enc.write_all(b"compressed needle payload\n").unwrap();
    enc.finish().unwrap();

    // MIME message: plain body + 8-bit text/plain attachment (no base64 so
    // the test needs no decoder and exercises the raw 8bit path)
    let eml = "From: lab@example.org\r\n\
               To: ops@example.org\r\n\
               Subject: calibration\r\n\
               MIME-Version: 1.0\r\n\
               Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\
               \r\n\
               --BOUND\r\n\
               Content-Type: text/plain; charset=utf-8\r\n\
               \r\n\
               body without the term\r\n\
               --BOUND\r\n\
               Content-Type: text/plain; charset=utf-8\r\n\
               Content-Disposition: attachment; filename=\"reading.txt\"\r\n\
               \r\n\
               attachment holds the needle value\r\n\
               --BOUND--\r\n";
    std::fs::write(dir.join("mail.eml"), eml).unwrap();

    // binary file: match only *before* the first NUL — must affect exit
    // code, -l and -c, but produce no line output
    let mut bin = b"HEADER needle before nul".to_vec();
    bin.push(0);
    bin.extend_from_slice(b"TAIL without term");
    std::fs::write(dir.join("blob.bin"), &bin).unwrap();

    dir
}

fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = rgx()
        .args(args)
        .arg(dir)
        .output()
        .expect("failed to spawn rgx");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn run_stderr(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = rgx()
        .args(args)
        .arg(dir)
        .output()
        .expect("failed to spawn rgx");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
    let mut out = vec![if big_endian { 0xfe } else { 0xff }];
    out.push(if big_endian { 0xff } else { 0xfe });
    for unit in text.encode_utf16() {
        out.extend_from_slice(&if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    out
}

/// BOM-prefixed UTF-16LE/BE files are decoded before NUL binary detection runs.
#[test]
fn a_utf16_power_shell_data_file_is_not_treated_as_binary() {
    let dir = fixture_dir();
    let text = "@{\r\n    Name = 'Registry.Settings'\r\n\r\n    \
                Résumé = \"valeur accentuée\"\r\n    \
                Emoji = \"\u{1f600} tail\"\r\n    CJK = \"\u{4f60}\u{597d}\"\r\n}";

    for (name, big_endian) in [("settings.psd1", false), ("settings-be.psd1", true)] {
        let path = dir.join(name);
        std::fs::write(&path, utf16(text, big_endian)).unwrap();

        let raw = std::fs::read(&path).unwrap();
        assert!(
            raw.windows(2).any(|w| w == [0x00, 0x00] || w[0] == 0x00),
            "[{name}] the fixture must contain NUL bytes or it proves nothing"
        );

        let out = rgx().args([NEEDLE_PATTERN]).arg(&path).output().unwrap();
        let got = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "[{name}] nothing matched");
        assert!(
            got.contains("Registry.Settings"),
            "[{name}] UTF-16 file was treated as binary; line output suppressed. got={got:?}"
        );

        let out = rgx().args(["Résumé"]).arg(&path).output().unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("accentuée"),
            "[{name}] the accented line must be searchable"
        );
        let out = rgx().args(["\u{1f600}"]).arg(&path).output().unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("\u{1f600} tail"),
            "[{name}] a surrogate pair must survive the decode"
        );

        let out = rgx().args(["-c", "^"]).arg(&path).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "7",
            "[{name}] the decoded text has seven lines"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// Decompressed payloads containing NUL bytes remain searchable even during directory walks.
#[test]
fn a_decoded_payload_containing_a_nul_is_still_searched() {
    let dir = fixture_dir();
    let path = dir.join("packed_with_nul.gz");

    let mut payload = b"head needle before the nul\n".to_vec();
    payload.extend(std::iter::repeat_n(0u8, 100));
    payload.extend_from_slice(b"\ntail needle after the nul\n");
    let gz = std::fs::File::create(&path).unwrap();
    let mut enc = flate2::write::GzEncoder::new(gz, flate2::Compression::fast());
    enc.write_all(&payload).unwrap();
    enc.finish().unwrap();
    std::fs::write(dir.join("packed_with_nul.txt"), &payload).unwrap();

    let out = rgx().args(["-c", NEEDLE]).arg(&path).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "2",
        "the NUL inside the decoded payload ate the file"
    );

    let (code, stdout) = run(&dir, &["-c", NEEDLE]);
    let listing: Vec<&str> = stdout.lines().collect();
    assert!(
        listing.iter().any(|l| l.contains("packed_with_nul.gz")),
        "the decompressed payload was dropped on a walk:\n{stdout}"
    );
    assert!(
        !listing.iter().any(|l| l.contains("packed_with_nul.txt")),
        "a binary file on disk must still be suppressed like rg:\n{stdout}"
    );
    assert_eq!(code, 0, "exit status:\n{stdout}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_brotli_stream_whose_payload_holds_a_nul_is_found_by_the_real_binary() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let testdata = root.join("crates/rgx-adapters-archive/testdata");
    let br = testdata.join("brotli_big_q11.br");
    let plain = testdata.join("brotli_big.plain");
    assert!(
        br.is_file() && plain.is_file(),
        "the corpus fixture moved; this test is the only thing pinning it"
    );

    let payload = std::fs::read(&plain).unwrap();
    let nul = payload
        .iter()
        .position(|&b| b == 0)
        .expect("no NUL in payload");
    assert!(
        nul < 64 * 1024,
        "a NUL at {nul} is past the window that hid the defect"
    );

    let count = |p: &Path| -> String {
        let out = rgx().args(["-c", "hello"]).arg(p).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let want = count(&plain);
    assert_eq!(want, "20", "the payload no longer has 20 occurrences");
    assert_eq!(
        count(&br),
        want,
        "the brotli stream must answer the same as its own payload"
    );
}

const NEEDLE_PATTERN: &str = "Registry";

#[test]
fn finds_text_archive_and_mail_attachment() {
    let dir = fixture_dir();
    let (code, stdout) = run(&dir, &[NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("hello.txt"), "stdout:\n{stdout}");
    assert!(stdout.contains("packed.gz!"), "gz member path:\n{stdout}");
    assert!(
        stdout.contains("mail.eml!"),
        "eml attachment path:\n{stdout}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_filter_keeps_only_the_files_that_satisfy_it() {
    let dir = fixture_dir();
    let (code, stdout) = run(&dir, &["--filter", "ext:txt", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("hello.txt"), "stdout:\n{stdout}");
    assert!(!stdout.contains("packed.gz"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "ext:zip", NEEDLE]);
    assert_eq!(code, 1, "stdout:\n{stdout}");
    assert!(stdout.trim().is_empty(), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "NOT ext:txt", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(!stdout.contains("hello.txt"), "stdout:\n{stdout}");
    assert!(stdout.contains("packed.gz"), "stdout:\n{stdout}");

    let (code, stderr) = run_stderr(&dir, &["--filter", "ext:txt AND", NEEDLE]);
    assert_ne!(code, 0);
    assert!(stderr.contains("invalid --filter"), "stderr:\n{stderr}");
    std::fs::remove_dir_all(&dir).ok();
}

/// `--filter` matches adapter-emitted facts, with archive members inheriting container facts.
#[test]
fn a_filter_matches_what_the_adapters_know_about_the_file() {
    let dir = fixture_dir();

    let pdf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/rgx-adapters-pdf/fixtures/reportlab.pdf");
    std::fs::copy(&pdf, dir.join("report.pdf")).unwrap();

    let header = r#"{"model.weight":{"dtype":"F32","shape":[2,3],"data_offsets":[0,24]}}"#;
    let mut model = (header.len() as u64).to_le_bytes().to_vec();
    model.extend_from_slice(header.as_bytes());
    model.extend_from_slice(&[0u8; 24]);
    std::fs::write(dir.join("model.safetensors"), &model).unwrap();

    std::fs::write(dir.join("main.rs"), "fn main() { let needle = 1; }\n").unwrap();

    let jpg = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/rgx-adapters-media/testdata/exif_sample.jpg");
    std::fs::copy(&jpg, dir.join("photo.jpg")).unwrap();

    let mut zipf = zip::ZipWriter::new(std::fs::File::create(dir.join("bundle.zip")).unwrap());
    zipf.start_file::<_, ()>("script.py", zip::write::FileOptions::default())
        .unwrap();
    zipf.write_all(b"import os\nprint('needle')\n").unwrap();
    zipf.finish().unwrap();

    let (code, stdout) = run(&dir, &["--filter", "mime:pdf", "segunda"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("report.pdf"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "author:anonymous", "segunda"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("report.pdf"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "author:nobody", "segunda"]);
    assert_eq!(code, 1, "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "mail:from:\"lab@example.org\"", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("mail.eml"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "mail:subject:calibration", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("mail.eml"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "has:attachments", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("mail.eml"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "tensor:name", "model.weight"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("model.safetensors"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "exif:gps", "RGX-CAM"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("photo.jpg"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "exif:camera", "RGX-CAM"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("photo.jpg"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "NOT exif:gps", "RGX-CAM"]);
    assert_eq!(code, 1, "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "lang:rust", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("main.rs"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "container:zip", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("bundle.zip!script.py"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "lang:python", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("bundle.zip!script.py"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "container:zip AND lang:python", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("bundle.zip!script.py"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "ext:zip", NEEDLE]);
    assert_eq!(code, 1, "stdout:\n{stdout}");

    std::fs::remove_dir_all(&dir).ok();
}

/// ZIP archives carrying a `.bin` extension still recurse into member content.
#[test]
fn zip_renamed_to_bin_is_content_searchable() {
    let dir = fixture_dir();
    let mut zip = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip);
        let opts: zip::write::SimpleFileOptions = Default::default();
        zw.start_file("note.txt", opts).unwrap();
        zw.write_all(b"hidden needle inside renamed archive\n")
            .unwrap();
        zw.finish().unwrap();
    }
    std::fs::write(dir.join("mystery.bin"), zip.into_inner()).unwrap();

    let (code, stdout) = run(&dir, &[NEEDLE, "mystery.bin"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("mystery.bin!"), "member path:\n{stdout}");
    assert!(stdout.contains("note.txt"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

/// The new-format wave: hdf5, wasm, blend, 3ds and woff adapters all
/// surface their names through a real binary invocation.
#[test]
fn new_format_adapters_are_searchable() {
    let dir = fixture_dir();
    // hdf5 v2 superblock + a name in the object-header window
    let mut h5 = b"\x89HDF\r\n\x1a\n\x02\x08\x08\x00".to_vec();
    h5.extend_from_slice(&[0u8; 8]); // base + extension addr
    h5.extend_from_slice(&4096u64.to_le_bytes()); // eof
    h5.extend_from_slice(&96u64.to_le_bytes()); // root object header addr
    while h5.len() < 96 {
        h5.push(0);
    }
    h5.extend_from_slice(b"dataset_ZIRCALOY_grid\0");
    std::fs::write(dir.join("data.h5"), h5).unwrap();

    // wasm: header + export section
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.push(7); // export section
    wasm.push(1 + 1 + 13 + 1 + 1);
    wasm.push(1);
    wasm.push(13);
    wasm.extend_from_slice(b"solve_ZIRCALOY");
    wasm.push(0);
    wasm.push(0);
    std::fs::write(dir.join("m.wasm"), wasm).unwrap();

    // blend: header + one OB block + ENDB
    let mut blend = b"BLENDER-v293".to_vec();
    let body = {
        let mut b = vec![0u8; 32];
        b.extend_from_slice(b"Cube_ZIRCALOY\0");
        b
    };
    blend.extend_from_slice(b"OB\0\0");
    blend.extend_from_slice(&(body.len() as u32).to_le_bytes());
    blend.extend_from_slice(&[0u8; 8]);
    blend.extend_from_slice(&0u32.to_le_bytes());
    blend.extend_from_slice(&1u32.to_le_bytes());
    blend.extend_from_slice(&body);
    blend.extend_from_slice(b"ENDB");
    blend.extend_from_slice(&[0u8; 16]);
    std::fs::write(dir.join("s.blend"), blend).unwrap();

    // 3ds: 4D4D main chunk with a 4000 object chunk
    let mut obj = Vec::new();
    obj.extend_from_slice(&0x4000u16.to_le_bytes());
    obj.extend_from_slice(&((6 + 14 + 1 + 6) as u32).to_le_bytes());
    obj.extend_from_slice(b"turbine_ZIRCALOY");
    obj.push(0);
    obj.extend_from_slice(&0x4100u16.to_le_bytes());
    obj.extend_from_slice(&6u32.to_le_bytes());
    let mut ds = 0x4D4Du16.to_le_bytes().to_vec();
    ds.extend_from_slice(&((6 + obj.len()) as u32).to_le_bytes());
    ds.extend_from_slice(&obj);
    std::fs::write(dir.join("m.3ds"), ds).unwrap();

    // woff2: header + custom-tag directory entry (flags 63 = raw 4-byte tag)
    let mut woff2 = b"wOF2".to_vec();
    woff2.extend_from_slice(b"OTTO");
    woff2.extend_from_slice(&49u32.to_be_bytes());
    woff2.extend_from_slice(&1u16.to_be_bytes());
    woff2.extend_from_slice(&0u16.to_be_bytes());
    for _ in 0..8 {
        woff2.extend_from_slice(&0u32.to_be_bytes());
    }
    woff2.push(63); // custom tag follows
    woff2.extend_from_slice(b"ZIRC");
    woff2.push(120); // UIntBase128 length
    std::fs::write(dir.join("f.woff2"), woff2).unwrap();

    let (code, stdout) = run(&dir, &["ZIR"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    for f in ["data.h5", "m.wasm", "s.blend", "m.3ds", "f.woff2"] {
        assert!(stdout.contains(f), "{f} missing:\n{stdout}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn no_match_exits_one() {
    let dir = fixture_dir();
    let (code, stdout) = run(&dir, &["term-that-does-not-exist"]);
    assert_eq!(code, 1, "stdout:\n{stdout}");
    assert!(stdout.is_empty(), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn json_reports_adapter_provenance() {
    let dir = fixture_dir();
    let file = dir.join("hello.txt");
    let out = rgx()
        .args(["--json", NEEDLE])
        .arg(&file)
        .output()
        .expect("failed to spawn rgx");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("\"adapter\""),
        "a raw file carries no adapter tag: stdout:\n{stdout}"
    );
    assert!(stdout.contains("\"submatches\":["), "stdout:\n{stdout}");

    let html = dir.join("provenance.html");
    std::fs::write(&html, "<html><body>\n<p>needle here</p>\n</body></html>\n").unwrap();
    let out = rgx()
        .args(["--json", NEEDLE])
        .env("RGX_ADAPTER_VIEW", "render")
        .arg(&html)
        .output()
        .expect("failed to spawn rgx");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"adapter\":\"markup\""),
        "an adapter-claimed file names the adapter: stdout:\n{stdout}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn binary_match_counts_but_prints_no_lines() {
    let dir = fixture_dir();
    let bin = dir.join("blob.bin");

    let out = rgx().args([NEEDLE]).arg(&bin).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains(NEEDLE),
        "binary line output must be suppressed: {stdout}"
    );
    assert!(
        stdout.contains("binary file matches"),
        "and rg says which file and where the NUL was: {stdout}"
    );

    let out = rgx().args(["-l", NEEDLE]).arg(&bin).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("blob.bin"));

    let out = rgx().args(["-c", NEEDLE]).arg(&bin).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1");

    let out = rgx().args(["-a", NEEDLE]).arg(&bin).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("needle"));
    std::fs::remove_dir_all(&dir).ok();
}

fn run_stdin(args: &[&str], input: &[u8]) -> (i32, String) {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = rgx()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to spawn rgx");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn stdin_is_searched_when_piped() {
    let (code, stdout) = run_stdin(&[NEEDLE], b"hello needle from stdin\nno hit here\n");
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(
        stdout.contains("hello needle from stdin"),
        "stdout:\n{stdout}"
    );
    assert!(!stdout.contains("no hit here"), "stdout:\n{stdout}");

    // explicit '-' path selects stdin as well
    let (code, stdout) = run_stdin(&[NEEDLE, "-"], b"needle via dash\n");
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("needle via dash"), "stdout:\n{stdout}");

    // no match on the stream -> exit 1
    let (code, _) = run_stdin(&["zzz-no-match"], b"nothing to see\n");
    assert_eq!(code, 1);
}

/// With no path argument, `Stdio::null()` walks CWD whereas a piped stdin reads stdin.
#[test]
fn no_path_searches_the_directory_when_stdin_is_not_input() {
    let dir = fixture_dir();
    let out = rgx()
        .arg(NEEDLE)
        .current_dir(&dir)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("failed to spawn rgx");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(0), "stdout:\n{stdout}");
    assert!(stdout.contains("hello needle world"), "stdout:\n{stdout}");

    let (code, stdout) = run_stdin(&[NEEDLE], b"");
    assert_eq!(code, 1, "an empty pipe is stdin, not a walk: {stdout}");
    assert!(stdout.is_empty(), "{stdout}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn max_filesize_zero_is_a_limit_not_a_panic() {
    let dir = fixture_dir();
    let out = rgx()
        .args(["-M", "0", "-l", NEEDLE])
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!stderr.contains("panicked"), "stderr:\n{stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.is_empty(),
        "every file is over a 0-byte cap:\n{stdout}"
    );
    assert_eq!(out.status.code(), Some(1), "stderr:\n{stderr}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn bad_max_filesize_says_what_a_size_looks_like() {
    for bad in ["huge", ""] {
        let out = rgx()
            .args(["-M", bad, NEEDLE])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("failed to spawn rgx");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(stderr.contains("invalid size"), "-M {bad:?}: {stderr}");
        assert!(stderr.contains("100K"), "-M {bad:?}: {stderr}");
        assert_eq!(
            out.status.code(),
            Some(2),
            "-M {bad:?} is an error, not a miss: {stderr}"
        );
    }
}

#[test]
fn errors_exit_two_and_not_the_miss_status() {
    let no_args = rgx()
        .stdin(std::process::Stdio::null())
        .output()
        .expect("failed to spawn rgx");
    let stderr = String::from_utf8_lossy(&no_args.stderr).into_owned();
    assert!(stderr.contains("no pattern given"), "stderr:\n{stderr}");
    assert_eq!(no_args.status.code(), Some(2), "stderr:\n{stderr}");

    let dir = fixture_dir();
    let miss = rgx()
        .args(["zzz-no-match-here"])
        .current_dir(&dir)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("failed to spawn rgx");
    assert_eq!(miss.status.code(), Some(1));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn closed_value_sets_are_validated() {
    for (flag, value, want) in [
        ("--color", "purple", "auto, always, ansi, never"),
        ("--sort", "size", "path"),
        ("--sortr", "size", "path"),
        ("-E", "utf-32", "utf-8, utf-16le, utf-16be"),
    ] {
        let out = rgx()
            .args([flag, value, NEEDLE])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("failed to spawn rgx");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(stderr.contains("Invalid value"), "{flag} {value}: {stderr}");
        assert!(stderr.contains(want), "{flag} {value}: {stderr}");
        assert_eq!(out.status.code(), Some(2), "{flag} {value}: {stderr}");
    }
}

#[test]
fn invert_match_selects_non_matching_lines() {
    let dir = fixture_dir();
    let (code, stdout) = run(&dir, &["-v", NEEDLE]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("second line"), "stdout:\n{stdout}");
    assert!(!stdout.contains("hello needle world"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn max_count_stops_after_num_matches() {
    let dir = fixture_dir();
    std::fs::write(
        dir.join("multi.txt"),
        "needle one\nneedle two\nneedle three\nnone\n",
    )
    .unwrap();
    let (code, stdout) = run(&dir, &["-m", "2", NEEDLE, "multi.txt"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("needle one"), "stdout:\n{stdout}");
    assert!(stdout.contains("needle two"), "stdout:\n{stdout}");
    assert!(!stdout.contains("needle three"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn only_matching_prints_match_text() {
    let dir = fixture_dir();
    let file = dir.join("hello.txt");
    let out = rgx().args(["-o", NEEDLE]).arg(&file).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), NEEDLE);

    // -o -r prints each replaced match on its own line
    let out = rgx()
        .args(["-o", "-r", "pin", NEEDLE])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "pin");
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn output_lines_carry_exactly_one_terminator() {
    let dir = fixture_dir();
    let file = dir.join("hello.txt");
    let out = rgx().args([NEEDLE]).arg(&file).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout, "hello needle world\n", "one match, one newline");

    let two = dir.join("two.txt");
    std::fs::write(&two, "needle one\nneedle two\n").unwrap();
    let out = rgx().args([NEEDLE]).arg(&two).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout, "needle one\nneedle two\n",
        "no blank line between matches"
    );

    let out = rgx().args(["--json", NEEDLE]).arg(&file).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.contains("\"type\":\"match\""))
        .unwrap();
    assert!(
        line.contains(r#""text":"hello needle world\n""#),
        "json text must hold exactly one newline: {line}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn line_numbers_follow_the_rg_default_and_both_flags() {
    let dir = fixture_dir();
    let file = dir.join("hello.txt");

    let out = rgx().args([NEEDLE]).arg(&file).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.trim(),
        "hello needle world",
        "piped single file: {stdout}"
    );

    let out = rgx().args(["-n", NEEDLE]).arg(&file).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "1:hello needle world"
    );

    let out = rgx()
        .args(["--line-number", NEEDLE])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "1:hello needle world"
    );

    let out = rgx().args([NEEDLE]).arg(&dir).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("hello.txt:hello needle world"),
        "a piped directory search has no line numbers: {stdout}"
    );

    let out = rgx().args(["-n", NEEDLE]).arg(&dir).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("hello.txt:1:hello needle world"),
        "-n applies to a directory search: {stdout}"
    );

    let out = rgx()
        .args(["-n", "--no-line-number", NEEDLE])
        .arg(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("hello.txt:hello needle world"),
        "--no-line-number must win over -n: {stdout}"
    );

    let out = rgx()
        .args(["-n", "--no-line-number", NEEDLE])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "hello needle world"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn replace_substitutes_match_text() {
    let dir = fixture_dir();
    let file = dir.join("hello.txt");
    let out = rgx()
        .args(["-r", "pin", NEEDLE])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("hello pin world"), "stdout:\n{stdout}");
    assert!(!stdout.contains("needle"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn files_without_match_lists_them() {
    let dir = fixture_dir();
    let (code, stdout) = run(&dir, &["--files-without-match", "second line"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(!stdout.contains("hello.txt"), "stdout:\n{stdout}");
    assert!(stdout.contains("mail.eml"), "stdout:\n{stdout}");
    assert!(!stdout.contains("blob.bin"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--files-without-match", "zzz-no-such-term"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("hello.txt"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

/// `-L` maps to `--follow`, while `--files-without-match` is long-only (matching ripgrep 15).
#[test]
fn dash_capital_l_is_follow_and_files_without_match_is_long_only() {
    let dir = fixture_dir();
    let plain = dir.join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    std::fs::write(plain.join("hit.txt"), "needle here\n").unwrap();
    std::fs::write(plain.join("miss.txt"), "nothing to see here\n").unwrap();

    let norm = |s: &str| -> Vec<String> {
        let mut v: Vec<String> = s
            .replace('\\', "/")
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        v.sort();
        v
    };
    let theirs = |args: &[&str]| {
        Command::new("rg")
            .args(args)
            .arg(&plain)
            .output()
            .expect("ripgrep must be installed: tests/cli.rs is a parity suite")
    };
    let mine = |args: &[&str]| {
        norm(&String::from_utf8_lossy(
            &rgx().args(args).arg(&plain).output().unwrap().stdout,
        ))
    };

    // `-L` is --follow for both.
    let followed = mine(&["-L", NEEDLE]);
    assert!(!followed.is_empty(), "rgx -L printed nothing");
    assert_eq!(
        followed,
        norm(&String::from_utf8_lossy(&theirs(&["-L", NEEDLE]).stdout)),
        "rgx -L disagrees with rg 15's -L"
    );
    assert!(
        followed.iter().any(|l| l.contains("hit.txt")),
        "-L must still find the matching file: {followed:?}"
    );

    let without = mine(&["--files-without-match", NEEDLE]);
    assert_eq!(
        without,
        vec![format!("{}/miss.txt", plain.display()).replace('\\', "/")]
    );
    assert_eq!(
        without,
        norm(&String::from_utf8_lossy(
            &theirs(&["--files-without-match", NEEDLE]).stdout
        )),
        "rgx --files-without-match disagrees with rg 15"
    );

    assert_ne!(
        without, followed,
        "-L is still reading as --files-without-match"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn files_lists_searchable_files() {
    let dir = fixture_dir();
    let (code, stdout) = run(&dir, &["--files"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    for f in ["hello.txt", "mail.eml", "blob.bin", "packed.gz"] {
        assert!(stdout.contains(f), "missing {f}:\n{stdout}");
    }

    // globs apply to listings too
    let (code, stdout) = run(&dir, &["--files", "-g", "*.gz"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("packed.gz"), "stdout:\n{stdout}");
    assert!(!stdout.contains("hello.txt"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

/// Document with one match in the middle paragraph, far paragraphs around
/// it — the chunk must cover the match paragraph but not the far ones.
fn paragraph_fixture(dir: &Path) -> PathBuf {
    let para_a: String = "lorem ipsum dolor sit amet consectetur. ".repeat(5); // ~200 chars
    let para_b = "the middle paragraph holds the needle value and some trailing words\n";
    let para_c: String = "ZEBRA distant paragraph that must not leak into the chunk. ".repeat(4);
    let doc = format!("{para_a}\n\n{para_b}\n\n{para_c}\n");
    let p = dir.join("doc.txt");
    std::fs::write(&p, doc).unwrap();
    p
}

#[test]
fn chunk_mode_emits_paragraph_window() {
    let dir = fixture_dir();
    let doc = paragraph_fixture(&dir);
    let out = rgx()
        .args(["--chunk", "160", NEEDLE])
        .arg(&doc)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("=== "), "header:\n{stdout}");
    assert!(stdout.contains("needle value"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("middle paragraph"),
        "context missing:\n{stdout}"
    );
    assert!(!stdout.contains("ZEBRA"), "far paragraph leaked:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn chunk_mode_merges_nearby_matches() {
    let dir = fixture_dir();
    let p = dir.join("near.txt");
    std::fs::write(&p, "needle one and needle two in the same paragraph\n").unwrap();
    let out = rgx()
        .args(["--chunk", "400", NEEDLE])
        .arg(&p)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.matches("=== ").count(), 1, "must merge:\n{stdout}");

    // -c still reports the match count in chunk mode (rg: lines, not hits)
    let out = rgx()
        .args(["-c", "--chunk", "400", NEEDLE])
        .arg(&p)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn chunk_mode_respects_max_count() {
    let dir = fixture_dir();
    let filler = "x".repeat(300);
    let p = dir.join("spread.txt");
    std::fs::write(&p, format!("needle first\n{filler}\nneedle second\n")).unwrap();
    let out = rgx()
        .args(["-m", "1", "--chunk", "80", NEEDLE])
        .arg(&p)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.matches("=== ").count(),
        1,
        "one chunk only:\n{stdout}"
    );
    assert!(stdout.contains("needle first"), "stdout:\n{stdout}");
    assert!(!stdout.contains("needle second"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn chunk_mode_works_on_stdin() {
    let (code, stdout) = run_stdin(
        &["--chunk", "64", NEEDLE],
        b"intro\n\nneedle from the pipe\n\noutro\n",
    );
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("=== <stdin>:"), "stdout:\n{stdout}");
    assert!(stdout.contains("needle from the pipe"), "stdout:\n{stdout}");
}

/// `--chunk` hard-cuts single lines exceeding the byte budget when no paragraph or line boundary fits.
#[test]
fn chunk_mode_hard_cuts_a_single_line_longer_than_the_budget() {
    let dir = fixture_dir();
    let p = dir.join("oneline.txt");
    let mut s = "x".repeat(2000);
    s.push_str(NEEDLE);
    s.push_str(&"y".repeat(1990));
    std::fs::write(&p, &s).unwrap();

    let out = rgx()
        .args(["--chunk", "200", NEEDLE])
        .arg(&p)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(NEEDLE),
        "the match must be in the chunk:\n{stdout}"
    );
    let body: String = stdout
        .lines()
        .skip(1)
        .filter(|l| !l.starts_with("=== "))
        .collect();
    assert!(
        body.len() < 400,
        "the chunk was not hard-cut: {} bytes of body for a 200-byte budget",
        body.len()
    );
    assert!(
        !stdout.contains(&"x".repeat(200)),
        "the whole line leaked:\n{stdout}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn serve_mode_answers_queries_until_eof() {
    let dir = fixture_dir();
    // JSON argv-array queries, one per line; forward-slash the path so the
    // JSON needs no backslash escaping
    let d = dir.display().to_string().replace('\\', "/");
    let queries = format!(
        "[\"{NEEDLE}\", \"{d}\"]\n\
         [\"zzz-no-match-xyz\", \"{d}\"]\n\
         this is not json\n\
         [\"{NEEDLE}\"]\n"
    );

    let dir = fixture_dir();
    let mut child = rgx()
        .arg("--serve")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn rgx --serve");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(queries.as_bytes())
        .unwrap();
    // closing stdin ends the daemon
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"rgx\":\"ready\""), "stdout:\n{stdout}");
    // query 1: match -> status 0, result lines framed between begin and end
    assert!(
        stdout.contains("\"rgx\":\"begin\",\"seq\":1"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("\"rgx\":\"end\",\"seq\":1")
            && stdout.contains("\"status\":0,\"matched\":true"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("hello needle world"), "stdout:\n{stdout}");
    // query 2: no match -> status 1
    assert!(
        stdout.contains("\"rgx\":\"end\",\"seq\":2")
            && stdout.contains("\"status\":1,\"matched\":false"),
        "stdout:\n{stdout}"
    );
    // query 3: invalid JSON -> status 2 with an error message
    assert!(
        stdout.contains("\"rgx\":\"end\",\"seq\":3") && stdout.contains("\"status\":2"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("invalid JSON query"), "stdout:\n{stdout}");
    // query 4: no paths would mean stdin search, rejected in serve mode
    assert!(
        stdout.contains("\"rgx\":\"end\",\"seq\":4") && stdout.contains("\"status\":2"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("stdin"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn mcp_mode_answers_the_protocol_over_stdio() {
    let dir = fixture_dir();
    let d = dir.display().to_string().replace('\\', "/");
    let requests = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"search\",\"arguments\":{{\"pattern\":\"{NEEDLE}\",\"path\":\"{d}\"}}}}}}\n\
         {{not json\n\
         {{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"no/such/method\"}}\n"
    );
    let mut child = rgx()
        .args(["--mcp", "--mcp-root"])
        .arg(&dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn rgx --mcp");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    // closing stdin ends the server
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    // The notification produced no line; the other five produced one each.
    assert_eq!(lines.len(), 5, "stdout:\n{stdout}");
    // every answer is a JSON-RPC object
    for line in &lines {
        assert!(
            line.starts_with("{\"jsonrpc\":\"2.0\","),
            "the answer is not a JSON-RPC object: {line}"
        );
    }
    assert!(stdout.contains("\"protocolVersion\""), "stdout:\n{stdout}");
    assert!(stdout.contains("\"serverInfo\""), "stdout:\n{stdout}");
    assert!(stdout.contains("\"name\":\"search\""), "stdout:\n{stdout}");
    assert!(stdout.contains("\"name\":\"facts\""), "stdout:\n{stdout}");
    assert!(stdout.contains(NEEDLE), "stdout:\n{stdout}");
    // the broken line is answered with a parse error, and the session
    // carries on: the method after it is still answered
    assert!(stdout.contains("\"code\":-32700"), "stdout:\n{stdout}");
    assert!(stdout.contains("\"code\":-32601"), "stdout:\n{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn mcp_mode_refuses_a_query_of_its_own() {
    let out = rgx()
        .args(["--mcp", "pattern", "somepath"])
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--mcp"), "stderr:\n{stderr}");
    assert!(stderr.contains("stdin"), "stderr:\n{stderr}");
}

#[test]
fn help_never_resurrects_the_old_tagline() {
    const BANNED: &[&str] = &["rg extended", "rg extended:"];
    for flag in ["--help", "--version", "-h"] {
        let out = rgx().arg(flag).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for phrase in BANNED {
            assert!(
                !stdout.contains(phrase),
                "`rgx {flag}` stdout resurrected banned phrase {phrase:?}:\n{stdout}"
            );
            assert!(
                !stderr.contains(phrase),
                "`rgx {flag}` stderr resurrected banned phrase {phrase:?}:\n{stderr}"
            );
        }
    }
}

#[test]
fn context_lines_dash_where_matches_colon() {
    let dir = fixture_dir();
    std::fs::write(dir.join("a.txt"), format!("{NEEDLE}\nafter\n")).unwrap();
    std::fs::write(dir.join("b.txt"), format!("{NEEDLE}\nafter\n")).unwrap();

    let cases: &[(&[&str], &str)] = &[
        (&["-A1", "-n", NEEDLE], "a.txt-2-after"),
        (&["-A1", NEEDLE], "a.txt-after"),
        (&["-A1", "-o", "-n", NEEDLE], "a.txt-2-after"),
        (&["-A1", "-r", "P", "-n", NEEDLE], "a.txt-2-after"),
    ];
    for (args, expect) in cases {
        let out = rgx().args(*args).arg(&dir).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expect),
            "context line should look like {expect}, args {args:?}:
{stdout}"
        );
        assert!(
            stdout.lines().any(|l| l.contains("a.txt:")),
            "match line must colon the path, args {args:?}:
{stdout}"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn short_form_of_no_line_number_is_accepted() {
    let dir = fixture_dir();
    let file = dir.join("hello.txt");
    let out = rgx().args(["-N", NEEDLE]).arg(&file).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "hello needle world"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn matches_rg_on_separator_o_count_inverted_only_and_binary() {
    let dir = fixture_dir();
    let nl = format!("{}", '\n');

    let gap = dir.join("gap.txt");
    let gap_text = [NEEDLE, "1", "2", "3", "4", "5", NEEDLE].join(&nl) + &nl;
    std::fs::write(&gap, &gap_text).unwrap();

    let two = dir.join("two.txt");
    let two_text = format!("a {0} b {0} c{1}plain line{1}{0}{1}", NEEDLE, nl);
    std::fs::write(&two, &two_text).unwrap();

    let bin = dir.join("noext");
    let mut bytes = format!("head{0}", nl).into_bytes();
    bytes.push(0);
    bytes.extend_from_slice(format!("binary{0}{1}", NEEDLE, nl).as_bytes());
    std::fs::write(&bin, &bytes).unwrap();

    let out = rgx()
        .args(["-A", "1", "-n", NEEDLE])
        .arg(&gap)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let want = format!("1:{0}{1}2-1{1}--{1}7:{0}{1}", NEEDLE, nl);
    assert_eq!(stdout, want, "group separator");

    let out = rgx().args(["-n", NEEDLE]).arg(&gap).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("--"),
        "no separator without context: {stdout}"
    );

    let out = rgx().args(["-o", "-c", NEEDLE]).arg(&two).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "3");

    let out = rgx().args(["-v", "-o", NEEDLE]).arg(&two).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "plain line", "-v -o: {stdout}");

    let out = rgx().args(["-c", NEEDLE]).arg(&bin).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "1",
        "binary count"
    );
    let out = rgx().args(["-l", NEEDLE]).arg(&bin).output().unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("noext"),
        "binary listing"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// Explicitly named files with NUL bytes past the 64 KiB sniff window still count matches across the entire file (`BinaryDetection::Convert`).
#[test]
fn a_nul_past_the_sniff_window_still_counts_the_whole_named_file() {
    let dir = fixture_dir();
    let path = dir.join("late.dat");

    let nl = "
";
    let mut bytes = Vec::new();
    for i in 0..200 {
        bytes.extend_from_slice(format!("head {i} {NEEDLE}{nl}").as_bytes());
    }
    bytes.resize(80 * 1024, b'x');
    let cut = bytes.len();
    bytes.push(0);
    for i in 0..200 {
        bytes.extend_from_slice(format!("tail {i} {NEEDLE}{nl}").as_bytes());
    }
    assert!(cut > 64 * 1024, "the NUL has to be past the sniff window");
    std::fs::write(&path, &bytes).unwrap();

    let out = rgx().args(["-c", NEEDLE]).arg(&path).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "400",
        "the matches after the NUL were dropped"
    );

    // `-l` and the exit status follow the count, as they do for rg.
    let out = rgx().args(["-l", NEEDLE]).arg(&path).output().unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("late.dat"),
        "-l dropped a file rg lists"
    );
    let out = rgx().args([NEEDLE]).arg(&path).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "exit status");

    // But the line output is still suppressed: the file is binary and rg
    // prints no lines for it either.
    let out = rgx().args([NEEDLE]).arg(&path).output().unwrap();
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(NEEDLE),
        "line output for a binary file is not rg's behaviour"
    );

    // `-a` is `--text`, and there the lines are what rg prints.
    let out = rgx().args(["-a", NEEDLE]).arg(&path).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains(NEEDLE))
            .count(),
        400,
        "-a lost lines"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_matched_binary_file_says_so_instead_of_saying_nothing() {
    let dir = fixture_dir();
    let nl = "
";
    let mut body = Vec::new();
    for i in 0..200 {
        body.extend_from_slice(format!("line {i} {NEEDLE}{nl}").as_bytes());
    }
    let cut = body.len() / 2;
    let mut bytes = body.clone();
    bytes.insert(cut, 0);
    let path = dir.join("blob.dat");
    std::fs::write(&path, &bytes).unwrap();

    let out = rgx().arg(NEEDLE).arg(&path).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let want = format!(
        r#"binary file matches (found "\0" byte around offset {})"#,
        cut
    );
    assert_eq!(stdout.trim(), want, "not rg's sentence: {stdout}");
    // A single file is not multi, so there is no path in front of it.
    assert!(
        !stdout.contains("blob.dat"),
        "path leaked into the sentence"
    );

    // With two files the path is back, and rg separates it with a space.
    let other = dir.join("other.dat");
    std::fs::write(&other, &bytes).unwrap();
    let out = rgx().arg(NEEDLE).arg(&path).arg(&other).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().count(),
        2,
        "one line per file:
{stdout}"
    );
    for line in stdout.lines() {
        assert!(
            line.contains(": binary file matches ("),
            "missing the space rg puts after the path: {line}"
        );
    }

    // `-a` is `--text`, and there the lines are what both print.
    let out = rgx().args(["-a", NEEDLE]).arg(&path).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).lines().count(),
        200,
        "-a should print the lines"
    );

    // `-c` and `-l` are the count and the listing, and the sentence is not
    // either of them.
    let out = rgx().args(["-c", NEEDLE]).arg(&path).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "200");
    let out = rgx().args(["-l", NEEDLE]).arg(&path).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("blob.dat"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn completions_cover_every_flag_the_help_lists() {
    let help = rgx().arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&help.stdout).to_string();

    let mut flags: Vec<String> = Vec::new();
    for line in help.lines() {
        let trimmed = line.trim_start();
        for token in trimmed.split(|c: char| c == ',' || c.is_whitespace()) {
            if let Some(long) = token.strip_prefix("--")
                && !long.is_empty()
                && long.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                flags.push(format!("--{long}"));
            }
        }
    }
    // `--help` itself, and the usage line's `--files`; both are real.
    assert!(
        flags.len() > 30,
        "parsed only {} flags from help",
        flags.len()
    );

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = rgx().args(["--completions", shell]).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{shell} exit");
        let script = String::from_utf8_lossy(&out.stdout);
        assert!(!script.is_empty(), "{shell} produced nothing");
        for flag in &flags {
            let token = if shell == "fish" {
                flag.trim_start_matches('-').to_string()
            } else {
                flag.clone()
            };
            assert!(
                script.contains(&token),
                "{shell} completion is missing {flag}"
            );
        }
    }
}

#[test]
fn a_shell_it_cannot_generate_is_an_error_not_a_blank_script() {
    let out = rgx().args(["--completions", "tcsh"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("tcsh"), "{err}");
    assert!(err.contains("bash, zsh, fish, powershell"), "{err}");
}

#[test]
fn every_matching_line_is_printed_not_a_capped_prefix() {
    let dir = fixture_dir();
    let lines = 2500;
    let mut text = String::with_capacity(lines * 12);
    for i in 0..lines {
        if i % 2 == 0 {
            text.push_str(&format!("hit {i}\n"));
        } else {
            text.push_str(&format!("miss {i}\n"));
        }
    }
    let big = dir.join("big.txt");
    std::fs::write(&big, &text).unwrap();

    let hits = (0..lines).filter(|i| i % 2 == 0).count();
    let misses = lines - hits;
    let printed = |args: &[&str]| -> usize {
        let out = rgx().args(args).arg(&big).output().unwrap();
        String::from_utf8_lossy(&out.stdout).lines().count()
    };

    assert_eq!(printed(&["-v", "miss"]), hits, "-v truncated");
    assert_eq!(printed(&["miss"]), misses, "plain output truncated");
    assert_eq!(printed(&["-n", "miss"]), misses, "-n output truncated");
    assert_eq!(printed(&["-o", r"miss \d+"]), misses, "-o output truncated");
    let json_matches = |args: &[&str]| -> usize {
        let out = rgx().args(args).arg(&big).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| rgx_core::tanukijson::parse(l).ok())
            .filter(|arena| {
                let v = arena.root();
                v.get(arena, "type").and_then(|t| t.as_str(arena)) == Some("match")
            })
            .count()
    };
    assert_eq!(
        json_matches(&["--json", "miss"]),
        misses,
        "--json truncated"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// `--json` emits ripgrep's `begin` / `match` / `end` / `summary` record sequence.
#[test]
fn json_emits_the_record_sequence_rg_emits() {
    let dir = fixture_dir().join("json-seq");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let one = dir.join("one.txt");
    std::fs::write(
        &one,
        "alpha needle
beta
needle gamma
",
    )
    .unwrap();
    let two = dir.join("two.txt");
    std::fs::write(
        &two,
        "delta needle
",
    )
    .unwrap();

    let kinds = |out: &[u8]| -> Vec<String> {
        String::from_utf8_lossy(out)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let arena = rgx_core::tanukijson::parse(l).unwrap_or_else(|e| {
                    panic!(
                        "--json emitted invalid JSON: {e}
{l:?}"
                    )
                });
                let v = arena.root();
                v.get(&arena, "type")
                    .and_then(|t| t.as_str(&arena))
                    .unwrap_or("")
                    .to_string()
            })
            .collect()
    };
    let run = |p: &std::path::Path| {
        let out = rgx()
            .args(["--json", "needle"])
            .arg(p)
            .output()
            .expect("spawn rgx");
        assert!(out.status.success(), "rgx failed on {}", p.display());
        kinds(&out.stdout)
    };

    let single = run(&one);
    assert_eq!(
        single.iter().filter(|k| *k == "begin").count(),
        1,
        "one file, one begin: {single:?}"
    );
    assert_eq!(
        single.last().map(String::as_str),
        Some("summary"),
        "{single:?}"
    );
    assert_eq!(
        single.first().map(String::as_str),
        Some("begin"),
        "{single:?}"
    );

    // Two files: begin/end per file, one summary last.
    let multi = run(&dir);
    assert_eq!(
        multi.iter().filter(|k| *k == "begin").count(),
        2,
        "{multi:?}"
    );
    assert_eq!(multi.iter().filter(|k| *k == "end").count(), 2, "{multi:?}");
    assert_eq!(
        multi.iter().filter(|k| *k == "summary").count(),
        1,
        "{multi:?}"
    );
    assert_eq!(
        multi.last().map(String::as_str),
        Some("summary"),
        "{multi:?}"
    );

    // `end` carries rg's `binary_offset` and `stats`; `summary` carries
    // `elapsed_total` and `stats`. Their presence is the schema.
    let out = rgx()
        .args(["--json", "needle"])
        .arg(&one)
        .output()
        .expect("spawn rgx");
    let text = String::from_utf8_lossy(&out.stdout);
    let end = text
        .lines()
        .filter_map(|l| rgx_core::tanukijson::parse(l).ok())
        .find(|arena| {
            arena
                .root()
                .get(arena, "type")
                .and_then(|t| t.as_str(arena))
                == Some("end")
        })
        .expect("an end record");
    let end_v = end.root();
    let d = end_v.get(&end, "data").expect("end has data");
    for k in ["path", "binary_offset", "stats"] {
        assert!(d.get(&end, k).is_some(), "end.data is missing {k}: {end:?}");
    }
    let summary = text
        .lines()
        .filter_map(|l| rgx_core::tanukijson::parse(l).ok())
        .find(|arena| {
            arena
                .root()
                .get(arena, "type")
                .and_then(|t| t.as_str(arena))
                == Some("summary")
        })
        .expect("a summary record");
    let sd = summary
        .root()
        .get(&summary, "data")
        .expect("summary has data");
    for k in ["elapsed_total", "stats"] {
        assert!(
            sd.get(&summary, k).is_some(),
            "summary.data is missing {k}: {summary:?}"
        );
    }

    let match_rec = text
        .lines()
        .filter_map(|l| rgx_core::tanukijson::parse(l).ok())
        .find(|arena| {
            arena
                .root()
                .get(arena, "type")
                .and_then(|t| t.as_str(arena))
                == Some("match")
        })
        .expect("a match record");
    let match_v = match_rec.root();
    assert!(
        match_v.get(&match_rec, "adapter").is_none(),
        "a raw file carries no adapter tag, and so carries rg's record exactly: {match_rec:?}"
    );
    let md = match_v.get(&match_rec, "data").expect("match has data");
    assert!(
        md.get(&match_rec, "adapter").is_none(),
        "adapter leaked back into data, breaking rg's shape: {match_rec:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn json_output_is_valid_and_carries_rg_offsets() {
    let dir = fixture_dir();
    let body = "alpha\r\nbeta\tneedle\r\ngamma\x1fneedle\r\ndelta needle\r\n";
    let path = dir.join("mixed.txt");
    std::fs::write(&path, body).unwrap();

    // (type, lines.text, line_number, absolute_offset, submatch spans)
    type Row = (String, String, u64, u64, Vec<(u64, u64)>);

    let rows = |out: &[u8], what: &str| -> Vec<Row> {
        let text = String::from_utf8_lossy(out);
        let mut rows = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let arena = rgx_core::tanukijson::parse(line)
                .unwrap_or_else(|e| panic!("{what} produced invalid JSON: {e}\n{line:?}"));
            let v = arena.root();
            let kind = v
                .get(&arena, "type")
                .and_then(|t| t.as_str(&arena))
                .unwrap_or("")
                .to_string();
            if kind != "match" && kind != "context" {
                continue;
            }
            let d = v
                .get(&arena, "data")
                .expect("a match/context record has data");
            let field = |k: &str| {
                d.get(&arena, k)
                    .unwrap_or(rgx_core::tanukijson::Value::Null)
            };
            rows.push((
                kind,
                field("lines")
                    .get(&arena, "text")
                    .and_then(|t| t.as_str(&arena))
                    .unwrap_or_default()
                    .to_string(),
                field("line_number").as_u64().unwrap_or(u64::MAX),
                field("absolute_offset").as_u64().unwrap_or(u64::MAX),
                field("submatches")
                    .as_array(&arena)
                    .unwrap_or(&[])
                    .iter()
                    .map(|&s| {
                        (
                            s.get(&arena, "start")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(u64::MAX),
                            s.get(&arena, "end")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(u64::MAX),
                        )
                    })
                    .collect(),
            ));
        }
        rows
    };

    for flags in [vec!["--json"], vec!["--json", "-A1"]] {
        let mine = rgx()
            .args(&flags)
            .arg("needle")
            .arg(&path)
            .output()
            .unwrap();
        let theirs = Command::new("rg")
            .args(&flags)
            .arg("needle")
            .arg(&path)
            .output()
            .expect("ripgrep must be installed: tests/cli.rs is a parity suite");

        let got = rows(&mine.stdout, &format!("rgx {flags:?}"));
        let want = rows(&theirs.stdout, &format!("rg {flags:?}"));
        assert!(!got.is_empty(), "{flags:?} produced no records");
        assert_eq!(got, want, "{flags:?} disagrees with rg --json");
        // A regression back to a literal 0 would still "match" a one-line
        // fixture, so require at least one genuinely non-zero offset.
        assert!(
            got.iter().any(|r| r.3 > 0),
            "{flags:?} reported absolute_offset 0 for every line"
        );
    }
    for (name, body) in [
        ("unterminated", "alpha\nneedle tail"),
        ("terminated", "alpha\nneedle tail\n"),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        let mine = rgx()
            .args(["--json", "needle"])
            .arg(&path)
            .output()
            .unwrap();
        let theirs = Command::new("rg")
            .args(["--json", "needle"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(
            rows(&mine.stdout, name),
            rows(&theirs.stdout, name),
            "lines.text for a {name} file disagrees with rg"
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

/// Walked binary files are skipped completely, whereas explicitly named binary files count matches.
#[test]
fn a_binary_file_found_by_the_walk_is_suppressed_like_rg() {
    let dir = fixture_dir();
    let mut blob = b"before needle".to_vec();
    blob.push(0);
    blob.extend_from_slice(b"\nafter needle\n");
    std::fs::write(dir.join("walked.bin"), &blob).unwrap();
    std::fs::write(dir.join("plain-a.txt"), "needle here\n").unwrap();
    std::fs::write(dir.join("plain-b.txt"), "needle there\n").unwrap();

    let out = |args: &[&str]| -> String {
        let o = rgx().args(args).arg(&dir).output().unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    };

    let c = out(&["-c", "needle"]);
    assert!(
        !c.contains("walked.bin"),
        "walk -c counted the binary file:\n{c}"
    );
    assert!(
        c.contains("plain-a.txt") && c.contains("plain-b.txt"),
        "{c}"
    );

    let l = out(&["-l", "needle"]);
    assert!(
        !l.contains("walked.bin"),
        "walk -l listed the binary file:\n{l}"
    );

    let lx = out(&["--files-without-match", "needle"]);
    assert!(
        !lx.contains("walked.bin"),
        "walk --files-without-match listed the binary file as a miss:\n{lx}"
    );

    // -a clears it, exactly as rg's --text does.
    let a = out(&["-a", "-c", "needle"]);
    assert!(a.contains("walked.bin"), "-a must search it as text:\n{a}");

    let bin = dir.join("walked.bin");
    let run = |args: &[&str]| {
        let o = rgx().args(args).arg(&bin).output().unwrap();
        let out_s = String::from_utf8_lossy(&o.stdout).into_owned();
        let err_s = String::from_utf8_lossy(&o.stderr).into_owned();
        let where_ = format!(
            "args={args:?}\nstdout={out_s:?}\nstderr={err_s:?}\nexit={:?}",
            o.status.code()
        );
        (out_s, where_)
    };

    let (c_out, c_where) = run(&["-c", "needle"]);
    assert_eq!(c_out.trim(), "2", "named binary file, -c:\n{c_where}");
    let (l_out, l_where) = run(&["-l", "needle"]);
    assert!(
        l_out.contains("walked.bin"),
        "named binary file, -l:\n{l_where}"
    );
    let (so, s_where) = run(&["needle"]);
    assert!(
        !so.contains("needle"),
        "binary line output must be suppressed:\n{s_where}"
    );
    assert!(
        so.contains("binary file matches ("),
        "rg's sentence is missing:\n{s_where}"
    );
    let o = rgx().args(["needle"]).arg(&bin).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "named binary file must exit 0");

    // A walk whose only match sits in a binary file exits 1, as rg does.
    let only = dir.join("only-binary");
    std::fs::create_dir_all(&only).unwrap();
    std::fs::write(only.join("x.bin"), &blob).unwrap();
    let o = rgx().args(["-c", "needle"]).arg(&only).output().unwrap();
    assert_eq!(o.status.code(), Some(1), "rgx reported a match rg does not");
    assert!(
        String::from_utf8_lossy(&o.stdout).trim().is_empty(),
        "rgx printed a count for a suppressed binary file"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_named_binary_file_is_listed_as_a_miss_like_rg() {
    let dir = fixture_dir();
    let mut blob = b"no term in this half".to_vec();
    blob.push(0);
    blob.extend_from_slice(b"\nnor in this one\n");
    let bin = dir.join("named-nomatch.bin");
    std::fs::write(&bin, &blob).unwrap();

    let o = rgx()
        .args(["--files-without-match", "needle"])
        .arg(&bin)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        out.contains("named-nomatch.bin"),
        "a named binary file was looked at, so a miss is a miss:\n{out}"
    );

    // And the walk's half is untouched: the same file inside a directory is
    // dropped whole, and it is not a miss either.
    let only = dir.join("only-named");
    std::fs::create_dir_all(&only).unwrap();
    std::fs::write(only.join("x.bin"), &blob).unwrap();
    let o = rgx()
        .args(["--files-without-match", "needle"])
        .arg(&only)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        !out.contains("x.bin"),
        "a walked binary file is not a miss:\n{out}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// Audits that every git-tracked binary file is covered by `-text` in `.gitattributes`.
#[test]
fn every_tracked_binary_file_is_marked_no_text() {
    const BINARY_EXT: &[&str] = &[
        "pdf",
        "zip",
        "gz",
        "zst",
        "7z",
        "bz2",
        "xz",
        "lz4",
        "lzma",
        "br",
        "tar",
        "rar",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "webp",
        "tiff",
        "tif",
        "bmp",
        "ico",
        "mp3",
        "mp4",
        "wav",
        "docx",
        "xlsx",
        "pptx",
        "doc",
        "xls",
        "ppt",
        "rtf",
        "odt",
        "exe",
        "dll",
        "so",
        "dylib",
        "o",
        "a",
        "wasm",
        "bin",
        "class",
        "pyc",
        "ttf",
        "otf",
        "woff",
        "woff2",
        "safetensors",
        "onnx",
        "rten",
        "npy",
        "npz",
        "pkl",
        "db",
        "sqlite",
        "eml",
        "mbox",
    ];

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Ok(listed) = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
    else {
        eprintln!("git unavailable; skipping the .gitattributes audit");
        return;
    };
    if !listed.status.success() {
        eprintln!("not a git work tree; skipping the .gitattributes audit");
        return;
    }

    let files: Vec<&str> = std::str::from_utf8(&listed.stdout)
        .expect("git ls-files emits utf-8")
        .split('\0')
        .filter(|s| !s.is_empty())
        .collect();
    assert!(!files.is_empty(), "git ls-files returned nothing");

    let mut unprotected = Vec::new();
    for rel in &files {
        let Ok(bytes) = std::fs::read(root.join(rel)) else {
            continue;
        };
        let ext = rel.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let is_binary = bytes.contains(&0) || BINARY_EXT.contains(&&*ext);
        if !is_binary {
            continue;
        }
        let attr = Command::new("git")
            .args(["check-attr", "text", "--", rel])
            .current_dir(root)
            .output()
            .expect("git check-attr");
        if !attr.status.success() {
            eprintln!("git check-attr failed for {rel}; skipping the audit");
            return;
        }
        if !String::from_utf8_lossy(&attr.stdout).contains("text: unset") {
            unprotected.push(rel.to_string());
        }
    }

    assert!(
        unprotected.is_empty(),
        "these tracked binary files are not marked `-text` in .gitattributes, so a \
         checkout with core.autocrlf=true rewrites their bytes:\n{}",
        unprotected.join("\n")
    );
}

#[test]
fn every_file_carries_its_spdx_header() {
    const ALLOWED: &[&str] = &["// SPDX-License-Identifier: AGPL-3.0-only"];
    const RETIRED: &str = concat!("MIT OR ", "Apache-2.0");

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Ok(listed) = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
    else {
        eprintln!("git unavailable; skipping the SPDX audit");
        return;
    };
    if !listed.status.success() {
        eprintln!("not a git work tree; skipping the SPDX audit");
        return;
    }

    let files: Vec<&str> = std::str::from_utf8(&listed.stdout)
        .expect("git ls-files emits utf-8")
        .split('\0')
        .filter(|s| !s.is_empty())
        .collect();
    assert!(!files.is_empty(), "git ls-files returned nothing");

    let mut audited = 0usize;
    let mut unmarked = Vec::new();
    let mut retired = Vec::new();
    for rel in &files {
        if !rel.ends_with(".rs") {
            continue;
        }
        audited += 1;
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            eprintln!("cannot read {rel}; skipping it in the SPDX audit");
            continue;
        };
        if !ALLOWED.contains(&text.lines().next().unwrap_or("")) {
            unmarked.push(rel.to_string());
        }
        if text.contains(RETIRED) {
            retired.push(rel.to_string());
        }
    }

    assert!(
        audited > 0,
        "the SPDX audit matched no Rust file at all; the file list is stale"
    );
    assert!(
        unmarked.is_empty(),
        "these files do not start with one of the allowed SPDX expressions \
         ({:?}), so the claim COPYING makes about them is false:\n{}",
        ALLOWED,
        unmarked.join("\n")
    );
    assert!(
        retired.is_empty(),
        "these files still name a licence this repository no longer offers, \
         which is what COPYING says it does:\n{}",
        retired.join("\n")
    );
}

/// Ensures only `tests/common/mod.rs` allocates scratch directories under `tests/`.
#[test]
fn one_file_owns_the_name_of_a_temporary_directory() {
    const OWNER: &str = "tests/common/mod.rs";
    const NEEDLE: &str = concat!("temp_", "dir()");

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Ok(listed) = Command::new("git")
        .args(["ls-files", "-z", "--", "tests/"])
        .current_dir(root)
        .output()
    else {
        eprintln!("git unavailable; skipping the temporary-directory audit");
        return;
    };
    if !listed.status.success() {
        eprintln!("not a git work tree; skipping the temporary-directory audit");
        return;
    };

    let files: Vec<&str> = std::str::from_utf8(&listed.stdout)
        .expect("git ls-files emits utf-8")
        .split('\0')
        .filter(|s| s.ends_with(".rs"))
        .collect();
    assert!(!files.is_empty(), "git ls-files returned nothing");

    let mut offenders = Vec::new();
    for rel in files {
        if rel == OWNER {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            eprintln!("cannot read {rel}; skipping it in the audit");
            continue;
        };
        if text.contains(NEEDLE) {
            offenders.push(rel.to_string());
        }
    }
    assert!(
        offenders.is_empty(),
        "these files build a temporary directory of their own, and {OWNER} \
         owns that name: a second copy of the rule is a copy that drifts, \
         and the copy that drifts is the copy that breaks:\n{}",
        offenders.join("\n")
    );
}

fn deflated_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(b: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in b {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let nlen = name.len() as u16;
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(data).unwrap();
        let packed = enc.finish().unwrap();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&8u16.to_le_bytes()); // method: deflate
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra length
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&packed);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&8u16.to_le_bytes()); // method
        central.extend_from_slice(&0u16.to_le_bytes()); // time
        central.extend_from_slice(&0u16.to_le_bytes()); // date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&nlen.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra length
        central.extend_from_slice(&0u16.to_le_bytes()); // comment length
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // this disk
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with the directory
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length
    out
}

/// rgx on one named file, and nothing else.
fn run_file(path: &Path, args: &[&str]) -> (i32, String) {
    let out = rgx()
        .args(args)
        .arg(path)
        .output()
        .expect("failed to spawn rgx");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn a_docx_capped_by_dash_m_says_it_was_truncated() {
    let dir = fixture_dir();
    let body = br#"<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>the summary line</w:t></w:r></w:p></w:body></w:document>"#;
    let header = format!(
        "<?xml version=\"1.0\"?><w:hdr><w:p>{}BULKHEADER{}</w:p></w:hdr>",
        "filler words here ".repeat(30_000),
        "tail "
    );
    let docx = dir.join("report.docx");
    std::fs::write(
        &docx,
        deflated_zip(&[
            ("word/document.xml", body),
            ("word/header1.xml", header.as_bytes()),
        ]),
    )
    .unwrap();
    assert!(
        std::fs::metadata(&docx).unwrap().len() < 50_000,
        "the fixture has to fit under -M 50K, or the walker skips it first"
    );

    // The part that fits is still searched.
    let (code, stdout) = run_file(&docx, &["-M", "50K", "summary line"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("the summary line"), "stdout:\n{stdout}");

    // The part that does not fit is capped, and the cap is searchable:
    // `rgx: archive truncated`, the same note every other container emits.
    let (code, stdout) = run_file(&docx, &["-M", "50K", "archive truncated"]);
    assert_eq!(code, 0, "a cap with no note is a silent one:\n{stdout}");
    assert!(
        stdout.contains("rgx: archive truncated"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("member byte budget"), "stdout:\n{stdout}");

    // And the capped part really is gone, not merely labelled.
    let (code, stdout) = run_file(&docx, &["-M", "50K", "BULKHEADER"]);
    assert_eq!(code, 1, "the header expanded past the cap:\n{stdout}");

    // Without `-M` the whole document is searchable and nothing is claimed.
    let (code, stdout) = run_file(&docx, &["BULKHEADER"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    let (code, stdout) = run_file(&docx, &["archive truncated"]);
    assert_eq!(code, 1, "a note on an uncapped document:\n{stdout}");

    std::fs::remove_dir_all(&dir).ok();
}

/// `-M` acts as `--max-filesize` in rgx (intentional departure from ripgrep's `-M` / `--max-columns`).
#[test]
fn dash_capital_m_is_max_filesize_and_stays_that_way() {
    let dir = fixture_dir();
    let big = dir.join("big.txt");
    std::fs::write(&big, "needle\n".repeat(500)).unwrap();
    assert!(
        std::fs::metadata(&big).unwrap().len() > 1024,
        "fixture must exceed 1K"
    );

    let out = |args: &[&str]| {
        let o = rgx().args(args).arg(&dir).output().unwrap();
        // Sorted: the walk is parallel and promises no order, so two runs of
        // the same flag list are not the same string unless sorted.
        let mut lines: Vec<String> = String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(str::to_string)
            .collect();
        lines.sort();
        lines.join("\n")
    };

    // `-M` is the file-size cap: a file over it is not searched at all.
    let c = out(&["-M", "1K", "-c", NEEDLE]);
    assert!(!c.contains("big.txt"), "-M did not cap the file size:\n{c}");
    let l = out(&["-M", "1K", "-l", NEEDLE]);
    assert!(!l.contains("big.txt"), "-M did not cap the file size:\n{l}");

    // The short and long spellings are one flag.
    assert_eq!(out(&["--max-filesize", "1K", "-l", NEEDLE]), l);

    // Without the cap it is searched like any other file.
    let all = out(&["-l", NEEDLE]);
    assert!(all.contains("big.txt"), "{all}");

    // And `--help` pairs the letter with the name it means here.
    let help = rgx().arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&help.stdout).to_string();
    assert!(help.contains("-M, --max-filesize"), "{help}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn max_filesize_caps_the_walk_and_not_a_named_path() {
    let dir = fixture_dir();
    let big = dir.join("big.txt");
    std::fs::write(&big, "needle\n".repeat(500)).unwrap();
    assert!(
        std::fs::metadata(&big).unwrap().len() > 1024,
        "fixture must exceed 1K"
    );

    // named on the command line: searched whatever its size
    let out = rgx()
        .args(["-M", "1K", "-l", NEEDLE])
        .arg(&big)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.contains("big.txt"),
        "a named path is searched:\n{stdout}"
    );
    assert_eq!(out.status.code(), Some(0), "{stdout}");

    // discovered by the walk: skipped
    let out = rgx()
        .args(["-M", "1K", "-l", NEEDLE])
        .arg(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        !stdout.contains("big.txt"),
        "the walk honours the cap:\n{stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn dash_j_sets_the_thread_count_and_the_answer_does_not_depend_on_it() {
    let dir = fixture_dir();
    let plain = dir.join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    for i in 0..12 {
        std::fs::write(plain.join(format!("f{i}.txt")), "needle here\n").unwrap();
        std::fs::write(plain.join(format!("g{i}.txt")), "nothing here\n").unwrap();
    }
    let norm = |s: &str| -> Vec<String> {
        let mut v: Vec<String> = s
            .replace(char::from(b'\\'), "/")
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        v.sort();
        v
    };
    let out = |args: &[&str]| {
        let o = rgx().args(args).arg(&plain).output().unwrap();
        assert_eq!(
            o.status.code(),
            Some(0),
            "rgx {args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        norm(&String::from_utf8_lossy(&o.stdout))
    };

    let base = out(&["-c", NEEDLE]);
    assert!(!base.is_empty(), "the fixture must match something");

    for n in ["0", "1", "2", "8"] {
        assert_eq!(
            out(&["-j", n, "-c", NEEDLE]),
            base,
            "-j {n} changed the answer"
        );
        assert_eq!(
            out(&["--threads", n, "-c", NEEDLE]),
            base,
            "--threads {n} changed the answer"
        );
    }
    assert_eq!(out(&["-j", "2", "-c", NEEDLE]), base);

    // bundled short flag, the grammar ripgrep inherits from clap
    assert_eq!(out(&["-j2", "-c", NEEDLE]), base, "-j2 changed the answer");

    // a non-number is an error, not a silent fallback to the default
    let bad = rgx().args(["-j", "banana", "-c", NEEDLE]).output().unwrap();
    assert_ne!(
        bad.status.code(),
        Some(0),
        "a non-numeric -j must be rejected: {}",
        String::from_utf8_lossy(&bad.stdout)
    );

    // and it is in --help, which the completions test reads
    let help = rgx().arg("--help").output().unwrap();
    assert!(
        String::from_utf8_lossy(&help.stdout).contains("--threads"),
        "--help does not list --threads"
    );
}

#[test]
fn pack_store_cli_and_auto_detector() {
    let dir = common::scratch("tv-cli-test");
    std::fs::write(dir.join("a.rs"), "pub fn alpha() { let needle = 1; }\n").unwrap();
    std::fs::write(dir.join("b.rs"), "pub fn beta() { let needle = 2; }\n").unwrap();
    std::fs::write(dir.join("c.rs"), "pub fn gamma() { let other = 3; }\n").unwrap();

    let store_dir = dir.join("store");

    // 1. Unindexed directory without store: auto detector selects rgx
    let out_unindexed = rgx()
        .args(["needle", "--explain-engine", "-c"])
        .arg(&dir)
        .output()
        .expect("spawn rgx");
    let stderr_unindexed = String::from_utf8_lossy(&out_unindexed.stderr);
    assert!(
        stderr_unindexed.contains("selected engine: rgx"),
        "expected rgx direct engine on unindexed directory: {stderr_unindexed}"
    );

    // 2. Build pack store
    let out_build = rgx()
        .args(["--tv-build"])
        .arg(&dir)
        .args(["--tv-store"])
        .arg(&store_dir)
        .output()
        .expect("spawn rgx --tv-build");
    assert_eq!(out_build.status.code(), Some(0), "tv-build failed");
    assert!(
        store_dir.join("manifest.tvm").is_file(),
        "manifest.tvm missing"
    );

    // 3. Query with explicit --tv-store: auto detector selects tv
    let out_tv = rgx()
        .args(["needle", "--tv-store"])
        .arg(&store_dir)
        .args(["--explain-engine", "-c"])
        .output()
        .expect("spawn rgx --tv-store");
    assert_eq!(out_tv.status.code(), Some(0));
    let stderr_tv = String::from_utf8_lossy(&out_tv.stderr);
    let stdout_tv = String::from_utf8_lossy(&out_tv.stdout);
    assert!(
        stderr_tv.contains("selected engine: tesla-venturi"),
        "expected tesla-venturi engine with --tv-store: {stderr_tv}"
    );
    assert_eq!(
        stdout_tv.lines().count(),
        2,
        "expected 2 matching files in tv store: {stdout_tv}"
    );

    // 4. Single file target: auto detector selects rgx (sub-millisecond direct latency)
    let single_file = dir.join("a.rs");
    let out_single = rgx()
        .args(["needle", "--explain-engine", "-c"])
        .arg(&single_file)
        .output()
        .expect("spawn rgx single file");
    let stderr_single = String::from_utf8_lossy(&out_single.stderr);
    assert!(
        stderr_single.contains("selected engine: rgx"),
        "expected rgx engine on single file: {stderr_single}"
    );
    assert!(
        stderr_single.contains("single regular file"),
        "expected single regular file rationale: {stderr_single}"
    );

    // 5. Explicit --engine tv override (no pack store present -> still resolves tv but cannot read)
    let out_tv = rgx()
        .args(["needle", "--engine", "tv", "--explain-engine", "-c"])
        .arg(&dir)
        .output()
        .expect("spawn rgx --engine tv");
    let stderr_tv = String::from_utf8_lossy(&out_tv.stderr);
    assert!(
        stderr_tv.contains("selected engine: tesla-venturi") || stderr_tv.is_empty(),
        "expected tesla-venturi engine override: {stderr_tv}"
    );

    // 6. Line output parity between direct and TV pack store
    let lines_direct = rgx()
        .args(["needle", "-n"])
        .arg(&dir)
        .output()
        .expect("spawn rgx direct -n");
    let lines_tv = rgx()
        .args(["needle", "-n", "--tv-store"])
        .arg(&store_dir)
        .output()
        .expect("spawn rgx tv -n");

    let stdout_direct = String::from_utf8_lossy(&lines_direct.stdout);
    let stdout_tv_lines = String::from_utf8_lossy(&lines_tv.stdout);
    assert_eq!(
        stdout_direct.lines().count(),
        stdout_tv_lines.lines().count(),
        "line count mismatch between direct and tv"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Default policy searches raw markup bytes so lines inside `<script>`, comments, and TeX macros match like ripgrep.
#[test]
fn a_markup_file_is_still_counted_the_way_ripgrep_counts_it() {
    if let Some(v) = std::env::var_os("RGX_ADAPTER_VIEW") {
        eprintln!(
            "skipped: RGX_ADAPTER_VIEW={} selects a non-default policy",
            v.to_string_lossy()
        );
        return;
    }
    let dir = common::scratch("render-fallback");

    let fixtures: &[(&str, &str, &str, &str, &str)] = &[
        (
            "tarpaulin-report.html",
            concat!(
                "<!DOCTYPE html>\n<html><head><title>Tarpaulin Report</title>\n",
                "<style>.c{color:#333}</style></head><body>\n",
                "<h1>Coverage</h1>\n",
                "<script>\n",
                "pub fn line_one() {}\n",
                "pub fn line_two() {}\n",
                "</script>\n",
                "<p>visible error line</p>\n",
            ),
            "pub fn",
            "2",
            "pub fn line_one() {}",
        ),
        (
            "notes.md",
            concat!(
                "# Notes\n\n",
                "<!-- a comment mentioning the needle -->\n\n",
                "See [the spec](https://example.invalid/needle).\n\n",
                "visible error line\n",
            ),
            "needle",
            "2",
            "comment mentioning the needle",
        ),
        (
            "paper.tex",
            concat!(
                "\\documentclass{article}\n",
                "\\begin{document}\n",
                "\\section{Intro}\n",
                "\\newcommand{\\needlename}{x}\n",
                "visible error line\n",
                "\\end{document}\n",
            ),
            "\\needlename",
            "1",
            "\\newcommand{\\needlename}",
        ),
        (
            "memo.rtf",
            concat!(
                "{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}\n",
                "\\pard visible error line\\par\n",
                "{\\*\\fldinst {\\field{\\*\\fldinst needle}}}\n",
                "}\n",
            ),
            "needle",
            "1",
            "\\field{\\*\\fldinst needle}",
        ),
    ];

    for (name, body, ..) in fixtures {
        std::fs::write(dir.join(name), body).unwrap();
    }

    for (name, _body, needle, want_lines, want_text) in fixtures {
        let file = dir.join(name);
        let count = |extra: &[&str]| -> String {
            let out = rgx()
                .args(["-F", "-c"])
                .args(extra)
                .arg(needle)
                .arg(&file)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        assert_eq!(
            count(&[]),
            *want_lines,
            "{name}: the markup-only lines must count"
        );
        assert_eq!(
            count(&["-a"]),
            *want_lines,
            "{name}: -a must agree with the default"
        );

        let out = rgx().args(["-F"]).arg(needle).arg(&file).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(want_text),
            "{name}: the line ripgrep prints is missing from rgx:\n{stdout}"
        );
        let out = rgx().arg("visible error line").arg(&file).output().unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("visible error line"),
            "{name}: the rendered text must still be searchable"
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_rendering_is_a_policy_and_both_policies_still_reach_it() {
    let dir = common::scratch("render-policy");
    let file = dir.join("tarpaulin-report.html");
    std::fs::write(
        &file,
        "<html><body>\n<p>visible error line</p>\n<script>\nneedle in a script\n</script>\n</body></html>\n",
    )
    .unwrap();

    let adapter_of = |view: Option<&str>| -> String {
        let mut cmd = rgx();
        cmd.args(["--json", "error"]);
        match view {
            Some(v) => cmd.env("RGX_ADAPTER_VIEW", v),
            None => cmd.env_remove("RGX_ADAPTER_VIEW"),
        };
        let out = cmd.arg(&file).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let default_json = adapter_of(None);
    assert!(
        default_json.contains("visible error line"),
        "the default view is the file's own bytes:\n{default_json}"
    );
    assert!(
        !default_json.contains("\"adapter\""),
        "the default view is the file's own bytes:\n{default_json}"
    );
    assert!(!default_json.contains("needle in a script"));

    // `render`: the adapter takes it, the script body is gone again.
    let render_json = adapter_of(Some("render"));
    assert!(
        render_json.contains("\"adapter\":\"markup\""),
        "the rendering is still reachable:\n{render_json}"
    );
    assert!(
        !render_json.contains("needle in a script"),
        "and the rendering still drops what it dropped"
    );

    // `both`: two units, so `-c` prints the path twice.
    let out = rgx()
        .args(["-c", "error"])
        .env("RGX_ADAPTER_VIEW", "both")
        .arg(&file)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().count(),
        2,
        "the union reports the source and the rendering:\n{stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// When an adapter declines a file, raw bytes remain searchable without emitting `[rgx: adapter]` notes.
#[test]
fn a_file_no_adapter_could_read_is_still_searchable() {
    let dir = common::scratch("err-fallback");

    std::fs::write(
        dir.join("fake.docx"),
        b"not a zip at all, just bytes\nand the needle is right here\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("plain.tex"),
        b"%%% The encoding table, v.Sep.1997\n\
          %%% input: CP1250, internal TeX: Cork\n\
          \n\
          \\input encmacro  \\input t1macro\n\
          \n\
          % a comment holding the needle\n",
    )
    .unwrap();

    let count = |file: &str, pat: &str, view: Option<&str>| -> String {
        let mut cmd = rgx();
        cmd.args(["-F", "-c"]).arg(pat).arg(dir.join(file));
        match view {
            Some(v) => cmd.env("RGX_ADAPTER_VIEW", v),
            None => cmd.env_remove("RGX_ADAPTER_VIEW"),
        };
        let out = cmd.output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    assert_eq!(count("fake.docx", "needle", None), "1", "a declined .docx");
    assert_eq!(
        count("fake.docx", "needle", Some("render")),
        "1",
        "a declined .docx"
    );
    assert_eq!(
        count("fake.docx", "[rgx: adapter", None),
        "",
        "a decline must not leave a note behind"
    );

    assert_eq!(count("plain.tex", "needle", None), "1", "a declined .tex");
    assert_eq!(
        count("plain.tex", "needle", Some("render")),
        "1",
        "a declined .tex, with the adapter in the chain"
    );
    assert_eq!(
        count("plain.tex", "[rgx: adapter", Some("render")),
        "",
        "a decline must not leave a note behind under the adapter policy"
    );

    let out = rgx()
        .arg("needle")
        .arg(dir.join("fake.docx"))
        .env_remove("RGX_ADAPTER_VIEW")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("and the needle is right here"),
        "the line ripgrep prints is missing:\n{stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_file_whose_name_promises_a_compression_it_does_not_have_is_still_searchable() {
    let dir = common::scratch("fake-gz");

    std::fs::write(
        dir.join("fake.gz"),
        b"not a gzip stream, just bytes\nthe needle is right here\n",
    )
    .unwrap();

    let count = |pat: &str| -> String {
        let out = rgx()
            .args(["-F", "-c"])
            .arg(pat)
            .arg(dir.join("fake.gz"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    assert_eq!(
        count("needle"),
        "1",
        "the file's own bytes must survive the decoder finding nothing"
    );
    assert_eq!(
        count("[rgx: adapter"),
        "",
        "a decline must not leave a note behind"
    );

    let out = rgx()
        .args(["-F"])
        .arg("needle")
        .arg(dir.join("fake.gz"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("the needle is right here"),
        "the line ripgrep prints is missing:\n{stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// Declined adapters stay silent while failing adapters emit a searchable `[rgx: adapter]` note alongside raw bytes.
#[test]
fn a_decline_leaves_no_note_and_a_failure_leaves_one() {
    let dir = common::scratch("decline-vs-failure");

    std::fs::write(dir.join("app.ts"), b"export const needle = 1;\n").unwrap();
    std::fs::write(
        dir.join("broken.der"),
        [0x30u8, 0x82, 0xFF, 0xFF, 0x41, 0x42],
    )
    .unwrap();

    let count = |file: &str, pat: &str| -> String {
        let out = rgx()
            .args(["-F", "-c"])
            .arg(pat)
            .arg(dir.join(file))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    assert_eq!(
        count("app.ts", "needle"),
        "1",
        "a declined file is searchable"
    );
    assert_eq!(
        count("app.ts", "[rgx: adapter"),
        "",
        "a decline must not leave a note behind"
    );
    assert_eq!(
        count("app.ts", "not an MPEG"),
        "",
        "the reason for a decline is not in the corpus either"
    );

    assert_eq!(
        count("broken.der", "[rgx: adapter"),
        "1",
        "a failure must leave a note behind"
    );
    assert_eq!(
        count("broken.der", "AB"),
        "1",
        "the file's own bytes must survive a failing adapter"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_real_gzip_is_still_read_through_its_decoded_member() {
    let dir = common::scratch("real-gz");

    let gz = rgx_core::compress::GzipWriter::new().encode(b"the needle survives the round trip\n");
    assert!(
        rgx_core::compress::gzip::GzipReader::is_gzip(&gz),
        "the fixture must really be gzip, or this test proves nothing"
    );
    std::fs::write(dir.join("real.gz"), &gz).unwrap();

    let out = rgx()
        .args(["-F", "--json"])
        .arg("needle")
        .arg(dir.join("real.gz"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("the needle survives the round trip"),
        "the decoded payload must be searched:\n{stdout}"
    );
    assert!(
        stdout.contains("real.gz!real"),
        "the member must be named by stripping the suffix:\n{stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// Pack-store queries run the full adapter pipeline and match direct search line-for-line.
#[test]
fn a_pack_store_answers_what_the_direct_path_answers() {
    let dir = common::scratch("tv-adapter-equivalence");
    let inner = dir.join("inner");
    std::fs::create_dir_all(&inner).unwrap();

    std::fs::write(
        dir.join("a.txt"),
        b"needle in a plain file
",
    )
    .unwrap();
    std::fs::write(
        inner.join("b.txt"),
        b"needle in a plain file
",
    )
    .unwrap();

    let gz = {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(
            b"needle only inside the compressed member
",
        )
        .unwrap();
        enc.finish().unwrap()
    };
    std::fs::write(inner.join("b.txt.gz"), &gz).unwrap();

    let count = |extra: &[&str]| -> String {
        let out = rgx()
            .args(["-F", "-c"])
            .args(extra)
            .arg("needle")
            .arg(&dir)
            .env_remove("RGX_ADAPTER_VIEW")
            .output()
            .expect("spawn rgx");
        let mut v: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect();
        v.sort();
        v.join("\n")
    };
    let lines = |extra: &[&str]| -> Vec<String> {
        let out = rgx()
            .args(["-F", "-n"])
            .args(extra)
            .arg("needle")
            .arg(&dir)
            .env_remove("RGX_ADAPTER_VIEW")
            .output()
            .expect("spawn rgx");
        let mut v: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect();
        v.sort();
        v
    };

    let before_count = count(&[]);
    assert!(
        before_count != "0" && !before_count.is_empty(),
        "the fixture must be findable before any store exists, got {before_count:?}"
    );
    let before_lines = lines(&[]);
    assert!(
        before_lines.iter().any(|l| l.contains("b.txt.gz!b.txt")),
        "the fixture's gz member must be reported by the direct path:
{before_lines:#?}"
    );

    let build = rgx()
        .arg("--tv-build")
        .arg(&dir)
        .output()
        .expect("spawn rgx");
    assert!(
        build.status.success(),
        "--tv-build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert!(
        dir.join(".rgx-tv").is_dir(),
        "--tv-build did not leave a store where the detector looks for one"
    );

    assert_eq!(
        count(&[]),
        before_count,
        "building a pack store changed the count of the same query"
    );
    assert_eq!(
        lines(&[]),
        before_lines,
        "building a pack store changed the lines of the same query"
    );
    assert_eq!(
        count(&["--tv"]),
        before_count,
        "an explicit --tv must answer what the direct path answers, now that          the pack searcher runs the adapters"
    );
    assert_eq!(
        lines(&["--tv"]),
        before_lines,
        "an explicit --tv must print the same lines, member paths included"
    );

    // The detector promotes rather than declines, and says so.
    let explained = rgx()
        .args(["-F", "-c", "--explain-engine"])
        .arg("needle")
        .arg(&dir)
        .output()
        .expect("spawn rgx");
    let stderr = String::from_utf8_lossy(&explained.stderr);
    assert!(
        stderr.contains("selected engine: tesla-venturi"),
        "--explain-engine must say the pack engine ran:
{stderr}"
    );
    assert!(
        !stderr.contains("does not run adapters"),
        "the pack searcher runs adapters now; the old warning is a lie:
{stderr}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// N-gram signature pruning never drops matching files across alternations, quantifiers, case folding, `-v`, adapters, or UTF-16 BOMs.
#[test]
fn the_n_gram_filter_never_prunes_a_file_the_query_prints() {
    let dir = common::scratch("tv-ngram-soundness");
    std::fs::create_dir_all(dir.join("inner")).unwrap();

    std::fs::write(dir.join("alt.txt"), b"xx efgh yy\n").unwrap();
    std::fs::write(dir.join("alt2.txt"), b"xx abcd yy\n").unwrap();
    std::fs::write(dir.join("quant.txt"), b"zz abcefgh yy\n").unwrap();
    std::fs::write(dir.join("upper.txt"), b"xx NEEDLE yy\n").unwrap();
    std::fs::write(dir.join("nolit.txt"), b"just ordinary words\n").unwrap();
    std::fs::write(dir.join("plain.txt"), b"xx needle yy\n").unwrap();

    let gz = {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(b"needle only inside the compressed member\n")
            .unwrap();
        enc.finish().unwrap()
    };
    std::fs::write(dir.join("inner/b.txt.gz"), &gz).unwrap();
    let gz_miss = {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(b"nothing to find in this member\n").unwrap();
        enc.finish().unwrap()
    };
    std::fs::write(dir.join("inner/c.txt.gz"), &gz_miss).unwrap();

    let mut utf16 = vec![0xff, 0xfe];
    for b in b"xx needle yy\n" {
        utf16.push(*b);
        utf16.push(0x00);
    }
    std::fs::write(dir.join("utf16.txt"), &utf16).unwrap();

    let run = |args: &[&str], pat: &str| -> String {
        let out = rgx()
            .args(args)
            .arg(pat)
            .arg(&dir)
            .env_remove("RGX_ADAPTER_VIEW")
            .output()
            .expect("spawn rgx");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    let queries: &[(&[&str], &str)] = &[
        (&["-n", "--sort", "path"], "abcd|efgh"),
        (&["-n", "--sort", "path"], "abcd?efgh"),
        (&["-n", "--sort", "path"], "(?i)needle"),
        (&["-i", "-n", "--sort", "path"], "needle"),
        (&["-v", "-n", "--sort", "path"], "needle"),
        (&["--files-without-match", "--sort", "path"], "needle"),
        (&["-n", "--sort", "path"], "needle"),
    ];
    let mut before = Vec::new();
    for (args, pat) in queries {
        let out = run(args, pat);
        assert!(
            !out.is_empty(),
            "query {pat:?} {args:?} must find something on the direct path, got nothing"
        );
        before.push(out);
    }
    // The alternation must be one branch per file, or the trap is nothing.
    assert!(
        before[0].contains("alt.txt") && before[0].contains("alt2.txt"),
        "each alternation branch must be found in its own file:\n{}",
        before[0]
    );

    let build = rgx()
        .arg("--tv-build")
        .arg(&dir)
        .output()
        .expect("spawn rgx");
    assert!(
        build.status.success(),
        "--tv-build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    for (i, (args, pat)) in queries.iter().enumerate() {
        let mut tv_args = vec!["--tv"];
        tv_args.extend_from_slice(args);
        assert_eq!(
            run(&tv_args, pat),
            before[i],
            "--tv answered a different thing for {pat:?} {args:?}"
        );
        assert_eq!(
            run(args, pat),
            before[i],
            "the detected engine answered a different thing for {pat:?} {args:?}"
        );
    }

    let out = rgx()
        .args(["-F", "-c", "--tv"])
        .arg("needle")
        .arg(&dir)
        .env_remove("RGX_ADAPTER_VIEW")
        .env("RGX_NGRAM_STATS", "1")
        .output()
        .expect("spawn rgx");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let pruned = stderr
        .split("pruned ")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(0);
    assert!(
        pruned >= 1,
        "the filter pruned nothing on a corpus built to be prunable; \
         the wiring is inert:\n{stderr}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// Explicit `-E` encoding decodes named files, walked files, stdin, and pack-store slices consistently.
#[test]
fn a_declared_encoding_decodes_every_input_surface() {
    let dir = common::scratch("forced-encoding");

    let text = "xx needle yy\n";
    let mut le = Vec::new();
    for c in text.chars() {
        let b = (c as u32).to_le_bytes();
        le.push(b[0]);
        le.push(b[1]);
    }
    std::fs::write(dir.join("u16le.txt"), &le).unwrap();
    let mut be = Vec::new();
    for c in text.chars() {
        let b = (c as u32).to_be_bytes();
        be.push(b[2]);
        be.push(b[3]);
    }
    std::fs::write(dir.join("u16be.txt"), &be).unwrap();
    std::fs::write(dir.join("plain.txt"), text).unwrap();

    let run = |args: &[&str]| -> (String, i32) {
        let out = rgx()
            .arg("needle")
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("spawn rgx");
        (
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            out.status.code().unwrap_or(-1),
        )
    };

    let (out, code) = run(&["-c", &dir.join("u16le.txt").to_string_lossy()]);
    assert_eq!(code, 1, "without -E the UTF-16 file must not match: {out}");

    for (enc, name) in [("utf-16le", "u16le.txt"), ("utf-16be", "u16be.txt")] {
        let f = dir.join(name).to_string_lossy().to_string();
        let (out, code) = run(&["-E", enc, &f]);
        assert_eq!(code, 0, "-E {enc} on {name} must match: {out}");
        assert!(
            out.contains("xx needle yy"),
            "-E {enc} on {name} must print the decoded line: {out}"
        );
    }

    let (out, code) = run(&["-E", "utf-16le", "-c", &dir.to_string_lossy()]);
    assert_eq!(code, 0, "the walk must find the decoded file: {out}");
    assert!(
        out.contains("u16le.txt:1"),
        "the walked UTF-16LE file must be counted: {out}"
    );
    assert!(
        !out.contains("plain.txt"),
        "-E utf-16le decodes every file; plain.txt's ASCII is not UTF-16: {out}"
    );

    let mut child = rgx()
        .args(["-E", "utf-16le", "needle"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn rgx");
    {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(&le).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "stdin must decode too");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("xx needle yy"),
        "stdin must print the decoded line: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    let build = rgx()
        .arg("--tv-build")
        .arg(&dir)
        .output()
        .expect("spawn rgx");
    assert!(
        build.status.success(),
        "--tv-build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let dir_s = dir.to_string_lossy().to_string();
    for extra in [
        &["-E", "utf-16le", "-n", "--sort", "path"][..],
        &["-n", "--sort", "path"][..],
    ] {
        let mut direct_args = extra.to_vec();
        direct_args.push(&dir_s);
        let d = run(&direct_args);
        let mut tv_args = vec!["--tv"];
        tv_args.extend_from_slice(extra);
        tv_args.push(&dir_s);
        let t = run(&tv_args);
        assert_eq!(
            t, d,
            "--tv answered a different thing than the direct path for {extra:?}"
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

/// Modified files in a `.rgx-tv` store are served from disk via the dirty-file overlay until `--tv-build` refreshes the store.
#[test]
fn a_store_the_filesystem_has_moved_is_answered_through_the_overlay() {
    let dir = common::scratch("stale-store");
    std::fs::write(dir.join("a.txt"), b"hello world\n").unwrap();
    std::fs::write(dir.join("b.txt"), b"second file\n").unwrap();

    let build = rgx()
        .arg("--tv-build")
        .arg(&dir)
        .output()
        .expect("spawn rgx");
    assert!(
        build.status.success(),
        "--tv-build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    // A clean store still promotes.
    let explain = rgx()
        .arg("--explain-engine")
        .arg("hello")
        .arg(&dir)
        .output()
        .expect("spawn rgx");
    let explain = String::from_utf8_lossy(&explain.stderr).to_string();
    assert!(
        explain.contains("selected engine: tesla-venturi")
            && explain.contains("fresh against the filesystem"),
        "a clean store must promote and say it is fresh:\n{explain}"
    );

    // Mutate: change one file's content and length.
    std::fs::write(dir.join("a.txt"), b"hello changed world of stale bytes\n").unwrap();

    let run = |args: &[&str]| -> (String, String, i32) {
        let out = rgx()
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("spawn rgx");
        (
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
            out.status.code().unwrap_or(-1),
        )
    };

    // The core property: the automatic answer is the direct answer.
    let (auto_out, auto_err, auto_code) = run(&["-c", "changed", &dir.to_string_lossy()]);
    let (direct_out, _, direct_code) =
        run(&["--engine", "rgx", "-c", "changed", &dir.to_string_lossy()]);
    assert_eq!(
        auto_code, direct_code,
        "the automatic answer must have the direct answer's status:\n{auto_err}"
    );
    assert_eq!(
        auto_out, direct_out,
        "the automatic answer must be the direct answer after a mutation:\n{auto_err}"
    );
    assert!(
        auto_out.contains("a.txt:1"),
        "the mutated file's match must be found:\n{auto_out}"
    );

    // And the overlay is named, not silent.
    let (_, explain_err, _) = run(&["--explain-engine", "-c", "changed", &dir.to_string_lossy()]);
    assert!(
        explain_err.contains("changed since it was built")
            && explain_err.contains("selected engine: tesla-venturi")
            && explain_err.contains("dirty-file overlay"),
        "--explain-engine must name the staleness and the overlay:\n{explain_err}"
    );

    // Explicit --tv is the user's trade: honoured, warned aloud, and no
    // longer a snapshot -- the overlay answers the changed file from disk.
    let (tv_out, tv_err, tv_code) = run(&["--tv", "-c", "changed", &dir.to_string_lossy()]);
    assert_eq!(
        tv_code, 0,
        "the overlay must find the mutated file's match under --tv too: {tv_out}"
    );
    assert_eq!(
        tv_out, direct_out,
        "explicit --tv must answer what the direct path answers after a mutation:\n{tv_err}"
    );
    assert!(
        tv_err.contains("changed since this store was built"),
        "explicit --tv must warn about the drift:\n{tv_err}"
    );

    // --tv-build repairs, and the automatic path promotes again.
    let rebuild = rgx()
        .arg("--tv-build")
        .arg(&dir)
        .output()
        .expect("spawn rgx");
    assert!(rebuild.status.success());
    let (fixed_out, _, fixed_code) = run(&["-c", "changed", &dir.to_string_lossy()]);
    assert_eq!(
        (fixed_out.as_str(), fixed_code),
        (direct_out.as_str(), direct_code),
        "after a refresh the automatic answer is the direct answer again"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_incremental_update_keeps_the_pack_store_in_sync() {
    let dir = common::scratch("tv-incremental");

    std::fs::write(dir.join("a.txt"), "first a needle\n").unwrap();
    std::fs::write(dir.join("b.txt"), "b without the word\n").unwrap();
    std::fs::write(dir.join("c.txt"), "c without the word\n").unwrap();

    let build = rgx()
        .args(["--tv-build"])
        .arg(&dir)
        .output()
        .expect("spawn rgx --tv-build");
    assert!(
        build.status.success(),
        "--tv-build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let count_at = |extra: &[&str]| -> usize {
        let out = rgx()
            .args(["-F", "-n"])
            .args(extra)
            .arg(NEEDLE)
            .arg(&dir)
            .output()
            .expect("spawn rgx");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.is_empty())
            .count()
    };
    assert_eq!(count_at(&["--tv"]), 1, "first build: a.txt only");

    std::fs::write(dir.join("d.txt"), "needle in d\n").unwrap();
    std::fs::write(
        dir.join("a.txt"),
        "first a needle\nrewritten with the needle\n",
    )
    .unwrap();
    std::fs::remove_file(dir.join("b.txt")).unwrap();

    let update = rgx()
        .args(["--tv-build"])
        .arg(&dir)
        .output()
        .expect("spawn rgx --tv-build (update)");
    assert!(
        update.status.success(),
        "--tv-build update failed: {}",
        String::from_utf8_lossy(&update.stderr)
    );

    assert_eq!(
        count_at(&["--tv"]),
        3,
        "after update: a.txt (modified, 2 hits) + d.txt (new)"
    );

    assert_eq!(count_at(&[]), 3);

    let explained = rgx()
        .args(["--explain-engine", "-F", "-c"])
        .arg(NEEDLE)
        .arg(&dir)
        .output()
        .expect("spawn rgx --explain-engine");
    let stderr = String::from_utf8_lossy(&explained.stderr);
    assert!(
        stderr.contains("selected engine: tesla-venturi"),
        "the detector should pick the pack engine after an update, got: {stderr}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn type_filter_includes_only_named_types() {
    let dir = common::scratch("type-test");
    std::fs::write(dir.join("a.rs"), "fn main() { let needle = 1; }\n").unwrap();
    std::fs::write(dir.join("b.py"), "def main():\n    needle = 1\n").unwrap();
    std::fs::write(
        dir.join("c.go"),
        "package main\nfunc main() { needle := 1 }\n",
    )
    .unwrap();
    std::fs::write(dir.join("d.js"), "console.log('needle')\n").unwrap();

    // 1. -t rust restricts to .rs only
    let out_rust = rgx()
        .args(["needle", "-t", "rust", "--files"])
        .arg(&dir)
        .output()
        .expect("spawn rgx -t rust --files");
    let stdout = String::from_utf8_lossy(&out_rust.stdout);
    assert!(stdout.contains("a.rs"), "rust filter missed a.rs: {stdout}");
    assert!(
        !stdout.contains("b.py"),
        "rust filter leaked b.py: {stdout}"
    );
    assert!(
        !stdout.contains("c.go"),
        "rust filter leaked c.go: {stdout}"
    );
    assert!(
        !stdout.contains("d.js"),
        "rust filter leaked d.js: {stdout}"
    );

    // 2. -t rust -t python accepts both, drops the others
    let out_two = rgx()
        .args(["needle", "-t", "rust", "-t", "python", "--files"])
        .arg(&dir)
        .output()
        .expect("spawn rgx -t rust -t python --files");
    let stdout = String::from_utf8_lossy(&out_two.stdout);
    assert!(stdout.contains("a.rs"));
    assert!(stdout.contains("b.py"));
    assert!(!stdout.contains("c.go"));

    // 3. -T python excludes python files, keeps the rest
    let out_excl = rgx()
        .args(["needle", "-T", "python", "--files"])
        .arg(&dir)
        .output()
        .expect("spawn rgx -T python --files");
    let stdout = String::from_utf8_lossy(&out_excl.stdout);
    assert!(!stdout.contains("b.py"), "exclude missed b.py: {stdout}");
    assert!(stdout.contains("a.rs"));

    // 4. --type-add extends the table; a new .foo type is recognised.
    std::fs::write(dir.join("e.foo"), "needle in a custom type\n").unwrap();
    let out_add = rgx()
        .args([
            "needle",
            "-t",
            "madeup",
            "--type-add",
            "madeup:foo",
            "--files",
        ])
        .arg(&dir)
        .output()
        .expect("spawn rgx --type-add madeup:foo --files");
    let stdout = String::from_utf8_lossy(&out_add.stdout);
    assert!(
        stdout.contains("e.foo"),
        "--type-add did not pick up e.foo: {stdout}"
    );

    // 5. --type-list prints every registered type and exits 0
    let out_list = rgx()
        .arg("--type-list")
        .output()
        .expect("spawn rgx --type-list");
    let stdout = String::from_utf8_lossy(&out_list.stdout);
    assert!(
        stdout.contains("rust"),
        "--type-list missing rust: {stdout}"
    );
    assert!(
        stdout.contains("python"),
        "--type-list missing python: {stdout}"
    );
    assert!(out_list.status.success(), "--type-list exit non-zero");

    // 6. Body match: search through the type filter actually walks only the
    // matching file, so the count line is one entry (b.py) rather than three.
    let out_search = rgx()
        .args(["needle", "-t", "python", "-c"])
        .arg(&dir)
        .output()
        .expect("spawn rgx -t python -c");
    let stdout = String::from_utf8_lossy(&out_search.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected one matching file via -t python: {stdout}"
    );
    assert!(
        lines[0].ends_with("b.py:1"),
        "expected b.py:1 line: {stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_file_matches_every_type_it_satisfies_and_the_last_flag_decides() {
    let dir = common::scratch("type-order");
    std::fs::write(dir.join("lib.min.js"), "needle\n").unwrap();
    std::fs::write(dir.join("plain.js"), "needle\n").unwrap();

    let listed = |args: &[&str]| -> Vec<String> {
        let out = rgx()
            .args(args)
            .arg(&dir)
            .output()
            .expect("spawn rgx --files");
        assert!(
            out.status.success(),
            "rgx {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut paths: Vec<String> = stdout
            .lines()
            .map(|l| l.trim_start_matches("./").to_string())
            .filter(|l| !l.is_empty())
            .collect();
        paths.sort();
        paths
    };

    // The overlap: a .min.js file is a javascript file.
    let js = listed(&["--files", "-t", "javascript"]);
    assert!(
        js.iter().any(|p| p.ends_with("lib.min.js")),
        "-t javascript must keep a .min.js file: {js:?}"
    );

    // The exclusion last: it decides.
    let excluded = listed(&["--files", "-t", "javascript", "-T", "minified"]);
    assert!(
        !excluded.iter().any(|p| p.ends_with("lib.min.js")),
        "-t javascript -T minified must drop the .min.js file: {excluded:?}"
    );
    assert!(
        excluded.iter().any(|p| p.ends_with("plain.js")),
        "-t javascript -T minified must keep the plain .js file: {excluded:?}"
    );

    // The inclusion last: it decides, and the file comes back.
    let included = listed(&["--files", "-T", "minified", "-t", "javascript"]);
    assert!(
        included.iter().any(|p| p.ends_with("lib.min.js")),
        "-T minified -t javascript must keep the .min.js file: {included:?}"
    );

    // The name ripgrep uses for the type is another name for the same
    // type, so a flag written out of rg's habit works.
    let alias = listed(&["--files", "-t", "js"]);
    assert_eq!(
        alias, js,
        "-t js must select the same files as -t javascript"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_unknown_type_name_is_refused() {
    let dir = common::scratch("unknown-type");
    std::fs::write(dir.join("a.rs"), "fn main() { let needle = 1; }\n").unwrap();

    for args in [
        ["needle", "-t", "nosuchtype"].as_slice(),
        ["needle", "-T", "nosuchtype"].as_slice(),
        ["needle", "-t", "rust", "-T", "nosuchtype"].as_slice(),
        ["needle", "-t", "Rust"].as_slice(),
        ["needle", "--type-clear", "-t", "rust"].as_slice(),
    ] {
        let (code, stderr) = run_stderr(&dir, args);
        assert_eq!(code, 2, "rgx {args:?} exited {code}, stderr: {stderr}");
        assert!(
            stderr.contains("unrecognized file type:"),
            "rgx {args:?} did not name the unknown type: {stderr}"
        );
        assert!(
            !stderr.is_empty(),
            "rgx {args:?} refused the type without saying which: {stderr}"
        );
    }

    // A type added on the same command line is a type the table has, so the
    // same flag that was refused above is accepted here.
    let out = rgx()
        .args([
            "needle",
            "-t",
            "madeup",
            "--type-add",
            "madeup:rs",
            "--files",
        ])
        .arg(&dir)
        .output()
        .expect("spawn rgx --type-add madeup:rs --files");
    assert!(
        out.status.success(),
        "a type added on the same line must be accepted: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("a.rs"),
        "the added type did not match a.rs: {stdout}"
    );

    // And a type the table does have still works, so the check is not
    // refusing everything.
    let (code, stdout) = run(&dir, &["needle", "-t", "rust", "--files"]);
    assert_eq!(code, 0, "-t rust failed: {stdout}");
    assert!(stdout.contains("a.rs"), "-t rust missed a.rs: {stdout}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn null_flag_terminates_file_list_with_nul() {
    let dir = common::scratch("null-flag");
    std::fs::write(dir.join("a.txt"), "needle here\n").unwrap();
    std::fs::write(dir.join("b.txt"), "needle also\n").unwrap();

    // Default: newline-separated, exactly two entries.
    let (code, nl) = run(&dir, &["needle", "-l"]);
    assert_eq!(code, 0, "default -l failed: {nl}");
    let nl_entries: Vec<&str> = nl
        .split_terminator('\n')
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(
        nl_entries.len(),
        2,
        "expected two paths, got {nl_entries:?}"
    );

    // With `-0`: NUL-separated; the printable form splits on a NUL,
    // and the entries are the same two paths.
    let (code0, nul) = run(&dir, &["needle", "-l", "-0"]);
    assert_eq!(code0, 0, "-0 -l failed: {nul:?}");
    let nul_entries: Vec<&str> = nul
        .split_terminator('\0')
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(
        nul_entries.len(),
        2,
        "expected two NUL-separated paths, got {nul_entries:?}"
    );
    for entry in &nul_entries {
        assert!(
            !entry.contains('\n'),
            "NUL output must not contain LF: {entry:?}"
        );
    }
    assert!(nul.ends_with('\0'), "last byte must be NUL: {nul:?}");

    // Same shape via `--files` (the other file-list flag): the
    // separator is the same and `-0` works there too.
    let (codef, files_nul) = run(&dir, &["--files", "-0"]);
    assert_eq!(codef, 0, "--files -0 failed: {files_nul:?}");
    let files_entries: Vec<&str> = files_nul
        .split_terminator('\0')
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(
        files_entries.len(),
        2,
        "expected two --files NUL-separated paths, got {files_entries:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn heading_prints_the_path_only_on_the_first_line() {
    let dir = common::scratch("heading");
    std::fs::write(dir.join("a.txt"), "needle one\nneedle two\nneedle three\n").unwrap();
    std::fs::write(dir.join("b.txt"), "needle here\n").unwrap();

    // --heading: the path appears once per file (before the first match
    // line); subsequent lines start at the line number.
    let (code_h, headed) = run(&dir, &["needle", "--heading"]);
    assert_eq!(code_h, 0, "--heading failed: {headed}");
    let lines: Vec<&str> = headed.lines().collect();
    assert_eq!(lines.len(), 4, "four match lines expected, got {lines:?}");
    let with_path = lines.iter().filter(|l| l.contains(".txt:")).count();
    let without_path = lines.iter().filter(|l| !l.contains(".txt:")).count();
    assert_eq!(
        with_path, 2,
        "expected exactly two heading lines, got {lines:?}"
    );
    assert_eq!(
        without_path, 2,
        "expected exactly two sublines, got {lines:?}"
    );

    // --no-heading forces the default shape: every line carries the path.
    let (code_n, no_headed) = run(&dir, &["needle", "--no-heading"]);
    assert_eq!(code_n, 0, "--no-heading failed: {no_headed}");
    let no_lines: Vec<&str> = no_headed.lines().collect();
    assert_eq!(no_lines.len(), 4);
    assert!(
        no_lines.iter().all(|l| l.contains(".txt:")),
        "every line must carry the path with --no-heading, got {no_lines:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sort_path_emits_deterministic_order() {
    let dir = common::scratch("sort");
    std::fs::create_dir_all(dir.join("inner")).unwrap();
    for n in ["z.txt", "a.txt", "m.txt", "b.txt"] {
        std::fs::write(dir.join(n), "x\n").unwrap();
    }
    std::fs::write(dir.join("inner").join("b.txt"), "x\n").unwrap();

    let (_c1, asc) = run(&dir, &["--files", "--sort", "path"]);
    let asc_lines: Vec<&str> = asc.lines().collect();
    let mut sorted = asc_lines.clone();
    sorted.sort();
    assert_eq!(
        asc_lines, sorted,
        "--sort path must produce ascending order"
    );

    let (_c2, desc) = run(&dir, &["--files", "--sortr", "path"]);
    let desc_lines: Vec<&str> = desc.lines().collect();
    let expected: Vec<&str> = sorted.iter().copied().rev().collect();
    assert_eq!(
        desc_lines, expected,
        "--sortr path must produce descending order"
    );

    let search = |extra: &[&str]| -> Vec<String> {
        let out = rgx()
            .args(["-F", "-n"])
            .args(extra)
            .arg("x")
            .arg(&dir)
            .output()
            .expect("spawn rgx");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let search_asc = search(&["--sort", "path"]);
    let mut search_sorted = search_asc.clone();
    search_sorted.sort();
    assert_eq!(
        search_asc, search_sorted,
        "--sort path must sort SEARCH output, not just --files:\n{search_asc:#?}"
    );
    // The nested file must actually be in the answer, or the assertion
    // above is vacuously true over a one-element list.
    assert!(
        search_asc.iter().any(|l| l.contains("inner")),
        "the nested fixture must be in the answer:\n{search_asc:#?}"
    );
    let search_desc = search(&["--sortr", "path"]);
    let search_expected: Vec<String> = search_sorted.iter().rev().cloned().collect();
    assert_eq!(
        search_desc, search_expected,
        "--sortr path must reverse SEARCH output"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sort_path_orders_count_and_files_with_matches() {
    let dir = common::scratch("sortmodes");
    std::fs::create_dir_all(dir.join("inner")).unwrap();
    std::fs::write(dir.join("a.txt"), "needle\n").unwrap();
    std::fs::write(dir.join("inner").join("b.txt"), "needle\n").unwrap();
    std::fs::write(dir.join("inner").join("0-first.txt"), "needle\n").unwrap();

    let ordered = |extra: &[&str]| -> Vec<String> {
        let out = rgx()
            .args(["-F", "needle"])
            .args(extra)
            .arg(&dir)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect()
    };

    for mode in [
        ["--sort", "path", "--count"],
        ["--sort", "path", "-l"],
        ["--sortr", "path", "--count"],
    ] {
        let got = ordered(&mode);
        let mut want = got.clone();
        if mode.contains(&"--sortr") {
            want.sort();
            want.reverse();
        } else {
            want.sort();
        }
        assert_eq!(
            got, want,
            "{mode:?} must emit paths in sorted order:\n{got:#?}"
        );
        assert!(
            got.len() >= 3,
            "{mode:?} must cover all three files, got {got:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sort_path_orders_json_and_chunk_blocks() {
    let dir = common::scratch("sortblocks");
    std::fs::create_dir_all(dir.join("inner")).unwrap();
    std::fs::write(dir.join("a.txt"), "needle\n").unwrap();
    std::fs::write(dir.join("inner").join("b.txt"), "needle\n").unwrap();
    std::fs::write(dir.join("inner").join("0-first.txt"), "needle\n").unwrap();

    // --json: each file's block starts with a `begin` record naming the
    // path. The path is the only stable key that identifies the block.
    let out = rgx()
        .args(["-F", "--json", "--sort", "path", "needle"])
        .arg(&dir)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let json_paths: Vec<String> = text
        .lines()
        .filter_map(|l| {
            // `"type":"begin"` records carry `"path":{"text":"..."}`.
            let l = l.trim();
            if !(l.starts_with('{') && l.contains("\"begin\"")) {
                return None;
            }
            let marker = "\"path\":{\"text\":\"";
            let i = l.find(marker)?;
            let rest = &l[i + marker.len()..];
            let j = rest.find('"')?;
            Some(rest[..j].to_string())
        })
        .collect();
    assert_eq!(
        json_paths.len(),
        3,
        "three json blocks expected, got {json_paths:?}"
    );
    let mut json_sorted = json_paths.clone();
    json_sorted.sort();
    assert_eq!(
        json_paths, json_sorted,
        "--json must emit blocks in path order:\n{json_paths:#?}"
    );

    // --chunk: each block starts with `=== path:line ===`.
    let out = rgx()
        .args(["-F", "--chunk", "80", "--sort", "path", "needle"])
        .arg(&dir)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let chunk_paths: Vec<String> = text
        .lines()
        .filter_map(|l| {
            l.strip_prefix("=== ")
                .and_then(|r| r.split_once(':'))
                .map(|(p, _)| p.to_string())
        })
        .collect();
    assert_eq!(
        chunk_paths.len(),
        3,
        "three chunk headers expected, got {chunk_paths:?}"
    );
    let mut chunk_sorted = chunk_paths.clone();
    chunk_sorted.sort();
    assert_eq!(
        chunk_paths, chunk_sorted,
        "--chunk must emit blocks in path order:\n{chunk_paths:#?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `-E utf-16le` / `-E utf-16be` decode the input before searching, so a
/// search of "needle" finds a hit in a UTF-16 file that lacks a BOM.
#[test]
fn encoding_flag_decodes_utf16le_and_utf16be() {
    let dir = common::scratch("encoding");
    let needle_le: Vec<u8> = "needle".encode_utf16().flat_map(u16::to_le_bytes).collect();
    std::fs::write(dir.join("le.bin"), needle_le).unwrap();
    let needle_be: Vec<u8> = "needle".encode_utf16().flat_map(u16::to_be_bytes).collect();
    std::fs::write(dir.join("be.bin"), needle_be).unwrap();

    let (_c_le, hit_le) = run(&dir, &["needle", "-E", "utf-16le"]);
    assert!(
        hit_le.contains("le.bin"),
        "expected UTF-16LE file to be hit, got {hit_le:?}"
    );

    let (_c_be, hit_be) = run(&dir, &["needle", "-E", "utf-16be"]);
    assert!(
        hit_be.contains("be.bin"),
        "expected UTF-16BE file to be hit, got {hit_be:?}"
    );

    // Without -E, a UTF-16 file with no BOM is not decoded and the
    // literal "needle" (alternating ascii/nul bytes) does not appear.
    let (_c_no, miss) = run(&dir, &["needle"]);
    assert!(
        !miss.contains("le.bin") && !miss.contains("be.bin"),
        "without -E the UTF-16 files must not match, got {miss:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `-t pdf` must match an extensionless file whose first bytes are the
/// PDF signature. Extension-based classification alone would skip it.
#[test]
fn type_filter_uses_magic_bytes_for_extensionless_files() {
    let dir = common::scratch("magic");
    // extensionless PDF
    std::fs::write(dir.join("report"), b"%PDF-1.7\nneedle here\n").unwrap();
    // a plain text file with no extension: must NOT match -t pdf.
    std::fs::write(dir.join("notes"), b"just plain text with needle\n").unwrap();
    // a junk file with .pdf extension but no PDF signature: matches by
    // extension only, which is what the user asked for. (rg's `-t pdf`
    // behaves the same way.)
    std::fs::write(dir.join("fake.pdf"), b"not actually a pdf, has needle\n").unwrap();

    let (_c, only_pdf) = run(&dir, &["needle", "-t", "pdf"]);
    assert!(
        only_pdf.contains("report"),
        "extensionless PDF must match -t pdf via magic bytes, got {only_pdf:?}"
    );
    assert!(
        only_pdf.contains("fake.pdf"),
        "fake.pdf must match -t pdf via extension, got {only_pdf:?}"
    );
    assert!(
        !only_pdf.contains("notes"),
        "plain notes must NOT match -t pdf, got {only_pdf:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn run_err(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = rgx()
        .args(args)
        .arg(dir)
        .output()
        .expect("failed to spawn rgx");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn an_uncompilable_pattern_is_named_rather_than_answered_as_no_match() {
    let dir = common::scratch("badpat");
    let file = dir.join("f.txt");
    std::fs::write(&file, "hello\nworld\n").unwrap();

    let (code, out, err) = run_err(&dir, &["[", "f.txt"]);
    assert_eq!(code, 2, "rg exits 2 on a bad pattern; stderr was: {err}");
    assert!(out.is_empty(), "nothing should reach stdout: {out}");
    assert!(
        err.contains("regex parse error"),
        "the error must name itself rather than read as 'no match': {err}"
    );

    // And the check must not fire on patterns that DO compile: this is the
    // half that would turn a fix into a regression.
    for ok in ["pub fn", "a.b", "[a-z]+", "\\d+", "^pub", "a|b"] {
        let (c, _o, e) = run_err(&dir, &[ok, "f.txt"]);
        assert_ne!(c, 2, "{ok:?} was rejected as uncompilable: {e}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// `--files` moves positional path arguments before pattern compilation so paths like `\p0` on Windows are not parsed as regexes.
#[test]
fn files_mode_does_not_compile_a_path_as_a_pattern() {
    let dir = common::scratch("filespath");
    let trap = dir.join("p0");
    std::fs::create_dir_all(&trap).unwrap();
    std::fs::write(trap.join("needle.txt"), "needle\n").unwrap();

    let spelled = trap.to_string_lossy().into_owned();
    for args in [
        vec!["--files".to_string(), spelled.clone()],
        vec![
            "--files".to_string(),
            spelled.clone(),
            "-g".to_string(),
            "*.txt".to_string(),
        ],
        vec!["--files".to_string(), "--no-ignore".to_string(), spelled],
    ] {
        let out = rgx().args(&args).output().expect("failed to spawn rgx");
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_ne!(
            code,
            2,
            "`rgx {}` rejected a PATH as a pattern: {stderr}",
            args.join(" ")
        );
        assert!(
            stdout.contains("needle.txt"),
            "`rgx {}` did not list the file: {stdout:?}",
            args.join(" ")
        );
        assert!(
            !stderr.contains("regex parse error"),
            "a path must never reach the regex compiler: {stderr}"
        );
    }

    let bad = rgx().args([r"\p0"]).output().expect("spawn");
    assert_eq!(
        bad.status.code().unwrap_or(-1),
        2,
        "a real pattern is still a pattern and must still be checked"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn eri_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"ERI1");
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&3u16.to_le_bytes());
    b.extend_from_slice(b"C:\\");
    b.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (i, (name, path)) in entries.iter().enumerate() {
        b.extend_from_slice(&(100 + i as u64).to_le_bytes());
        b.extend_from_slice(&5u64.to_le_bytes());
        b.extend_from_slice(&42u64.to_le_bytes());
        b.extend_from_slice(&0x20u32.to_le_bytes());
        b.push(0);
        b.extend_from_slice(&(name.len() as u16).to_le_bytes());
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(&(path.len() as u16).to_le_bytes());
        b.extend_from_slice(path);
    }
    b
}

#[test]
fn an_eri_path_index_is_searchable_and_a_corrupt_one_says_so() {
    let dir = common::scratch("eri");

    std::fs::write(
        dir.join("index.eri"),
        eri_bytes(&[
            ("notes.txt", b"C:\\Users\\dana\\needle-notes.txt"),
            ("a.rs", b"C:\\src\\needle-main.rs"),
            ("b.rs", b"C:\\src\\unrelated.rs"),
        ]),
    )
    .unwrap();

    let out = rgx()
        .args(["-F", "needle"])
        .arg(dir.join("index.eri"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("needle-notes.txt"), "got {stdout:?}");
    assert!(stdout.contains("needle-main.rs"), "got {stdout:?}");
    assert!(!stdout.contains("unrelated"), "got {stdout:?}");
    // The rendered paths are the payload; they must not be prefixed with the
    // container path the way `Outcome::Members` would build them.
    assert!(!stdout.contains("index.eri/"), "got {stdout:?}");

    // -c counts the matching paths, so a silent binary bail would read 0.
    let counted = rgx()
        .args(["-F", "-c", "needle"])
        .arg(dir.join("index.eri"))
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&counted.stdout).trim(),
        "2",
        "the index must count 2 matching paths"
    );

    // Embedded NUL bytes in `.eri` paths are escaped as `\x00`.
    let corrupt = dir.join("corrupt.eri");
    std::fs::write(&corrupt, eri_bytes(&[("a", b"C:\\src\\needle-tail.rs")])).unwrap();
    {
        let mut bytes = std::fs::read(&corrupt).unwrap();
        let last = bytes.len() - 1;
        bytes[last - 4] = 0x00; // inside the path, not the length prefix
        std::fs::write(&corrupt, &bytes).unwrap();
    }
    let bad = rgx().args(["-F", "needle"]).arg(&corrupt).output().unwrap();
    let text = String::from_utf8_lossy(&bad.stdout).to_string();
    assert!(
        text.contains("\\x00"),
        "a NUL must be escaped and visible, not silently dropped: got {text:?}"
    );
    assert!(
        text.contains("needle"),
        "the path must still print despite the corruption: got {text:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Differential pattern x flag matrix against ripgrep over plain ASCII files.
#[test]
fn the_cli_agrees_with_ripgrep_on_a_pattern_corpus_flag_matrix() {
    let dir = common::scratch("rg-matrix");
    std::fs::create_dir_all(dir.join("nested")).unwrap();
    std::fs::write(
        dir.join("a.txt"),
        "needle one\nneedle needle three\n\nfour needle\n",
    )
    .unwrap();
    std::fs::write(dir.join("b.txt"), "needle at start\nmiddle\nend needle").unwrap();
    std::fs::write(
        dir.join("nested").join("c.txt"),
        "only needle here\nsecond needle line\n",
    )
    .unwrap();
    std::fs::write(dir.join("cr.txt"), "crlf needle\r\nsecond needle\r\n").unwrap();
    std::fs::write(
        dir.join("long.txt"),
        format!("{}needle{}\n", "x".repeat(500), "y".repeat(500)),
    )
    .unwrap();

    let patterns: &[&str] = &[
        "needle",
        "n.edle",
        "^needle",
        "needle$",
        "needle|second",
        "n(ee)dle",
        "\\bneedle\\b",
        "[nN]eedle",
    ];
    let flagsets: &[&[&str]] = &[
        &[],
        &["-n"],
        &["-c"],
        &["-l"],
        &["-L"],
        &["-o"],
        &["-i"],
        &["-v"],
        &["-w"],
        &["-F"],
        &["--no-filename"],
        &["-A", "1"],
        &["-B", "1"],
        &["-C", "1"],
    ];

    let norm = |s: &str| -> Vec<String> {
        let mut v: Vec<String> = s
            .replace('\\', "/")
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        v.sort();
        v
    };

    let rg = Command::new("rg")
        .args(["--no-config", "--color", "never"])
        .arg(dir.as_os_str())
        .output()
        .expect("ripgrep must be installed: tests/cli.rs is a parity suite");
    assert!(rg.status.code().is_some(), "rg must be runnable");

    let mut disagreements = Vec::new();
    let mut checked = 0usize;
    for pattern in patterns {
        for flags in flagsets {
            let mut ours_args = vec!["--color", "never"];
            ours_args.extend_from_slice(flags);
            ours_args.push(pattern);
            // rg has `--no-config`; rgx's equivalent is pointing
            // `RGX_CONFIG_PATH` at nothing, so a `.rgxrc` on the test
            // machine cannot quietly add flags to one side only.
            let ours = rgx()
                .args(&ours_args)
                .arg(&dir)
                .env("RGX_CONFIG_PATH", "nonexistent-rgxrc-for-matrix")
                .output()
                .unwrap();
            let mut theirs_args = vec!["--no-config", "--color", "never"];
            theirs_args.extend_from_slice(flags);
            theirs_args.push(pattern);
            let theirs = Command::new("rg")
                .args(&theirs_args)
                .arg(&dir)
                .output()
                .unwrap();

            // Both tools exit 0 on a match and 1 on no match; a parse error
            // is 2 and would mean the flag set is not shared, which is a bug
            // in this test rather than a disagreement.
            if ours.status.code() == Some(2) || theirs.status.code() == Some(2) {
                disagreements.push(format!(
                    "[{pattern} {flags:?}] one tool refused the arguments: rgx={:?} rg={:?}",
                    ours.status.code(),
                    theirs.status.code()
                ));
                continue;
            }
            let a = norm(&String::from_utf8_lossy(&ours.stdout));
            let b = norm(&String::from_utf8_lossy(&theirs.stdout));
            if a != b {
                disagreements.push(format!("[{pattern} {flags:?}]\n  rgx={a:?}\n  rg ={b:?}"));
            } else {
                checked += 1;
            }
        }
    }

    assert!(
        disagreements.is_empty(),
        "{} of {checked} matrix cells disagree with ripgrep:\n\n{}",
        disagreements.len(),
        disagreements.join("\n\n")
    );
    assert!(
        checked >= 80,
        "only {checked} cells were compared; the matrix has degenerated"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Skipped binary files disarm the streaming sink so subsequent pre-read fallback files keep their own path label.
#[test]
fn a_skipped_file_does_not_label_the_next_files_hit() {
    for (poison_name, hit_name) in [("a_skip.plain", "b_hit.bin"), ("b_skip.plain", "a_hit.bin")] {
        let dir = common::scratch(&format!("stream-label-{hit_name}"));
        std::fs::write(dir.join(poison_name), b"xx\x00yy without term").unwrap();
        std::fs::write(dir.join(hit_name), b"UNIQUE needle line\n").unwrap();

        let (code, out) = run(&dir, &["-j1", "needle"]);
        assert_eq!(code, 0, "expected one match, got exit {code}: {out}");
        let lines: Vec<&str> = out.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 1, "expected exactly one line: {out}");
        assert!(
            lines[0].contains(&format!("{hit_name}:")) && lines[0].contains("UNIQUE needle line"),
            "the hit must carry its own file's label, got: {}",
            lines[0]
        );
        assert!(
            !lines[0].contains(poison_name),
            "the hit was labelled with the skipped file's path: {}",
            lines[0]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn one_file_dir(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = common::scratch("cli-fix");
    std::fs::write(dir.join(name), bytes).unwrap();
    dir
}

#[test]
fn multiline_only_matching_prints_each_line_part() {
    let dir = one_file_dir("up.txt", b"one\nTWO\nthree\n");
    let out = rgx()
        .args(["-U", "-o", "one\\nTWO"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("one"), "{text}");
    assert!(text.contains("TWO"), "{text}");
    assert!(!text.contains("three"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stdin_only_matching_prints_the_matches() {
    let (code, stdout) = run_stdin(&["-o", "foo"], b"foo bar\nfoo baz\n");
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(stdout.matches("foo").count(), 2, "{stdout}");
    assert!(!stdout.contains("bar"), "{stdout}");
    assert!(!stdout.contains("baz"), "{stdout}");
}

#[test]
fn a_cleared_type_is_refused_by_its_alias_too() {
    let dir = one_file_dir("a.js", b"let needle = 1;\n");
    let (code, _out, err) = run_err(&dir, &["--type-clear", "javascript", "-t", "js", "needle"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("unrecognized file type"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn chunk_mode_respects_max_filesize() {
    let mut big = vec![b'.'; 200_000];
    big[..6].copy_from_slice(b"needle");
    let dir = one_file_dir("bigfile", &big);
    let (code, out) = run(&dir, &["--chunk=512", "-M", "100K", "needle"]);
    assert_eq!(code, 1, "the over-cap file is skipped, got: {out}");
    assert!(out.is_empty(), "{out}");
    let (code, out) = run(&dir, &["--chunk=512", "-M", "1M", "needle"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("needle"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn regexp_flag_carries_the_pattern_and_bare_tokens_stay_paths() {
    let dir = one_file_dir("a.txt", b"hello needle world\n");

    let out = rgx()
        .args(["--no-config", "-e", NEEDLE])
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stdout:\n{stdout}");
    assert!(stdout.contains("hello needle world"), "stdout:\n{stdout}");

    // A second `-e` is one alternation, not a second path.
    let out = rgx()
        .args(["--no-config", "-e", "zzz-not-here", "-e", NEEDLE])
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("hello needle world"));

    // `--regexp=VALUE` is the same flag, and the spelling DeepSeek Harness
    // passes for every `grep` call.
    let out = rgx()
        .arg("--no-config")
        .arg(std::format!("--regexp={NEEDLE}"))
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("hello needle world"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_config_skips_the_rc_file_in_the_working_directory() {
    let dir = common::scratch("cli-no-config");
    std::fs::write(dir.join(".rgxrc"), "--ignore-case\n").unwrap();
    std::fs::write(dir.join("a.txt"), "HELLO WORLD\n").unwrap();

    let in_dir = |args: &[&str]| {
        rgx()
            .args(args)
            .arg(".")
            .current_dir(&dir)
            .output()
            .expect("failed to spawn rgx")
    };

    let out = in_dir(&["hello"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "the rc file applies:\n{stdout}");
    assert!(stdout.contains("HELLO WORLD"), "stdout:\n{stdout}");

    let out = in_dir(&["--no-config", "hello"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(1),
        "case-sensitive without it:\n{stdout}"
    );
    assert!(stdout.is_empty(), "stdout:\n{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sort_modified_orders_the_file_listing_by_time() {
    let dir = common::scratch("cli-sort-modified");
    std::fs::write(dir.join("zzz-old.txt"), "").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(dir.join("aaa-new.txt"), "").unwrap();

    let (code, out) = run(&dir, &["--files", "--sort", "modified"]);
    assert_eq!(code, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(
        lines[0].ends_with("zzz-old.txt"),
        "oldest first, whatever the names say: {out}"
    );
    assert!(lines[1].ends_with("aaa-new.txt"), "{out}");

    let (code, out) = run(&dir, &["--files", "--sortr", "modified"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with(dir.to_string_lossy().as_ref()) || out.contains("aaa-new"));
    let lines: Vec<&str> = out.lines().collect();
    assert!(
        lines[0].ends_with("aaa-new.txt"),
        "--sortr is the same key backwards: {out}"
    );

    // A search has no buffer to order: the walk knows paths and not times.
    let (code, _out, err) = run_err(&dir, &["--sort", "modified", NEEDLE]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--sort modified"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn harness_fixture() -> std::path::PathBuf {
    let dir = common::scratch("cli-harness");
    std::fs::write(
        dir.join("a.txt"),
        "alpha needle one\n\
         beta two\n\
         gamma three\n\
         delta four\n\
         epsilon five\n\
         zeta needle six\n\
         eta seven\n",
    )
    .unwrap();
    std::fs::write(dir.join("b.txt"), "no match here at all\n").unwrap();
    std::fs::write(dir.join(".hidden.txt"), "hidden needle\n").unwrap();
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/c.txt"), "needle in sub\nsecond line\n").unwrap();
    dir
}

/// Normalizes a JSON stream line (stripping platform separators, timings, and `bytes_printed`) for parity checks.
fn json_row(line: &str) -> String {
    let arena =
        rgx_core::tanukijson::parse(line).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{line}"));
    let v = arena.root();
    let kind = v
        .get(&arena, "type")
        .and_then(|t| t.as_str(&arena))
        .unwrap_or("")
        .to_string();
    let mut row = kind.clone();
    if let Some(d) = v.get(&arena, "data") {
        if let Some(p) = d
            .get(&arena, "path")
            .and_then(|p| p.get(&arena, "text"))
            .and_then(|t| t.as_str(&arena))
        {
            row.push('|');
            row.push_str(&p.replace('\\', "/"));
        }
        if let Some(t) = d
            .get(&arena, "lines")
            .and_then(|l| l.get(&arena, "text"))
            .and_then(|t| t.as_str(&arena))
        {
            row.push('|');
            row.push_str(t);
        }
        for key in ["line_number", "absolute_offset"] {
            if let Some(n) = d.get(&arena, key).and_then(|n| n.as_u64()) {
                row.push_str(&format!("|{key}={n}"));
            }
        }
        let subs = d
            .get(&arena, "submatches")
            .and_then(|s| s.as_array(&arena))
            .unwrap_or(&[]);
        for s in subs {
            let m = s
                .get(&arena, "match")
                .and_then(|m| m.get(&arena, "text"))
                .and_then(|t| t.as_str(&arena))
                .unwrap_or("");
            let start = s
                .get(&arena, "start")
                .and_then(|v| v.as_u64())
                .unwrap_or(u64::MAX);
            let end = s
                .get(&arena, "end")
                .and_then(|v| v.as_u64())
                .unwrap_or(u64::MAX);
            row.push_str(&format!("|sm={m}:{start}:{end}"));
        }
        if let Some(stats) = d.get(&arena, "stats") {
            // The summary's `bytes_searched` is the one counter that
            // cannot agree: rg counts the bytes it LOOKED AT and stops at
            // the first NUL, while rgx counts every file it searched and
            // reads the formats rg cannot. The per-file number agrees.
            for key in [
                "searches",
                "searches_with_match",
                "matched_lines",
                "matches",
            ] {
                let value = stats
                    .get(&arena, key)
                    .and_then(|v| v.as_u64())
                    .unwrap_or(u64::MAX);
                row.push_str(&format!("|{key}={value}"));
            }
            if kind != "summary"
                && let Some(n) = stats.get(&arena, "bytes_searched").and_then(|v| v.as_u64())
            {
                row.push_str(&format!("|bytes_searched={n}"));
            }
        }
    }
    row
}

/// Groups normalized JSON records by file path for order-independent file comparisons.
fn json_groups(text: &str) -> Vec<(String, Vec<String>)> {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let row = json_row(line);
        // The key is the path, which is the second field of the row.
        let key = row.split('|').nth(1).unwrap_or("").to_string();
        let key = if key.is_empty() {
            "<summary>".to_string()
        } else {
            key
        };
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, rows)) => rows.push(row),
            None => groups.push((key, vec![row])),
        }
    }
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    groups
}

fn rg_major_version() -> Option<u32> {
    let out = Command::new("rg").arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let ver = text.split_whitespace().nth(1)?;
    ver.split('.').next()?.parse::<u32>().ok()
}

fn strip_summary_searches(row: &str) -> String {
    if !row.starts_with("summary|") {
        return row.to_string();
    }
    row.split('|')
        .filter(|part| !part.starts_with("searches="))
        .collect::<Vec<_>>()
        .join("|")
}

fn assert_harness_json_parity(ours_stdout: &[u8], theirs_stdout: &[u8], expected_searches: u64) {
    let theirs_text = String::from_utf8_lossy(theirs_stdout);
    let ours_text = String::from_utf8_lossy(ours_stdout);
    let their_groups = json_groups(&theirs_text);
    let our_groups = json_groups(&ours_text);

    // Pin rgx's own ripgrep 15.x `searches` total (including non-matching files).
    let summary_row = our_groups
        .iter()
        .flat_map(|(_, rows)| rows.iter())
        .find(|r| r.starts_with("summary|"))
        .expect("missing summary row in rgx JSON output");
    assert!(
        summary_row.contains(&format!("|searches={expected_searches}|")),
        "expected rgx summary searches={expected_searches}, got: {summary_row}"
    );

    if rg_major_version().is_none_or(|v| v >= 15) {
        assert_eq!(
            our_groups, their_groups,
            "the JSON streams differ:\nrg:  {}\nrgx: {}",
            theirs_text, ours_text,
        );
        return;
    }

    // ripgrep 14.x omits non-matching files from `summary.stats.searches`, whereas rgx
    // follows ripgrep 15.x and includes them. Compare every record identically and
    // compare summary on `searches_with_match`, `matched_lines`, and `matches`.
    let normalize = |groups: Vec<(String, Vec<String>)>| -> Vec<(String, Vec<String>)> {
        groups
            .into_iter()
            .map(|(k, rows)| {
                let is_summary = rows.iter().any(|r| r.starts_with("summary|"));
                let rows = rows
                    .into_iter()
                    .map(|r| strip_summary_searches(&r))
                    .collect();
                (
                    if is_summary {
                        "<summary>".to_string()
                    } else {
                        k
                    },
                    rows,
                )
            })
            .collect()
    };
    assert_eq!(
        normalize(our_groups),
        normalize(their_groups),
        "the JSON streams differ:\nrg:  {}\nrgx: {}",
        theirs_text,
        ours_text,
    );
}

#[test]
fn the_harness_argv_answers_what_ripgrep_answers() {
    let dir = harness_fixture();

    let argv = [
        "--no-config",
        "--json",
        "--line-number",
        "--color=never",
        "--hidden",
        "--context",
        "2",
        "--",
        NEEDLE,
    ];
    let theirs = Command::new("rg")
        .args(argv)
        .arg(&dir)
        .output()
        .expect("ripgrep must be installed: tests/cli.rs is a parity suite");
    let ours = rgx()
        .args(argv)
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");

    assert_eq!(
        theirs.status.code(),
        ours.status.code(),
        "the exit codes differ: rg={:?} rgx={:?}\nrg: {}\nrgx: {}",
        theirs.status.code(),
        ours.status.code(),
        String::from_utf8_lossy(&theirs.stdout),
        String::from_utf8_lossy(&ours.stdout),
    );
    assert_eq!(ours.status.code(), Some(0), "the fixture has a match");

    // No ANSI: `--color=never` is the spelling the harness uses, and the
    // `=` form is the one it spells it in.
    assert!(
        !ours.stdout.contains(&0x1b),
        "rgx emitted ANSI under --color=never: {}",
        String::from_utf8_lossy(&ours.stdout)
    );

    assert_harness_json_parity(&ours.stdout, &theirs.stdout, 4);
    let our_groups = json_groups(&String::from_utf8_lossy(&ours.stdout));

    // The shape of the answer, stated so that a change to it is a
    // change the suite can see.
    let kinds: Vec<&str> = our_groups
        .iter()
        .flat_map(|(_, rows)| rows.iter())
        .filter_map(|r| r.split('|').next())
        .collect();
    assert!(kinds.contains(&"begin"), "{kinds:?}");
    assert!(kinds.contains(&"match"), "{kinds:?}");
    assert!(kinds.contains(&"context"), "{kinds:?}");
    assert!(kinds.contains(&"end"), "{kinds:?}");
    assert_eq!(kinds.last(), Some(&"summary"), "{kinds:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_harness_argv_exits_one_when_nothing_matches() {
    let dir = harness_fixture();

    let out = rgx()
        .args([
            "--no-config",
            "--json",
            "--line-number",
            "--color=never",
            "--hidden",
            "--context",
            "2",
            "--",
            "zzz-no-such-needle-zzz",
        ])
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");
    assert_eq!(
        out.status.code(),
        Some(1),
        "no match is exit 1: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // The same, in text mode: rg's shape, and the same exit code.
    let out = rgx()
        .args([
            "--no-config",
            "--line-number",
            "--color=never",
            "--hidden",
            "--context",
            "2",
            "--",
            "zzz-no-such-needle-zzz",
        ])
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The harness's OWN `grep` tool builds a different argv: the pattern
/// rides in `--regexp=`, the glob in `--glob=`, and the path behind `--`.
#[test]
fn the_harness_native_grep_argv_answers_what_ripgrep_answers() {
    let dir = harness_fixture();

    let argv = [
        "--no-config",
        "--json",
        "--regexp=needle",
        "--glob=*.txt",
        "--",
    ];
    let theirs = Command::new("rg")
        .args(argv)
        .arg(&dir)
        .output()
        .expect("ripgrep must be installed: tests/cli.rs is a parity suite");
    let ours = rgx()
        .args(argv)
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");

    assert_eq!(theirs.status.code(), ours.status.code());
    assert_eq!(ours.status.code(), Some(0));
    assert_harness_json_parity(&ours.stdout, &theirs.stdout, 4);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_harness_glob_argv_lists_the_files_in_the_same_order() {
    let dir = common::scratch("cli-harness-glob");
    std::fs::write(dir.join("zzz-old.txt"), "x\n").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(dir.join("aaa-new.txt"), "x\n").unwrap();

    let argv = [
        "--no-config",
        "--files",
        "--glob=*.txt",
        "--sort=modified",
        "--no-ignore",
        "--hidden",
        "--",
    ];
    let theirs = Command::new("rg")
        .args(argv)
        .arg(&dir)
        .output()
        .expect("ripgrep must be installed: tests/cli.rs is a parity suite");
    let ours = rgx()
        .args(argv)
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");

    assert_eq!(theirs.status.code(), ours.status.code());
    let their_lines: Vec<String> = String::from_utf8_lossy(&theirs.stdout)
        .lines()
        .map(|l| l.replace('\\', "/"))
        .collect();
    let our_lines: Vec<String> = String::from_utf8_lossy(&ours.stdout)
        .lines()
        .map(|l| l.replace('\\', "/"))
        .collect();
    assert_eq!(our_lines, their_lines, "the file lists differ");
    assert_eq!(our_lines.len(), 2, "{our_lines:?}");
    assert!(
        our_lines[0].ends_with("zzz-old.txt"),
        "oldest first: {our_lines:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bytes_printed_counts_the_records_ripgrep_prints() {
    let dir = one_file_dir("bp.txt", b"needle one\ntwo\nthree\nneedle four\n");

    let out = rgx()
        .args(["--no-config", "--json", "--context", "1", NEEDLE])
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");
    let text = String::from_utf8_lossy(&out.stdout);

    // The bytes the file's records took on the wire: the `begin`, the
    // matches and the contexts, and not the `end`.
    let mut printed = 0usize;
    let mut reported = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let arena = rgx_core::tanukijson::parse(line).expect("valid JSON");
        let v = arena.root();
        let kind = v
            .get(&arena, "type")
            .and_then(|t| t.as_str(&arena))
            .unwrap_or("")
            .to_string();
        match kind.as_str() {
            "begin" | "match" | "context" => printed += line.len() + 1,
            "end" => {
                let stats = v
                    .get(&arena, "data")
                    .and_then(|d| d.get(&arena, "stats"))
                    .expect("an end record has stats");
                reported = stats.get(&arena, "bytes_printed").and_then(|n| n.as_u64());
            }
            _ => {}
        }
    }
    assert_eq!(
        reported,
        Some(printed as u64),
        "bytes_printed is the bytes printed for the file:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_raw_files_json_records_carry_no_field_of_rgxs_own() {
    let dir = one_file_dir("raw.txt", b"needle here\n");

    let out = rgx()
        .args(["--no-config", "--json", NEEDLE])
        .arg(&dir)
        .output()
        .expect("failed to spawn rgx");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !text.contains("\"adapter\""),
        "a raw file carries no adapter tag: {text}"
    );
    // The record's own shape: `type` first, then `data`.
    assert!(
        text.contains("{\"type\":\"match\",\"data\":{"),
        "the match record is rg's shape: {text}"
    );
    // The summary puts `data` before `type`, as rg does.
    assert!(
        text.contains("\"type\":\"summary\"}"),
        "the summary record is rg's shape: {text}"
    );
    assert!(
        text.contains("{\"data\":{"),
        "the summary record leads with its data: {text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `--files` honours `--filter`: both raw files and adapter-claimed files
/// (including archive members) are filtered by their facts, and a filter
/// that matches nothing exits 1 with empty stdout.
#[test]
fn files_honours_filter() {
    let dir = fixture_dir();

    let pdf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/rgx-adapters-pdf/fixtures/reportlab.pdf");
    std::fs::copy(&pdf, dir.join("report.pdf")).unwrap();

    let mut zipf = zip::ZipWriter::new(std::fs::File::create(dir.join("bundle.zip")).unwrap());
    zipf.start_file::<_, ()>("script.py", zip::write::FileOptions::default())
        .unwrap();
    zipf.write_all(b"import os\nprint('needle')\n").unwrap();
    zipf.finish().unwrap();

    let (code, stdout) = run(&dir, &["--filter", "producer:ReportLab", "--files"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("report.pdf"), "stdout:\n{stdout}");
    assert!(!stdout.contains("hello.txt"), "stdout:\n{stdout}");
    assert!(!stdout.contains("mail.eml"), "stdout:\n{stdout}");
    assert!(!stdout.contains("blob.bin"), "stdout:\n{stdout}");
    assert!(!stdout.contains("bundle.zip"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "ext:txt", "--files"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("hello.txt"), "stdout:\n{stdout}");
    assert!(!stdout.contains("report.pdf"), "stdout:\n{stdout}");

    let (code, stdout) = run(&dir, &["--filter", "producer:NoSuchProducer", "--files"]);
    assert_eq!(
        code, 1,
        "empty filtered --files must exit 1, stdout:\n{stdout}"
    );
    assert!(stdout.trim().is_empty(), "stdout:\n{stdout}");

    let (code, stdout) = run(
        &dir,
        &[
            "--filter",
            "producer:ReportLab",
            "--files",
            "--sort",
            "path",
        ],
    );
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("report.pdf"), "stdout:\n{stdout}");
    assert!(!stdout.contains("hello.txt"), "stdout:\n{stdout}");

    let (code, stdout) = run(
        &dir,
        &[
            "--filter",
            "producer:NoSuchProducer",
            "--files",
            "--sort",
            "path",
        ],
    );
    assert_eq!(
        code, 1,
        "empty sorted filtered --files must exit 1, stdout:\n{stdout}"
    );
    assert!(stdout.trim().is_empty(), "stdout:\n{stdout}");

    let (code, stdout) = run(
        &dir,
        &["--filter", "container:zip AND lang:python", "--files"],
    );
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("bundle.zip!script.py"), "stdout:\n{stdout}");
    assert!(!stdout.contains("report.pdf"), "stdout:\n{stdout}");

    let (code, stderr) = run_stderr(&dir, &["--filter", "ext:txt AND", "--files"]);
    assert_eq!(code, 2, "stderr:\n{stderr}");
    assert!(stderr.contains("invalid --filter"), "stderr:\n{stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// End-to-end check for a classic multi-subsection incrementally updated PDF
/// (e.g., C2PA-signed PDF with `/Root 69 1 R` and two `xref` subsections):
/// search extracts its text rather than skipping it as binary, and
/// `--filter` + `--files` sees its Info dictionary facts.
#[test]
fn multi_subsection_classic_xref_pdf_is_searchable_and_filterable() {
    let dir = common::scratch("cli-pdf-multi-xref");
    std::fs::write(dir.join("other.txt"), "unrelated file\n").unwrap();

    let mut pdf = b"%PDF-1.7\n".to_vec();
    let mut base_offsets = Vec::new();
    let content = b"BT /F1 12 Tf 72 720 Td (c2pa-multi-xref-needle) Tj ET";
    let obj5 = [
        format!("5 0 obj\n<< /Length {} >>\nstream\n", content.len()).into_bytes(),
        content.to_vec(),
        b"\nendstream\nendobj\n".to_vec(),
    ]
    .concat();
    let base_objs: [&[u8]; 6] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
        &obj5,
        b"6 0 obj\n<< /Title (Signed Doc) /Producer (ReportLab) >>\nendobj\n",
    ];
    for obj in base_objs {
        base_offsets.push(pdf.len());
        pdf.extend_from_slice(obj);
    }
    let base_xref = pdf.len();
    pdf.extend_from_slice(b"xref\n0 7\n0000000000 65535 f \n");
    for off in &base_offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 7 /Root 1 0 R /Info 6 0 R >>\nstartxref\n{base_xref}\n%%EOF\n")
            .as_bytes(),
    );

    let off69 = pdf.len();
    pdf.extend_from_slice(b"69 1 obj\n<< /Type /Catalog /Pages 71 0 R >>\nendobj\n");
    let off71 = pdf.len();
    pdf.extend_from_slice(b"71 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    let off72 = pdf.len();
    pdf.extend_from_slice(b"72 0 obj\n<< /Type /Dummy 1 >>\nendobj\n");
    let inc_xref = pdf.len();
    pdf.extend_from_slice(
        format!(
            "xref\n69 1\n{off69:010} 00001 n \n71 2\n{off71:010} 00000 n \n{off72:010} 00000 n \n\
             trailer\n<< /Size 73 /Root 69 1 R /Prev {base_xref} >>\nstartxref\n{inc_xref}\n%%EOF\n"
        )
        .as_bytes(),
    );
    std::fs::write(dir.join("signed.pdf"), &pdf).unwrap();

    let (code, stdout) = run(&dir, &["c2pa-multi-xref-needle"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("signed.pdf"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("c2pa-multi-xref-needle"),
        "must extract text rather than binary message: {stdout}"
    );

    let (code, stdout) = run(&dir, &["--filter", "producer:ReportLab", "--files"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("signed.pdf"), "stdout:\n{stdout}");
    assert!(!stdout.contains("other.txt"), "stdout:\n{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fixed_strings_with_multiple_e_patterns() {
    let dir = common::scratch("cli-fixed-multi-e");
    std::fs::write(
        dir.join("sample.txt"),
        "alpha a+b beta\ngamma aaaab delta\nepsilon c[d] zeta\n",
    )
    .unwrap();

    let (code, stdout) = run(&dir, &["-F", "-e", "a+b", "-e", "c[d]"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("alpha a+b beta"), "stdout:\n{stdout}");
    assert!(stdout.contains("epsilon c[d] zeta"), "stdout:\n{stdout}");
    assert!(
        !stdout.contains("aaaab"),
        "-F must escape every -e pattern: {stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn max_count_zero_and_trailing_context() {
    let dir = common::scratch("cli-max-count");
    std::fs::write(
        dir.join("lines.txt"),
        "match 1\nafter 1\nafter 2\nmatch 2\n",
    )
    .unwrap();

    let (code, stdout) = run(&dir, &["-m", "0", "match"]);
    assert_eq!(code, 1, "m=0 must exit 1, stdout:\n{stdout}");
    assert!(stdout.is_empty(), "m=0 must print nothing: {stdout}");

    let (code, stdout) = run(&dir, &["-n", "-m", "1", "-A", "2", "match"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("match 1"), "stdout:\n{stdout}");
    assert!(stdout.contains("after 1"), "stdout:\n{stdout}");
    assert!(stdout.contains("after 2"), "stdout:\n{stdout}");
    assert!(
        !stdout.contains("match 2"),
        "-m 1 must stop at one match line: {stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_matching_column_reports_per_match_offsets() {
    let dir = common::scratch("cli-only-col");
    std::fs::write(dir.join("line.txt"), "hit one hit two\n").unwrap();

    let (code, stdout) = run(&dir, &["-n", "-o", "--column", "hit"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains(":1:1:hit"), "stdout:\n{stdout}");
    assert!(stdout.contains(":1:9:hit"), "stdout:\n{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multiline_replace_spans_newline() {
    let dir = common::scratch("cli-multiline-replace");
    std::fs::write(dir.join("ml.txt"), "foo\nbar\nbaz\n").unwrap();

    let (code, stdout) = run(&dir, &["-U", "-r", "$1-$2", r"(foo)\n(bar)"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("foo-bar"), "stdout:\n{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn flag_order_overrides_for_heading_and_context() {
    let dir = common::scratch("cli-flag-order");
    std::fs::write(dir.join("a.txt"), "one\ntwo\nNEEDLE\nfour\nfive\n").unwrap();
    std::fs::write(dir.join("h.txt"), "NEEDLE first\nNEEDLE second\n").unwrap();

    let (code, stdout) = run(&dir, &["--no-heading", "--heading", "-n", "NEEDLE"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(
        stdout.lines().any(|l| l == "2:NEEDLE second"),
        "--heading last must omit path on second line of file: {stdout}"
    );

    let (code, stdout) = run(&dir, &["--heading", "--no-heading", "-n", "NEEDLE"]);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(
        stdout.lines().any(|l| l.ends_with("h.txt:2:NEEDLE second")),
        "--no-heading last must repeat path on every line: {stdout}"
    );

    let out = rgx()
        .args(["-C", "2", "-A", "1", "-n", "NEEDLE"])
        .arg(dir.join("a.txt"))
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert!(stdout.contains("1-one"), "-B from -C 2 missing: {stdout}");
    assert!(stdout.contains("4-four"), "-A 1 missing: {stdout}");
    assert!(
        !stdout.contains("5-five"),
        "-A 1 after -C 2 must cap after-context at 1: {stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn color_always_works_on_stdin() {
    use std::process::Stdio;
    let mut child = rgx()
        .args(["--color", "always", "needle"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"hello needle world\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains('\x1b'),
        "expected ANSI color escape: {stdout:?}"
    );
}

#[test]
fn serve_mcp_conflict_and_hanging_flag_exit_2() {
    let out = rgx().args(["--serve", "--mcp"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = rgx().args(["needle", "-r"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn facts_index_marks_modified_file_stale() {
    let dir = common::scratch("cli-facts-modified");
    let target = dir.join("changed.txt");
    std::fs::write(&target, "alpha\n").unwrap();

    let (code, _) = run(&dir, &["--facts-build"]);
    assert_eq!(code, 0);

    std::fs::write(&target, "alpha beta gamma changed length\n").unwrap();
    let out = rgx()
        .args(["--facts-index", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "modified file must be treated as stale: stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1 of 1 records are stale"),
        "stderr:\n{stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_dot_slash_binary_file_matches() {
    let dir = common::scratch("cli-dot-slash-bin");
    let mut bin = b"HEADER needle before nul".to_vec();
    bin.push(0);
    bin.extend_from_slice(b"TAIL");
    std::fs::write(dir.join("blob.bin"), &bin).unwrap();

    let out = rgx()
        .current_dir(&dir)
        .args(["needle", "./blob.bin"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "explicit ./blob.bin must behave as explicit binary path"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cpu_tier_prints_valid_tier_and_json() {
    let out = rgx().arg("--cpu-tier").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let plain = String::from_utf8_lossy(&out.stdout);
    let tier = plain.trim();
    assert!(
        matches!(tier, "portable" | "avx2" | "znver4"),
        "unexpected --cpu-tier output: {plain:?}"
    );

    let out_json = rgx().args(["--cpu-tier", "--json"]).output().unwrap();
    assert_eq!(out_json.status.code(), Some(0));
    let json = String::from_utf8_lossy(&out_json.stdout);
    assert!(
        json.contains(&format!("\"tier\":\"{tier}\"")),
        "json:\n{json}"
    );
    assert!(json.contains("\"os\":\""), "json:\n{json}");
    assert!(json.contains("\"arch\":\""), "json:\n{json}");
}

#[test]
fn short_help_is_concise_and_long_help_is_grouped() {
    let short_out = rgx().arg("-h").output().unwrap();
    assert_eq!(short_out.status.code(), Some(0));
    let short = String::from_utf8_lossy(&short_out.stdout);
    assert!(short.contains("Examples:\n"), "short:\n{short}");
    assert!(short.contains("Common Options:\n"), "short:\n{short}");
    assert!(
        !short.contains("formats:"),
        "short help leaked format list:\n{short}"
    );

    let long_out = rgx().arg("--help").output().unwrap();
    assert_eq!(long_out.status.code(), Some(0));
    let long = String::from_utf8_lossy(&long_out.stdout);
    assert!(long.contains("Search & Matching:\n"), "long:\n{long}");
    assert!(long.contains("Files & Filtering:\n"), "long:\n{long}");
    assert!(
        long.contains("Caching & Indexes (optional):\n"),
        "long:\n{long}"
    );
    assert!(
        !long.contains("formats:"),
        "long help leaked format list:\n{long}"
    );
    assert!(
        short.lines().count() < long.lines().count(),
        "-h ({}) should be shorter than --help ({})",
        short.lines().count(),
        long.lines().count()
    );

    let ver_out = rgx().arg("--version").output().unwrap();
    assert_eq!(ver_out.status.code(), Some(0));
    let ver = String::from_utf8_lossy(&ver_out.stdout);
    assert!(ver.contains("formats: "), "version:\n{ver}");
}

#[test]
fn formats_lists_grouped_categories_and_json() {
    let plain_out = rgx().arg("--formats").output().unwrap();
    assert_eq!(plain_out.status.code(), Some(0));
    let plain = String::from_utf8_lossy(&plain_out.stdout);
    assert!(
        plain.contains("Built-in readable formats"),
        "plain:\n{plain}"
    );
    assert!(plain.contains("Documents & Office"), "plain:\n{plain}");
    assert!(plain.contains("Archives & Disk Images"), "plain:\n{plain}");

    let json_out = rgx().args(["--formats", "--json"]).output().unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let json = String::from_utf8_lossy(&json_out.stdout);
    assert!(json.contains("\"total\":"), "json:\n{json}");
    assert!(json.contains("\"categories\":{"), "json:\n{json}");
    assert!(json.contains("\"pdf\""), "json:\n{json}");
}

#[test]
fn inspect_reports_adapter_facts_and_preview() {
    let dir = common::scratch("cli-inspect");
    let file = dir.join("notes.txt");
    std::fs::write(&file, "first line hello\nsecond line world\n").unwrap();

    let plain_out = rgx()
        .args(["--inspect", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(plain_out.status.code(), Some(0));
    let plain = String::from_utf8_lossy(&plain_out.stdout);
    assert!(plain.contains("Adapters: raw"), "plain:\n{plain}");
    assert!(
        plain.contains("Facts (usable with --filter):"),
        "plain:\n{plain}"
    );
    assert!(plain.contains("Text preview:\n"), "plain:\n{plain}");
    assert!(plain.contains("first line hello"), "plain:\n{plain}");

    let json_out = rgx()
        .args(["--inspect", file.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let json = String::from_utf8_lossy(&json_out.stdout);
    assert!(json.contains("\"adapters\":[\"raw\"]"), "json:\n{json}");
    assert!(json.contains("\"facts\":["), "json:\n{json}");
    assert!(json.contains("first line hello"), "json:\n{json}");

    let missing_out = rgx()
        .args(["--inspect", dir.join("missing.txt").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn chunk_semantic_section_bounds_and_json() {
    let dir = common::scratch("cli-semantic-chunk");
    let file = dir.join("doc.md");
    std::fs::write(
        &file,
        "# Intro\n\nneedle stays in intro\n\n# Conclusion\n\nunrelated ending line\n",
    )
    .unwrap();

    let out = rgx()
        .args(["--chunk", "2048", "needle", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[heading=Intro]"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("needle stays in intro"),
        "stdout:\n{stdout}"
    );
    assert!(
        !stdout.contains("unrelated ending line"),
        "chunk bled across section boundary:\n{stdout}"
    );

    let json_out = rgx()
        .args([
            "--chunk",
            "2048",
            "--json",
            "needle",
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let json = String::from_utf8_lossy(&json_out.stdout);
    assert!(json.contains("\"type\":\"chunk\""), "json:\n{json}");
    assert!(
        json.contains("\"section\":\"heading=Intro\""),
        "json:\n{json}"
    );
    assert!(json.contains("\"tokens\":"), "json:\n{json}");
    assert!(json.contains("\"score\":"), "json:\n{json}");
    assert!(!json.contains("\"type\":\"summary\""), "json:\n{json}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn max_tokens_ranks_and_caps_chunks() {
    let dir = common::scratch("cli-max-tokens");
    let dense = dir.join("dense.md");
    let sparse = dir.join("sparse.md");
    std::fs::write(&dense, "# Top\n\nalpha match\nalpha second\nalpha third\n").unwrap();
    let filler = "word ".repeat(80);
    std::fs::write(&sparse, format!("# Sparse\n\nalpha once {filler}\n")).unwrap();

    let out = rgx()
        .args([
            "--max-tokens",
            "15",
            "--json",
            "alpha",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|l| l.contains("dense.md")),
        "stdout:\n{stdout}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("sparse.md")),
        "oversized second chunk should be omitted by budget:\n{stdout}"
    );
    assert!(
        lines.last().is_some_and(
            |l| l.contains("\"type\":\"chunk_summary\"") && l.contains("\"max_tokens\":15")
        ),
        "stdout:\n{stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn outline_reports_sections_and_json() {
    let dir = common::scratch("cli-outline");
    let file = dir.join("guide.md");
    std::fs::write(
        &file,
        "# Overview\nFirst paragraph.\n\n## Usage\nSecond paragraph.\n",
    )
    .unwrap();

    let out = rgx()
        .args(["--outline", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[heading=Overview]"), "stdout:\n{stdout}");
    assert!(stdout.contains("[heading=Usage]"), "stdout:\n{stdout}");

    let json_out = rgx()
        .args(["--outline", file.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let json = String::from_utf8_lossy(&json_out.stdout);
    assert!(json.contains("\"sections\":["), "json:\n{json}");
    assert!(json.contains("heading=Overview"), "json:\n{json}");

    let missing_out = rgx()
        .args(["--outline", dir.join("missing.md").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_config_prints_client_snippets() {
    let claude = rgx()
        .args(["--mcp-config", "claude", "--mcp-root", "/tmp/demo-ws"])
        .output()
        .unwrap();
    assert_eq!(claude.status.code(), Some(0));
    let claude_out = String::from_utf8_lossy(&claude.stdout);
    assert!(claude_out.contains("\"mcpServers\""), "out:\n{claude_out}");
    assert!(claude_out.contains("/tmp/demo-ws"), "out:\n{claude_out}");

    let vscode = rgx().args(["--mcp-config", "vscode"]).output().unwrap();
    assert_eq!(vscode.status.code(), Some(0));
    let vscode_out = String::from_utf8_lossy(&vscode.stdout);
    assert!(vscode_out.contains("\"servers\""), "out:\n{vscode_out}");
    assert!(
        vscode_out.contains("\"type\": \"stdio\""),
        "out:\n{vscode_out}"
    );

    let codex = rgx().args(["--mcp-config", "codex"]).output().unwrap();
    assert_eq!(codex.status.code(), Some(0));
    let codex_out = String::from_utf8_lossy(&codex.stdout);
    assert!(codex_out.contains("[mcp_servers.rgx]"), "out:\n{codex_out}");

    let all_json = rgx().args(["--mcp-config", "--json"]).output().unwrap();
    assert_eq!(all_json.status.code(), Some(0));
    let all_out = String::from_utf8_lossy(&all_json.stdout);
    assert!(all_out.contains("\"claude\":"), "out:\n{all_out}");
    assert!(all_out.contains("\"codex\":{\"toml\":"), "out:\n{all_out}");
}

#[test]
fn serve_multi_search_runs_single_pass_with_array_compat() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = common::scratch("cli-serve-multi");
    let md = dir.join("a.md");
    let txt = dir.join("b.txt");
    std::fs::write(&md, "# SecOne\nalpha beta\n").unwrap();
    std::fs::write(&txt, "gamma line\n").unwrap();

    let mut child = rgx()
        .arg("--serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        let dir_esc = dir.to_string_lossy().replace('\\', "\\\\");
        writeln!(
            stdin,
            "{{\"multi_search\":[\"alpha\",\"gamma\"],\"paths\":[\"{dir_esc}\"]}}"
        )
        .unwrap();
        writeln!(stdin, "{{\"multi_search\":[]}}").unwrap();
        writeln!(stdin, "[\"beta\",\"{dir_esc}\"]").unwrap();
    }

    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"rgx\":\"ready\""), "stdout:\n{stdout}");
    assert!(
        stdout.contains("\"type\":\"multi_match\",\"pattern\":\"alpha\""),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("\"section\":\"heading=SecOne\""),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("\"type\":\"multi_match\",\"pattern\":\"gamma\""),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("\"seq\":2") && stdout.contains("\"status\":2"),
        "expected seq 2 error for empty multi_search:\n{stdout}"
    );
    assert!(
        stdout.contains("\"seq\":3") && stdout.contains("alpha beta"),
        "classic JSON array query should still work:\n{stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unrestricted_flags_override_gitignore_and_binary() {
    let dir = common::scratch("cli-unrestricted");
    std::fs::create_dir(dir.join(".git")).unwrap();
    std::fs::write(dir.join(".gitignore"), "ignored.txt\n").unwrap();
    std::fs::write(dir.join("ignored.txt"), "needle inside ignored\n").unwrap();
    std::fs::write(dir.join("bin.dat"), b"prefix\0needle_bin\n").unwrap();

    let default_out = rgx()
        .args(["needle", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(default_out.status.code(), Some(1));

    let u1 = rgx()
        .args(["-u", "needle", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(u1.status.code(), Some(0));
    let u1_out = String::from_utf8_lossy(&u1.stdout);
    assert!(u1_out.contains("needle inside ignored"), "u1:\n{u1_out}");
    assert!(
        !u1_out.contains("needle_bin"),
        "u1 should not dump binary:\n{u1_out}"
    );

    let u3 = rgx()
        .args(["-uuu", "needle_bin", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(u3.status.code(), Some(0));
    let u3_out = String::from_utf8_lossy(&u3.stdout);
    assert!(u3_out.contains("needle_bin"), "u3:\n{u3_out}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn iglob_matches_case_insensitively() {
    let dir = common::scratch("cli-iglob");
    std::fs::write(dir.join("REPORT.TXT"), "alpha hit\n").unwrap();
    std::fs::write(dir.join("README.TXT"), "alpha hit\n").unwrap();
    std::fs::write(dir.join("notes.md"), "alpha hit\n").unwrap();

    let out = rgx()
        .args([
            "--iglob",
            "*.txt",
            "--iglob",
            "!readme.*",
            "alpha",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("REPORT.TXT"), "stdout:\n{stdout}");
    assert!(!stdout.contains("README.TXT"), "stdout:\n{stdout}");
    assert!(!stdout.contains("notes.md"), "stdout:\n{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_patterns_flag_supports_multiple_fixed_and_empty_file() {
    let dir = common::scratch("cli-file-pats");
    let pats = dir.join("pats.txt");
    let empty_pats = dir.join("empty.txt");
    let hay = dir.join("hay.txt");
    std::fs::write(&pats, "first.lit\nsecond[item]\n").unwrap();
    std::fs::write(&empty_pats, "").unwrap();
    std::fs::write(&hay, "alpha firstXlit\nbeta second[item]\n").unwrap();

    let out = rgx()
        .args(["-F", "-f", pats.to_str().unwrap(), hay.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("second[item]"), "stdout:\n{stdout}");
    assert!(
        !stdout.contains("firstXlit"),
        "fixed -F should not treat '.' as wildcard:\n{stdout}"
    );

    let empty = rgx()
        .args(["-f", empty_pats.to_str().unwrap(), hay.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(empty.status.code(), Some(1));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn max_columns_omits_long_lines_and_keeps_short_lines() {
    let dir = common::scratch("cli-max-columns");
    let file = dir.join("lines.txt");
    let long_line = format!("needle {}", "x".repeat(200));
    std::fs::write(&file, format!("{long_line}\nshort needle line\n")).unwrap();

    let out = rgx()
        .args(["--max-columns", "40", "needle", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("[Omitted long matching line ("),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("short needle line"), "stdout:\n{stdout}");
    assert!(!stdout.contains(&"x".repeat(50)), "stdout:\n{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extract_outputs_text_and_json() {
    let dir = common::scratch("cli-extract");
    let file = dir.join("sample.json");
    std::fs::write(&file, "{\"k\":\"extracted_val\"}\n").unwrap();

    let plain = rgx()
        .args(["--extract", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(plain.status.code(), Some(0));
    let plain_out = String::from_utf8_lossy(&plain.stdout);
    assert!(plain_out.contains("extracted_val"), "plain:\n{plain_out}");

    let json = rgx()
        .args(["--extract", file.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(json.status.code(), Some(0));
    let json_out = String::from_utf8_lossy(&json.stdout);
    assert!(json_out.contains("\"units\":["), "json:\n{json_out}");
    assert!(json_out.contains("extracted_val"), "json:\n{json_out}");

    let missing = rgx()
        .args(["--extract", dir.join("nope.json").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_adapters_and_adapter_filter_flags() {
    let dir = common::scratch("cli-adapter-filter");
    let md = dir.join("note.md");
    std::fs::write(&md, "# Title\nhello_marker\n").unwrap();

    let only_markup = rgx()
        .args(["--adapter", "markup", "hello_marker", md.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(only_markup.status.code(), Some(0));

    let raw_only = rgx()
        .args(["--no-adapters", "hello_marker", md.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(raw_only.status.code(), Some(0));

    let bad_adapter = rgx()
        .args(["--adapter", "pdff", "hello", md.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_adapter.status.code(), Some(2));
    let err = String::from_utf8_lossy(&bad_adapter.stderr);
    assert!(
        err.contains("did you mean 'pdf'?"),
        "expected typo suggestion in:\n{err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_reports_environment_and_json() {
    let plain = rgx().arg("--doctor").output().unwrap();
    assert_eq!(plain.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&plain.stdout);
    assert!(stdout.contains("SIMD tier:"), "stdout:\n{stdout}");
    assert!(stdout.contains("Adapters:"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("Optional external tools:"),
        "stdout:\n{stdout}"
    );

    let json = rgx().args(["--doctor", "--json"]).output().unwrap();
    assert_eq!(json.status.code(), Some(0));
    let jout = String::from_utf8_lossy(&json.stdout);
    assert!(jout.contains("\"cpu_tier\":"), "jout:\n{jout}");
    assert!(jout.contains("\"optional_tools\":["), "jout:\n{jout}");
}

#[test]
fn typo_suggestions_for_flags_types_and_values() {
    let bad_flag = rgx().arg("--outlne").output().unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));
    let f_err = String::from_utf8_lossy(&bad_flag.stderr);
    assert!(f_err.contains("--outline"), "f_err:\n{f_err}");

    let bad_type = rgx().args(["-t", "pyton", "def", "."]).output().unwrap();
    assert_eq!(bad_type.status.code(), Some(2));
    let t_err = String::from_utf8_lossy(&bad_type.stderr);
    assert!(t_err.contains("did you mean 'python'?"), "t_err:\n{t_err}");

    let bad_cfg = rgx().args(["--mcp-config", "claud"]).output().unwrap();
    assert_eq!(bad_cfg.status.code(), Some(2));
    let c_err = String::from_utf8_lossy(&bad_cfg.stderr);
    assert!(c_err.contains("did you mean 'claude'?"), "c_err:\n{c_err}");
}

#[test]
fn mcp_config_uses_resolved_binary_path() {
    let out = rgx().args(["--mcp-config", "claude"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("//?/"), "stdout:\n{stdout}");
    assert!(
        !stdout.contains("\"command\": \"rgx\""),
        "expected resolved executable path:\n{stdout}"
    );
    if cfg!(windows) {
        assert!(stdout.contains(":/"), "stdout:\n{stdout}");
    } else {
        assert!(stdout.contains("\"command\": \"/"), "stdout:\n{stdout}");
    }
}
