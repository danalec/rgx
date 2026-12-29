// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end tests for Zarr v2 directory arrays and `.zarray` metadata.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;

fn rgx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rgx"))
}

fn temp() -> PathBuf {
    common::scratch("zarr")
}

/// Writes a Zarr v2 `.zarray` manifest and zlib-compressed `<f8` chunk files.
fn array(dir: &Path, shape: [usize; 2], chunks: [usize; 2], values: &[f64]) {
    let manifest = format!(
        "{{\n    \"zarr_format\": 2,\n    \"shape\": [{s0}, {s1}],\n    \"chunks\": [{c0}, {c1}],\n    \"dtype\": \"<f8\",\n    \"compressor\": {{\"id\": \"zlib\", \"level\": 1}},\n    \"fill_value\": 0,\n    \"order\": \"C\",\n    \"filters\": null\n}}\n",
        s0 = shape[0],
        s1 = shape[1],
        c0 = chunks[0],
        c1 = chunks[1]
    );
    std::fs::write(dir.join(".zarray"), manifest).unwrap();

    for ci in 0..shape[0].div_ceil(chunks[0]) {
        for cj in 0..shape[1].div_ceil(chunks[1]) {
            let mut raw = Vec::new();
            for i in 0..chunks[0] {
                for j in 0..chunks[1] {
                    let row = ci * chunks[0] + i;
                    let col = cj * chunks[1] + j;
                    let v = values[row * shape[1] + col];
                    raw.extend_from_slice(&v.to_le_bytes());
                }
            }
            let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(&raw).unwrap();
            let blob = enc.finish().unwrap();
            std::fs::write(dir.join(format!("{ci}.{cj}")), blob).unwrap();
        }
    }
}

fn found(dir: &Path, args: &[&str], needle: &str) -> (String, bool) {
    let out = rgx()
        .args(args)
        .arg("-a")
        .arg(needle)
        .arg(dir)
        .output()
        .expect("rgx runs");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.success(),
    )
}

fn array4() -> (PathBuf, Vec<f64>) {
    let dir = temp();
    let values: Vec<f64> = (0..16).map(|i| i as f64).collect();
    array(&dir, [4, 4], [2, 2], &values);
    (dir, values)
}

#[test]
fn the_values_of_a_zarr_array_are_searchable() {
    let (dir, _) = array4();
    let (out, matched) = found(&dir, &[], "4.0");
    assert!(matched, "{out}");
    assert!(out.contains("chunk 0.0: 0.0 1.0 4.0 5.0"), "{out}");
    assert!(out.contains("chunk 1.1: 10.0 11.0 14.0 15.0"), "{out}");
}

#[test]
fn the_manifest_is_still_there_to_be_searched() {
    let (dir, _) = array4();
    let (out, matched) = found(&dir, &[], "zarr_format");
    assert!(matched, "{out}");
    assert!(out.contains("\"zarr_format\": 2"), "{out}");
}

#[test]
fn the_manifest_is_a_dotfile_and_the_default_reads_it() {
    let (dir, _) = array4();
    let (out, matched) = found(&dir, &[], "chunk 0.0");
    assert!(matched, "{out}");
    assert!(out.contains(".zarray"), "{out}");
    let (out, matched) = found(&dir, &["--no-hidden"], "chunk 0.0");
    assert!(!matched, "{out}");
    assert!(!out.contains(".zarray"), "{out}");
}

#[test]
fn the_array_can_be_named_by_its_facts() {
    let (dir, _) = array4();
    let (out, matched) = found(&dir, &["--filter", "zarr.compressor:zlib"], "chunk 1.1");
    assert!(matched, "{out}");
    assert!(out.contains("chunk 1.1"), "{out}");
    let (out, matched) = found(&dir, &["--filter", "zarr.compressor:blosc"], "chunk 1.1");
    assert!(!matched, "{out}");
}
