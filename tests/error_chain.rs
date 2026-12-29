// SPDX-License-Identifier: AGPL-3.0-only

//! Verifies that adapter extraction errors emit a single-line `[rgx: adapter]`
//! note preserving context chains while keeping the file's raw bytes searchable.

use rgx_core::{Adapter, Context, Ctx, Outcome, Registry};

struct Boom;
impl Adapter for Boom {
    fn name(&self) -> &'static str {
        "boom"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["boom"]
    }
    fn extract(&self, _data: &[u8], _path: &str) -> rgx_core::Result<Outcome> {
        let inner: std::io::Result<()> = Err(std::io::Error::other("disk on fire"));
        inner.context("while reading the header")?;
        Ok(Outcome::Text(b"unreachable".to_vec()))
    }
}

#[test]
fn adapter_failure_note_keeps_the_context_message() {
    let reg = Registry::new(vec![Box::new(Boom)]);
    let ctx = Ctx::default();
    let mut out = Vec::new();
    rgx_core::process(&reg, "x.boom", b"payload", 0, &ctx, &mut out);

    let note = out
        .iter()
        .find(|f| f.via == "boom")
        .map(|f| String::from_utf8_lossy(&f.bytes).into_owned())
        .expect("the failing adapter must still produce a record");

    assert!(
        note.starts_with("[rgx: adapter 'boom' failed: "),
        "unexpected note shape: {note}"
    );
    assert!(
        note.contains("while reading the header"),
        "the context message must survive: {note}"
    );
    assert!(
        note.contains("disk on fire"),
        "the cause must be in the chain: {note}"
    );
    assert_eq!(
        note.trim_end().lines().count(),
        1,
        "note must be one line: {note}"
    );
}

#[test]
fn a_failed_adapter_does_not_take_the_file_out_of_the_corpus() {
    let reg = Registry::new(vec![Box::new(Boom)]);
    let ctx = Ctx::default();
    let mut out = Vec::new();
    rgx_core::process(
        &reg,
        "x.boom",
        b"the payload is still here\n",
        0,
        &ctx,
        &mut out,
    );

    assert!(
        out.iter()
            .any(|f| f.via == "boom" && f.bytes.starts_with(b"[rgx: adapter")),
        "the note must still be there:\n{out:?}"
    );
    let raw = out
        .iter()
        .find(|f| f.via == "raw")
        .unwrap_or_else(|| panic!("the file's own bytes must survive the note:\n{out:?}"));
    assert_eq!(
        raw.bytes, b"the payload is still here\n",
        "the raw unit must be the file, byte for byte"
    );
    // both units carry the same path: they are two views of one file, and the
    // searcher reads both, so nothing in the file becomes unreachable
    assert_eq!(out[0].path, out[1].path, "{out:?}");
}
