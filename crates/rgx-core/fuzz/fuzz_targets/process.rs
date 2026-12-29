// SPDX-License-Identifier: AGPL-3.0-only

//! Coverage-guided fuzzing across all registered adapters (`cargo +nightly fuzz run process -- -max_total_time=300`).

#![no_main]

use libfuzzer_sys::fuzz_target;

fn adapters() -> Vec<Box<dyn rgx_core::Adapter>> {
    let mut v: Vec<Box<dyn rgx_core::Adapter>> = Vec::new();
    v.extend(rgx_adapters_archive::adapters());
    v.extend(rgx_adapters_office::adapters());
    v.extend(rgx_adapters_threed::adapters());
    v.extend(rgx_adapters_llm::adapters());
    v.extend(rgx_adapters_media::adapters());
    v.extend(rgx_adapters_tabular::adapters());
    v.extend(rgx_adapters_docs::adapters());
    v.extend(rgx_adapters_mail::adapters());
    v.extend(rgx_adapters_inspect::adapters());
    v.extend(rgx_adapters_pdf::adapters());
    v
}

/// Build the registry once and derive the deduplicated extension list from it.
fn parts() -> (&'static rgx_core::Registry, &'static [&'static str]) {
    static PARTS: std::sync::OnceLock<(rgx_core::Registry, Vec<&'static str>)> =
        std::sync::OnceLock::new();
    PARTS.get_or_init(|| {
        let v = adapters();
        let mut exts: Vec<&'static str> =
            v.iter().flat_map(|a| a.extensions().iter().copied()).collect();
        exts.sort_unstable();
        exts.dedup();
        (rgx_core::Registry::new(v), exts)
    });
    let (reg, exts) = PARTS.get().expect("the registry is built above");
    (reg, exts.as_slice())
}

fn registry() -> &'static rgx_core::Registry {
    parts().0
}

fn extensions() -> &'static [&'static str] {
    &parts().1
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let ctx = rgx_core::Ctx {
        max_depth: 4,
        max_members: 256,
        max_file_size: 1 << 20,
        filter: None,
        facts_sink: None,
    };
    // rotate extensions across runs: byte 0 picks, rest is the payload
    let exts = extensions();
    let ext = exts[data[0] as usize % exts.len()];
    let path = format!("fuzz/sample.{ext}");
    let mut out = Vec::new();
    rgx_core::process(registry(), &path, &data[1..], 0, &ctx, &mut out);
    // touch the output so unit extraction isn't dead-stripped
    std::hint::black_box(out.len());
});
