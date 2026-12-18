// SPDX-License-Identifier: Apache-2.0

//! Adapter registry construction and configuration.

use rgx_core::{Registry, Result};

use crate::cli;
use crate::cli_args::Args;

pub(crate) fn all_adapters() -> Vec<Box<dyn rgx_core::Adapter>> {
    // `mut` only when an adapter feature extends the vec — engine-only
    // builds would trip unused_mut without the allow
    #[allow(unused_mut)]
    let mut v: Vec<Box<dyn rgx_core::Adapter>> = Vec::new();
    #[cfg(any(
        feature = "format-zip",
        feature = "format-7z",
        feature = "format-tar",
        feature = "format-cpio",
        feature = "format-ar",
        feature = "format-git-pack",
        feature = "format-git-bundle",
        feature = "format-svn-dump",
        feature = "format-decompress",
        feature = "format-rar",
        feature = "format-pgdump",
        feature = "format-borg",
        feature = "format-iso9660",
        feature = "format-img",
        feature = "format-applefs",
        feature = "format-vhd",
        feature = "format-vhdx",
        feature = "format-qcow2",
        feature = "format-vmdk",
        feature = "format-vdi",
        feature = "format-wim",
        feature = "format-erofs",
        feature = "format-squashfs",
    ))]
    v.extend(rgx_adapters_archive::adapters());
    #[cfg(any(
        feature = "format-office",
        feature = "format-rtf",
        feature = "format-doc",
        feature = "format-ppt",
        feature = "format-xls",
        feature = "format-tex",
        feature = "format-visio",
        feature = "format-markup",
        feature = "format-abiword",
        feature = "format-hwp-raw",
        feature = "format-wordperfect",
    ))]
    v.extend(rgx_adapters_office::adapters());
    #[cfg(any(
        feature = "format-glb",
        feature = "format-stl",
        feature = "format-ply",
        feature = "format-fbx",
        feature = "format-pcd",
        feature = "format-las",
        feature = "format-vtk",
        feature = "format-blend",
        feature = "format-3ds",
        feature = "format-nifti",
        feature = "format-mrc",
        feature = "format-usd",
    ))]
    v.extend(rgx_adapters_threed::adapters());
    #[cfg(any(
        feature = "format-gguf",
        feature = "format-safetensors",
        feature = "format-onnx",
        feature = "format-tflite",
        feature = "format-coreml",
        feature = "format-sentencepiece",
        feature = "format-npy",
        feature = "format-protobuf",
        feature = "format-tiktoken",
        feature = "format-keras",
        feature = "format-torch",
        feature = "format-pickle",
    ))]
    v.extend(rgx_adapters_llm::adapters());
    #[cfg(any(
        feature = "format-exif",
        feature = "format-tiff",
        feature = "format-gif",
        feature = "format-bmp",
        feature = "format-psd",
        feature = "format-jpeg2000",
        feature = "format-jpegxl",
        feature = "format-openexr",
        feature = "format-avi",
        feature = "format-asf",
        feature = "format-flv",
        feature = "format-mpeg",
        feature = "format-audiotags",
        feature = "format-fits",
        feature = "format-dicom",
        feature = "format-font",
        feature = "format-woff",
        feature = "format-mobi",
        feature = "format-videotags",
    ))]
    v.extend(rgx_adapters_media::adapters());
    #[cfg(any(
        feature = "format-sqlite",
        feature = "format-duckdb",
        feature = "format-foxpro",
        feature = "format-dbf",
        feature = "format-slk",
        feature = "format-dif",
        feature = "format-lotus123",
        feature = "format-mdb",
        feature = "format-lmdb",
        feature = "format-shp",
        feature = "format-parquet",
        feature = "format-eri",
        feature = "format-mat",
        feature = "format-netcdf",
        feature = "format-arrow",
        feature = "format-hdf5",
        feature = "format-bson",
        feature = "format-redis-rdb",
        feature = "format-redis-aof",
        feature = "format-leveldb",
        feature = "format-zarr",
        feature = "format-cbor",
        feature = "format-msgpack",
        feature = "format-flatgeobuf",
        feature = "format-sourcemap",
        feature = "format-har",
        feature = "format-sarif",
        feature = "format-geojson",
    ))]
    v.extend(rgx_adapters_tabular::adapters());
    // the pdf adapter is the full upstream reader: classic xref + xref streams
    // + ObjStm + CID fonts, in-process — no external fallback
    #[cfg(feature = "format-pdf")]
    v.extend(rgx_adapters_pdf::adapters());
    #[cfg(any(feature = "format-soffice", feature = "format-ocr",))]
    v.extend(rgx_adapters_docs::adapters());
    #[cfg(any(
        feature = "format-mbox",
        feature = "format-eml",
        feature = "format-msg",
        feature = "format-emlx",
        feature = "format-pst",
        feature = "format-wab",
        feature = "format-mmdf",
        feature = "format-msf",
        feature = "format-mailbox-index",
    ))]
    v.extend(rgx_adapters_mail::adapters());
    // forensic triage: registered last — it is the fallback for generic
    // binary extensions (.bin/.dat/…), after torch/zip/etc. had their say
    #[cfg(any(
        feature = "format-pe-resources",
        feature = "format-inspect",
        feature = "format-macho-strings",
        feature = "format-elf-provenance",
        feature = "format-dex-strings",
        feature = "format-wasm",
        feature = "format-wasm-meta",
        feature = "format-lnk",
        feature = "format-x509",
        feature = "format-ole2-compound",
        feature = "format-bplist",
        feature = "format-tiff-pages",
        feature = "format-djvu",
        feature = "format-isobmff",
        feature = "format-dwg",
        feature = "format-parasolid-xt",
        feature = "format-acis-sab",
        feature = "format-rvt",
        feature = "format-dgn",
        feature = "format-dxf",
        feature = "format-step",
        feature = "format-iges",
        feature = "format-acis-sat",
        feature = "format-stl-ascii",
        feature = "format-cgm",
        feature = "format-cals",
        feature = "format-edmics-c4",
        feature = "format-plt",
        feature = "format-grib",
        feature = "format-bufr",
        feature = "format-segy",
        feature = "format-root",
        feature = "format-n5",
        feature = "format-firebird",
        feature = "format-bam",
        feature = "format-bcf",
        feature = "format-cram",
        feature = "format-sam",
        feature = "format-fasta",
        feature = "format-fastq",
        feature = "format-vcf",
        feature = "format-gff",
        feature = "format-pdb",
        feature = "format-mmcif",
        feature = "format-class",
        feature = "format-pyc",
        feature = "format-pcap",
        feature = "format-evtx",
        feature = "format-journal",
        feature = "format-dot",
    ))]
    v.extend(rgx_adapters_inspect::adapters());
    v
}

pub(crate) fn registry() -> Registry {
    Registry::with_extra_claims(all_adapters(), extra_claims())
}

pub(crate) fn build_registry_for_args(args: &Args) -> Result<Registry> {
    if args.no_adapters || (args.list_files && args.filter.is_none()) {
        return Ok(Registry::new(Vec::new()));
    }
    if args.adapters.is_empty() {
        return Ok(registry());
    }
    let all = all_adapters();
    let known: Vec<&'static str> = all.iter().map(|a| a.name()).collect();
    for req in &args.adapters {
        if !known.iter().any(|k| k.eq_ignore_ascii_case(req)) {
            let hint = cli::suggest_closest(req, known.iter().copied())
                .map(|s| format!(" (did you mean '{s}'?)"))
                .unwrap_or_default();
            rgx_core::bail!(
                "unknown adapter '{req}'{hint}; run `rgx --formats` to list available adapters"
            );
        }
    }
    let filtered: Vec<Box<dyn rgx_core::Adapter>> = all
        .into_iter()
        .filter(|a| {
            args.adapters
                .iter()
                .any(|r| a.name().eq_ignore_ascii_case(r))
        })
        .collect();
    Ok(Registry::with_extra_claims(filtered, extra_claims()))
}

/// Extra `(adapter, extension)` claims the user asked for, read once.
///
/// `RGX_CLAIM_EXT=inspect:o` puts `.o` back the way it was before the
/// default changed, and `inspect:o,inspect:objbin` adds several. It is an env
/// var rather than a flag because the set is per-invocation policy about what
/// to READ, which is what every other `RGX_*` in this table is, and because a
/// new flag would need a completion entry, a man-page line and an rg-compat
/// argument before it could be called done. `--type-add` cannot do this job:
/// it filters the walk, it does not decide which adapter claims a file.
///
/// A claim naming an adapter that is not compiled in is ignored rather than an
/// error, so the same value works across a `--no-default-features` build.
pub(crate) fn extra_claims() -> &'static [(&'static str, &'static str)] {
    static CLAIMS: std::sync::OnceLock<Vec<(&'static str, &'static str)>> =
        std::sync::OnceLock::new();
    CLAIMS.get_or_init(|| {
        let mut out = Vec::new();
        let Ok(spec) = std::env::var("RGX_CLAIM_EXT") else {
            return out;
        };
        for item in spec.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((adapter, ext)) = item.split_once(':') else {
                continue;
            };
            let (adapter, ext) = (adapter.trim(), ext.trim().trim_start_matches('.'));
            if adapter.is_empty() || ext.is_empty() {
                continue;
            }
            // Leaked once into `OnceLock`; bounded by the entries in one environment variable.
            out.push((
                Box::leak(adapter.to_string().into_boxed_str()),
                Box::leak(ext.to_string().into_boxed_str()),
            ));
        }
        out
    })
}

#[cfg(feature = "adapters-archive")]
pub(crate) fn apply_env_archive_budget() {
    use crate::cli_args::parse_size;
    let def = rgx_core::Ctx::default();
    let members = std::env::var("RGX_MAX_MEMBERS")
        .ok()
        .and_then(|v| parse_size(v.trim()).ok())
        .filter(|v| *v > 0)
        .map(|v| (v as usize).max(2))
        .unwrap_or(def.max_members);
    let bytes = std::env::var("RGX_MAX_MEMBER_BYTES")
        .ok()
        .and_then(|v| parse_size(v.trim()).ok())
        .filter(|v| *v > 0)
        .unwrap_or(def.max_file_size as u64);
    if members != def.max_members || bytes != def.max_file_size as u64 {
        rgx_adapters_archive::budget::set_budget(rgx_adapters_archive::budget::Budget {
            members,
            bytes,
        });
    }
}
