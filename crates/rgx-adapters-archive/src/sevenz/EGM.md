# sevenz

## Overview

In-process 7z container reader (`#![no_std]` + `alloc`), independently
implemented from `7zFormat.txt` over `rgx_core::compress`'s clean-room
decoders (`LzmaDecoder`, `DeflateDecoder`, `Bzip2Decoder`, `crc32`, and
`CompressError`). Decoder semantics are format-faithful: signature header CRC,
raw and encoded headers, bind-pair coder chains (Copy, LZMA1, LZMA2, Deflate,
BZip2, Delta, x86 BCJ), the UTF-16LE file table, sub-streams and per-entry
CRC verification. AES-256, PPMd and non-x86 BCJ filters report an honest
`CompressError::Unsupported` rather than silently mis-decoding.

All redundant encoder/codec files (`deflate`, `lzma`, `bzip2`, `bwt`,
`huffman`, `lz77`, `crc32`, `error`, `graph_mode`, `isa_huffman`, `isa_icf`)
and the `isa-huffman` feature were removed in favor of calling
`rgx_core::compress` directly.

## Interface
- `pub mod sevenz` — container parser module (`SevenzArchive`, `SevenzFile`, and `#[cfg(test)] pub(crate) fn take_folder_decodes() -> usize`).
- `pub use sevenz::{SevenzArchive, SevenzFile}` — re-exported container surface: `SevenzArchive::parse(data: &'a [u8]) -> CompressResult<Self>`, `files(&self) -> &[SevenzFile]`, `folder_count(&self) -> usize`, `stream_of(&self, index: usize) -> Option<(usize, usize)>`, `folder_output(&self, folder_idx: usize) -> CompressResult<Vec<u8>>`, `folder_unpack_size(&self, folder_idx: usize) -> CompressResult<u64>`, `substream_bytes(&self, folder_idx: usize, sub_idx: usize, folder_out: &[u8]) -> CompressResult<Vec<u8>>`, `extract(&self, index: usize) -> CompressResult<Vec<u8>>`, `index_of_name(&self, name: &str) -> Option<usize>`.

## Invariants
- The signature header's own CRC is verified before anything else is read, and every entry's CRC is verified against the unpacked payload when the archive records one.
- AES-256, PPMd and non-x86 BCJ filters are refused with `CompressError::Unsupported`.
- A 7z folder is decoded whole, and the number of folder decodes is counted per thread under `#[cfg(test)]` so tests verify one decode per folder regardless of how many files the folder holds.

## Side Effects
- Reads only the byte slice handed in; the module opens no files, spawns no processes and takes no locks outside `#[cfg(test)]` instrumentation.
- Allocates the unpacked folder output and header structures; a folder's expansion is bounded by the caller.
- Nothing is written to disk and no state survives the call.

## Verification
- Run: `cargo test --release --locked --workspace`
