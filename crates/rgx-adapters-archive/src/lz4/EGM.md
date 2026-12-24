# lz4

## Overview

LZ4 block, frame, and legacy container decoder (`lz4.rs`). Reads the standard
LZ4 frame format (`0x184D2204`) and deprecated legacy container (`0x184C2102`),
delegating raw block decompression (`decompress_into` / `decompress_linked_into`)
to `rgx_core::compress::lz4::Lz4Decoder` and re-exporting
`rgx_core::compress::error`.

## Interface
- `pub use lz4::Lz4Decoder` — re-exported at `lz4` root.
- `pub use rgx_core::compress::error` — shared `CompressError` / `CompressResult`.
- `pub struct Lz4Decoder` — `new()`, `decode_block(&self, input: &[u8]) -> CompressResult<Vec<u8>>`, `decode_block_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded>`, `decode(&self, input: &[u8]) -> CompressResult<Vec<u8>>`, `decode_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded>`, `decode_legacy(&self, input: &[u8]) -> CompressResult<Vec<u8>>`, `decode_legacy_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded>`, `decode_auto(&self, input: &[u8]) -> CompressResult<Vec<u8>>`, `decode_auto_bounded(&self, input: &[u8], limit: u64) -> CompressResult<Bounded>`, `is_legacy(input: &[u8]) -> bool`.
- `pub const LZ4_MAGIC: u32 = 0x184D_2204`, `pub const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102`, `pub const LZ4_LEGACY_BLOCK_MAX_COMPRESSED: usize = 8 MiB + 8 MiB/255 + 16`.

## Invariants
- Standard frames read each block size from bits 0..30 (bit 31 marks stored uncompressed) and terminate cleanly on a zero end mark.
- Dependent (`!independent_blocks`) and legacy blocks resolve matches into the running frame output via `rgx_core::compress::lz4::Lz4Decoder::decompress_linked_into`; independent blocks use `decompress_into`.
- Per-block XXH32 checksums (FLG bit 4) are verified over stored block bytes.
- Bounded entry points cap expansion through `rgx_core::compress::cap::OutputCap`.

## Side Effects
- Reads only the byte slice handed in; allocates the decoded output bounded by `limit`.

## Verification
- Run: `cargo test --release --locked --workspace`
