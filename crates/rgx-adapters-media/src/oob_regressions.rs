// SPDX-License-Identifier: AGPL-3.0-only

//! Out-of-bounds regression tests for truncated TTC (`ttcf`) and zero-header-length MOBI inputs.

use super::*;
#[cfg(feature = "font")]
use alloc::vec::Vec;

#[cfg(feature = "font")]
#[test]
fn a_ttcf_with_no_offset_table_does_not_panic() {
    let mut f = Vec::new();
    f.extend_from_slice(b"ttcf"); // 0..4   tag
    f.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // 4..8   version
    f.extend_from_slice(&1u32.to_be_bytes()); // 8..12  numFonts = 1
    assert_eq!(f.len(), 12, "the whole input is the trigger");

    let mut out = String::new();
    let _ = walk_sfnt(&f, 0, &mut out, 0);
}

#[cfg(feature = "font")]
#[test]
fn a_ttcf_whose_offset_table_is_truncated_does_not_panic() {
    let mut f = Vec::new();
    f.extend_from_slice(b"ttcf");
    f.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    f.extend_from_slice(&4u32.to_be_bytes()); // claim 4 fonts
    f.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // one entry, absurd
    assert_eq!(f.len(), 16);

    let mut out = String::new();
    let _ = walk_sfnt(&f, 0, &mut out, 0);
}

#[cfg(feature = "mobi")]
#[test]
fn a_mobi_record_with_a_zero_declared_header_length_does_not_panic() {
    let mut d = vec![0u8; 94];

    // PalmDOC database header: name (32), attributes (2), version (2), ...,
    // numRecords at 76.
    d[76..78].copy_from_slice(&2u16.to_be_bytes()); // numRecords = 2
    // Record info entries start at 78: rec0 offset, rec0 attributes, rec1 ...
    d[78..82].copy_from_slice(&100u32.to_be_bytes()); // rec0 = 100
    d[86..90].copy_from_slice(&136u32.to_be_bytes()); // rec1 = 136
    let mut d = {
        let mut v = d;
        v.resize(200, 0);
        v
    };
    d[100 + 16..100 + 20].copy_from_slice(b"MOBI");
    d[100 + 20..100 + 24].copy_from_slice(&0u32.to_be_bytes()); // header_len = 0

    assert!(
        Mobi.extract(&d, "book.mobi").is_err(),
        "a crafted book should decline, not abort"
    );
}
