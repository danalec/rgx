// SPDX-License-Identifier: AGPL-3.0-only

//! `#![no_std]` word-run tokenizer for [`super::index`]: groups consecutive ASCII alphanumeric,
//! `_`, and non-ASCII (`>= 0x80`) UTF-8 bytes into tokens, with optional ASCII lowercasing.

use alloc::vec::Vec;

/// Whether a single byte starts or continues a wordy run.
#[inline]
pub fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// Lowercase an ASCII byte, leaving non-ASCII bytes unchanged.
#[inline]
pub fn ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

/// Split `text` into non-empty runs of [`is_word_byte`] bytes, lowercasing ASCII when `case_insensitive`.
pub fn tokens(text: &[u8], case_insensitive: bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for &b in text {
        if is_word_byte(b) {
            cur.push(if case_insensitive { ascii_lower(b) } else { b });
        } else if !cur.is_empty() {
            out.push(core::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Tokenize `text` into a single `Vec<u8>` where every emitted token is terminated by `0x1f`.
pub fn tokens_join(text: &[u8], case_insensitive: bool) -> Vec<u8> {
    let mut total = 0usize;
    let mut wordy_run = false;
    for &b in text {
        if is_word_byte(b) {
            total += 1;
            wordy_run = true;
        } else if wordy_run {
            total += 1;
            wordy_run = false;
        }
    }
    if wordy_run {
        total += 1;
    }
    let mut out = Vec::with_capacity(total);
    for &b in text {
        if is_word_byte(b) {
            out.push(if case_insensitive { ascii_lower(b) } else { b });
        } else if !out.is_empty() && out.last() != Some(&0x1f) {
            out.push(0x1f);
        }
    }
    if !out.is_empty() && out.last() != Some(&0x1f) {
        out.push(0x1f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_words_split_on_punct() {
        assert_eq!(
            tokens(b"foo, bar; baz", false),
            vec![b"foo".to_vec(), b"bar".to_vec(), b"baz".to_vec()]
        );
    }

    #[test]
    fn underscores_and_digits_are_wordy() {
        assert_eq!(
            tokens(b"foo_bar123 baz", false),
            vec![b"foo_bar123".to_vec(), b"baz".to_vec()]
        );
    }

    #[test]
    fn utf8_runs_stay_together() {
        let toks = tokens(b"caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC", false);
        assert_eq!(
            toks,
            vec![
                b"caf\xc3\xa9".to_vec(),
                b"\xe6\x97\xa5\xe6\x9c\xac".to_vec()
            ]
        );
    }

    #[test]
    fn case_insensitive_lowers_ascii_only() {
        let toks = tokens(b"FOO caf\xC3\xA9 BAR", true);
        assert_eq!(
            toks,
            vec![b"foo".to_vec(), b"caf\xc3\xa9".to_vec(), b"bar".to_vec()]
        );
    }

    #[test]
    fn empty_text_yields_no_tokens() {
        assert!(tokens(b"", false).is_empty());
        assert!(tokens(b"   ", false).is_empty());
        assert!(tokens(b"---", false).is_empty());
    }

    #[test]
    fn tokens_join_inserts_unit_separators() {
        let joined = tokens_join(b"foo bar baz", false);
        assert_eq!(joined, b"foo\x1fbar\x1fbaz\x1f");
    }
}
