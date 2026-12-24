// SPDX-License-Identifier: AGPL-3.0-only

//! Burrows-Wheeler transform, move-to-front (MTF), and zero-run RLE helpers for bzip2.

#[cfg(any(test, feature = "encoders"))]
use alloc::vec;
use alloc::vec::Vec;

/// Burrows-Wheeler transform of cyclic rotations.
#[derive(Debug, Default)]
pub struct Bwt;

impl Bwt {
    pub fn new() -> Self {
        Self
    }

    /// Forward BWT returning `(last_column, original_index)`.
    #[cfg(any(test, feature = "encoders"))]
    pub fn transform(&mut self, data: &[u8]) -> (Vec<u8>, usize) {
        if data.is_empty() {
            return (Vec::new(), 0);
        }
        let n = data.len();
        let order = sorted_rotations(data);

        let mut original_index = 0;
        let mut output = Vec::with_capacity(n);
        for (i, &start) in order.iter().enumerate() {
            if start == 0 {
                original_index = i;
            }
            output.push(data[(start + n - 1) % n]);
        }
        (output, original_index)
    }

    /// Inverse BWT via LF-mapping; returns empty output if `original_index >= data.len()`.
    pub fn inverse(&mut self, data: &[u8], original_index: usize) -> Vec<u8> {
        let mut map = Vec::new();
        let mut output = Vec::new();
        self.inverse_into(data, original_index, &mut map, &mut output);
        output
    }

    /// Reusable-buffer form of [`Self::inverse`], clearing and refilling
    /// `output` using `map` as scratch space so multi-block callers allocate once.
    pub fn inverse_into(
        &mut self,
        data: &[u8],
        original_index: usize,
        map: &mut Vec<u32>,
        output: &mut Vec<u8>,
    ) {
        output.clear();
        if data.is_empty() {
            return;
        }
        let n = data.len();
        if original_index >= n {
            return;
        }
        debug_assert!(n <= u32::MAX as usize);

        // Build cumulative byte counts `starts[b]` to compute LF-mapping `starts[b] + rank`.
        let mut starts = [0u32; 256];
        for &b in data {
            starts[b as usize] += 1;
        }
        let mut total = 0u32;
        for slot in starts.iter_mut() {
            let count = *slot;
            *slot = total;
            total += count;
        }
        output.resize(n, 0);
        map.clear();
        map.resize(n, 0);
        if n <= (1 << 24) {
            for (slot, &b) in data.iter().enumerate() {
                let b_idx = b as usize;
                let lf = starts[b_idx];
                starts[b_idx] = lf + 1;
                map[slot] = (lf << 8) | u32::from(b);
            }
            let mut row = original_index;
            let mut slot = n;
            while slot > 0 {
                slot -= 1;
                let entry = map[row];
                output[slot] = entry as u8;
                row = (entry >> 8) as usize;
            }
        } else {
            for (slot, &b) in data.iter().enumerate() {
                let b_idx = b as usize;
                let lf = starts[b_idx];
                starts[b_idx] = lf + 1;
                map[slot] = lf;
            }
            let mut row = original_index as u32;
            let mut slot = n;
            while slot > 0 {
                slot -= 1;
                output[slot] = data[row as usize];
                row = map[row as usize];
            }
        }
    }
}

// Prefix-doubling cyclic rotation sort via paired stable counting sorts in O(n log n).
#[cfg(any(test, feature = "encoders"))]
fn sorted_rotations(data: &[u8]) -> Vec<usize> {
    let n = data.len();
    let mut rank: Vec<u32> = data.iter().map(|&b| b as u32).collect();
    let mut order: Vec<usize> = (0..n).collect();
    count_sort_by(&mut order, |i| rank[i], 256);
    rerank(&mut rank, &order, n);

    let mut k = 1usize;
    while k < n {
        if rank[order[n - 1]] == (n - 1) as u32 {
            break;
        }
        count_sort_by(&mut order, |i| rank[(i + k) % n], n + 1);
        count_sort_by(&mut order, |i| rank[i], n + 1);
        rerank(&mut rank, &order, k);
        k *= 2;
    }
    order
}

#[cfg(any(test, feature = "encoders"))]
fn count_sort_by(order: &mut [usize], key: impl Fn(usize) -> u32, range: usize) {
    let n = order.len();
    let mut counts = vec![0u32; range];
    for &i in order.iter() {
        counts[key(i) as usize] += 1;
    }
    let mut total = 0u32;
    for c in counts.iter_mut() {
        let count = *c;
        *c = total;
        total += count;
    }
    let mut sorted = vec![0usize; n];
    for &i in order.iter() {
        let slot = &mut counts[key(i) as usize];
        sorted[*slot as usize] = i;
        *slot += 1;
    }
    order.copy_from_slice(&sorted);
}

#[cfg(any(test, feature = "encoders"))]
fn rerank(rank: &mut Vec<u32>, order: &[usize], half: usize) {
    let n = order.len();
    let mut next = vec![0u32; n];
    next[order[0]] = 0;
    let mut level = 0u32;
    for w in order.windows(2) {
        let (a, b) = (w[0], w[1]);
        if rank[a] != rank[b] || rank[(a + half) % n] != rank[(b + half) % n] {
            level += 1;
        }
        next[b] = level;
    }
    *rank = next;
}

#[cfg(any(test, feature = "encoders"))]
#[derive(Debug)]
pub struct MtfEncoder {
    table: [u8; 256],
}

#[cfg(any(test, feature = "encoders"))]
impl Default for MtfEncoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "encoders"))]
impl MtfEncoder {
    pub fn new() -> Self {
        let mut table = [0u8; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            *slot = i as u8;
        }
        Self { table }
    }

    pub fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            let pos = self.table.iter().position(|&x| x == b).unwrap_or(0);
            self.move_to_front(pos);
            self.table[0] = b;
            out.push(pos as u8);
        }
        out
    }

    pub fn decode(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &pos in data {
            let b = self.table[pos as usize];
            self.move_to_front(pos as usize);
            self.table[0] = b;
            out.push(b);
        }
        out
    }

    pub fn reset(&mut self) {
        for (i, slot) in self.table.iter_mut().enumerate() {
            *slot = i as u8;
        }
    }

    fn move_to_front(&mut self, pos: usize) {
        self.table.copy_within(0..pos, 1);
    }
}

/// Run-length encoding of zero runs, the coder bzip2 applies after MTF.
#[derive(Debug, Default)]
pub struct Rle;

impl Rle {
    /// Encode runs of zeros.
    ///
    /// A zero run uses values 0-254 (run length minus one); a non-zero
    /// byte is an escape (255) followed by the byte.
    #[cfg(any(test, feature = "encoders"))]
    pub fn encode(data: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(data.len());
        let mut i = 0;
        while i < data.len() {
            if data[i] == 0 {
                let mut count = 0usize;
                while i < data.len() && data[i] == 0 && count < 255 {
                    count += 1;
                    i += 1;
                }
                output.push((count - 1) as u8);
            } else {
                output.push(255);
                output.push(data[i]);
                i += 1;
            }
        }
        output
    }

    /// Decode runs of zeros. A trailing escape with nothing after it
    /// simply ends the stream.
    pub fn decode(data: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(data.len());
        let mut i = 0;
        while i < data.len() {
            if data[i] == 255 {
                i += 1;
                if i < data.len() {
                    output.push(data[i]);
                    i += 1;
                }
            } else {
                let count = (data[i] as usize) + 1;
                output.extend(core::iter::repeat_n(0, count));
                i += 1;
            }
        }
        output
    }
}

#[cfg(all(test, feature = "bwt"))]
mod tests {
    use super::*;

    #[test]
    fn test_bwt_simple() {
        let mut bwt = Bwt::new();
        let data = b"banana";
        let (transformed, idx) = bwt.transform(data);

        let inverse = bwt.inverse(&transformed, idx);
        assert_eq!(data.as_slice(), inverse.as_slice());
    }

    #[test]
    fn test_bwt_empty() {
        let mut bwt = Bwt::new();
        let (transformed, idx) = bwt.transform(b"");
        assert!(transformed.is_empty());
        assert_eq!(idx, 0);
    }

    #[test]
    fn test_bwt_single() {
        let mut bwt = Bwt::new();
        let (transformed, idx) = bwt.transform(b"a");
        assert_eq!(transformed, b"a");
        assert_eq!(idx, 0);

        let inverse = bwt.inverse(&transformed, idx);
        assert_eq!(inverse, b"a");
    }

    #[test]
    fn test_bwt_repeated() {
        let mut bwt = Bwt::new();
        let data = b"aaaa";
        let (transformed, idx) = bwt.transform(data);

        let inverse = bwt.inverse(&transformed, idx);
        assert_eq!(data.as_slice(), inverse.as_slice());
    }

    #[test]
    fn test_mtf_roundtrip() {
        let mut encoder = MtfEncoder::new();
        let data = b"banana";
        let encoded = encoder.encode(data);

        encoder.reset();
        let decoded = encoder.decode(&encoded);

        assert_eq!(data.as_slice(), decoded.as_slice());
    }

    #[test]
    fn test_mtf_zeros() {
        let mut encoder = MtfEncoder::new();
        let data = b"\x00\x00\x00abc";
        let encoded = encoder.encode(data);

        // First zero is at position 0, subsequent zeros should produce small values
        assert_eq!(encoded[0], 0);

        encoder.reset();
        let decoded = encoder.decode(&encoded);
        assert_eq!(data.as_slice(), decoded.as_slice());
    }

    #[test]
    fn test_rle_encode() {
        let data = [0, 0, 0, 5, 6];
        let encoded = Rle::encode(&data);
        // 3 zeros -> 2, then escape + 5, escape + 6
        assert_eq!(encoded, [2, 255, 5, 255, 6]);
    }

    #[test]
    fn test_rle_decode() {
        let encoded = [2, 255, 5, 255, 6];
        let decoded = Rle::decode(&encoded);
        assert_eq!(decoded, [0, 0, 0, 5, 6]);
    }

    #[test]
    fn test_rle_roundtrip() {
        let data = [0, 0, 0, 5, 6, 0, 0, 7];
        let encoded = Rle::encode(&data);
        let decoded = Rle::decode(&encoded);
        assert_eq!(data.as_slice(), decoded.as_slice());
    }

    #[test]
    fn test_bwt_mtf_rle_pipeline() {
        // Test the full BZIP2 preprocessing pipeline
        let mut bwt = Bwt::new();
        let mut mtf = MtfEncoder::new();

        let data = b"banana banana banana";
        let (bwt_out, idx) = bwt.transform(data);
        let mtf_out = mtf.encode(&bwt_out);
        let rle_out = Rle::encode(&mtf_out);

        // Reverse
        let rle_in = Rle::decode(&rle_out);
        mtf.reset();
        let mtf_in = mtf.decode(&rle_in);
        let final_out = bwt.inverse(&mtf_in, idx);

        assert_eq!(data.as_slice(), final_out.as_slice());
    }

    #[test]
    fn transform_and_inverse_agree_at_pipeline_scale() {
        let mut bwt = Bwt::new();
        let mut data = Vec::new();
        for i in 0..200u32 {
            data.push((i % 7) as u8);
            data.extend_from_slice(b"abcabc");
            data.push((i % 251) as u8);
        }
        let (transformed, idx) = bwt.transform(&data);
        assert_eq!(transformed.len(), data.len());
        assert!(idx < data.len());
        let inverse = bwt.inverse(&transformed, idx);
        assert_eq!(data, inverse);
    }

    #[test]
    fn inverse_refuses_a_row_index_past_the_end() {
        let mut bwt = Bwt::new();
        assert!(bwt.inverse(b"abc", 3).is_empty());
        assert!(bwt.inverse(b"abc", usize::MAX).is_empty());
        let (transformed, idx) = bwt.transform(b"abc");
        assert_eq!(bwt.inverse(&transformed, idx), b"abc".to_vec());
    }

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        let corpus: Vec<(&str, Vec<u8>)> = alloc::vec![
            ("empty", alloc::vec![]),
            ("one", alloc::vec![0]),
            ("escape_tail", alloc::vec![255]),
            ("mixed", alloc::vec![0, 0, 255, 65, 1, 255]),
            ("long", alloc::vec![0, 1, 255, 255, 0, 200]),
        ];
        crate::fuzzkit::assert_never_panics(corpus, 2000, "bwt", |data| {
            let _ = Rle::decode(data);
            let mut mtf = MtfEncoder::new();
            let _ = mtf.decode(data);
            let mut bwt = Bwt::new();
            let idx = if data.is_empty() {
                0
            } else {
                data[0] as usize % (data.len() + 1)
            };
            let _ = bwt.inverse(data, idx);
            let _ = bwt.inverse(data, data.len());
        });
    }
}
