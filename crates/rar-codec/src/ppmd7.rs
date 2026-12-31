// SPDX-License-Identifier: AGPL-3.0-only

//! PPMd var.H context-model range decoder for RAR 2.9/3.x/4.x streams.
//!
//! Arena units are 12 bytes (`NumStats: u16, SummFreq: u16, Stats: u32, Suffix: u32`);
//! symbol states are 6 bytes (`Symbol: u8, Freq: u8, Successor: u32`). Out-of-bounds
//! arena reads return 0 and writes are ignored.

use alloc::vec;
use alloc::vec::Vec;

use crate::unpack3::BitReader3;
use crate::{Error, Result};

/// Width of the integer part of a frequency estimate in SEE / binary scales.
const INT_BITS: u32 = 7;
/// Width of the period part (the SEE adaptation period is `1 << PERIOD_BITS`).
const PERIOD_BITS: u32 = 7;
/// Binary symbol scale: `1 << (INT_BITS + PERIOD_BITS)`.
const BIN_SCALE: u32 = 1 << (INT_BITS + PERIOD_BITS);
/// Number of unit-pool size classes (unit counts 1, 2, 3, 4, 6, 8, …, 128).
const NUM_INDEXES: usize = 38;

/// Frequency ceiling — a symbol frequency above this triggers a rescale.
const MAX_FREQ: u32 = 124;
/// Byte size of one allocation unit (one context, or two states + spare).
const UNIT_SIZE: u32 = 12;
/// Byte size of one symbol state.
const STATE_SIZE: u32 = 6;
/// Range-coder renormalisation threshold: while `low` and `low+range`
/// agree in the top byte the coder can shift one byte out.
const TOP_VALUE: u32 = 1 << 24;
/// RAR's range floor — the range is expanded back to at least this before
/// a renormalisation shift.
const BOTTOM: u32 = 0x8000;

/// Initial binary-escape estimates for the eight binary-SEE columns
/// (one per (num-stats-in-suffix, high-bits) bucket).
const INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
/// Escape-count ladder: how many escapes subtract one from `escape_init`
/// at each binary-SEE row.
const EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

/// `hb2flag`: 0 for symbols below `0x40`, 8 at or above — the "high
/// symbol byte" contribution to the binary-SEE column.
fn hb2flag(sym: u8) -> u8 {
    if sym < 0x40 { 0 } else { 8 }
}

/// `ns2bsindx`: num-stats → binary-SEE column base.
fn ns2bsindx(ns: u8) -> u8 {
    match ns {
        0 => 0,
        1 => 2,
        2..=10 => 4,
        _ => 6,
    }
}

/// Precomputed `ns2indx` LUT (`0..=255`).
const NS2INDX_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut ns = 0usize;
    while ns < 256 {
        t[ns] = if ns < 3 {
            ns as u8
        } else {
            let mut m = 3u16;
            let mut base = 3u16;
            loop {
                let width = m - 2;
                if (ns as u16) < base + width {
                    break m as u8;
                }
                base += width;
                m += 1;
                if m > 24 {
                    break 24;
                }
            }
        };
        ns += 1;
    }
    t
};

/// `ns2indx`: num-stats → SEE row (groups of increasing width: 1, 2, 3, …).
#[inline(always)]
fn ns2indx(ns: u8) -> u8 {
    NS2INDX_LUT[ns as usize]
}

/// Mean of a SEE accumulator: `(summ + 1 << (PERIOD_BITS - 2)) >> PERIOD_BITS`.
#[inline]
fn see_mean(summ: u32) -> u32 {
    (summ + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS
}

/// One SEE (scaled escape estimation) counter: an adaptive estimate of the
/// escape probability, right-shifted by `shift` to produce the mean.
#[derive(Clone, Copy, Default)]
struct See {
    summ: u16,
    shift: u8,
    count: u8,
}

/// Carry-less range decoder with RAR's `0x8000` (`BOTTOM`) renormalisation floor.
struct RangeDecoder {
    code: u32,
    low: u32,
    range: u32,
}

impl RangeDecoder {
    fn new() -> Self {
        RangeDecoder {
            code: 0,
            low: 0,
            range: 0,
        }
    }

    /// Read the 4-byte big-endian initial code, rejecting `0xFFFF_FFFF`.
    fn init(&mut self, br: &mut BitReader3) -> Result<()> {
        self.low = 0;
        self.range = 0xFFFF_FFFF;
        let mut code = 0u32;
        for _ in 0..4 {
            code = (code << 8) | br.take(8)?;
        }
        if code == 0xFFFF_FFFF {
            return Err(Error::Malformed("ppmd range decoder init"));
        }
        self.code = code;
        Ok(())
    }

    fn threshold(&mut self, total: u32) -> Result<u32> {
        // Guard against division by zero if `SummFreq` wrapped to 0.
        if total == 0 {
            return Err(Error::Malformed("ppmd zero symbol total"));
        }
        self.range /= total;
        if self.range == 0 {
            return Err(Error::Malformed("ppmd zero range"));
        }
        Ok(self.code.wrapping_sub(self.low) / self.range)
    }

    fn consume(&mut self, br: &mut BitReader3, start: u32, size: u32) -> Result<()> {
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalize(br)
    }

    fn normalize(&mut self, br: &mut BitReader3) -> Result<()> {
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= TOP_VALUE {
                if self.range >= BOTTOM {
                    break;
                }
                self.range = self.low.wrapping_neg() & (BOTTOM - 1);
            }
            self.code = (self.code << 8) | br.take(8)?;
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }

    fn decode_bit(&mut self, br: &mut BitReader3, size0: u32) -> Result<u32> {
        let value = self.threshold(BIN_SCALE)?;
        if value < size0 {
            self.consume(br, 0, size0)?;
            Ok(0)
        } else {
            self.consume(br, size0, BIN_SCALE - size0)?;
            Ok(1)
        }
    }
}

/// PPMd var.H model + the RAR range decoder, over a fixed-size arena.
pub struct Ppmd7 {
    min_context: u32,
    max_context: u32,
    found: u32,
    order_fall: u32,
    escape_init: u32,
    prev_success: u32,
    max_order: u32,
    hi_bits: u32,
    run_length: i32,
    run_length_init: i32,

    pool: Vec<u8>,
    pool_size: u32,
    align: u32,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    units_start: u32,
    glue_count: u32,

    indx2units: [u8; NUM_INDEXES],
    units2indx: [u8; 128],
    free: [u32; NUM_INDEXES],

    dummy_see: See,
    see: Vec<See>,      // 25 rows × 16 columns
    bin_summ: Vec<u16>, // 128 rows × 64 columns

    // Generation-counted symbol mask for escape loops.
    char_mask: [u8; 256],
    esc_count: u8,

    rd: RangeDecoder,
}

impl Ppmd7 {
    #[inline]
    fn get_u8(&self, off: u32) -> u8 {
        self.pool.get(off as usize).copied().unwrap_or(0)
    }

    #[inline]
    fn set_u8(&mut self, off: u32, v: u8) {
        if let Some(b) = self.pool.get_mut(off as usize) {
            *b = v;
        }
    }

    #[inline]
    fn get_u16(&self, off: u32) -> u16 {
        match self.pool.get(off as usize..off as usize + 2) {
            Some(b) => u16::from_le_bytes([b[0], b[1]]),
            None => 0,
        }
    }

    #[inline]
    fn set_u16(&mut self, off: u32, v: u16) {
        if let Some(b) = self.pool.get_mut(off as usize..off as usize + 2) {
            b.copy_from_slice(&v.to_le_bytes());
        }
    }

    #[inline]
    fn get_u32(&self, off: u32) -> u32 {
        match self.pool.get(off as usize..off as usize + 4) {
            Some(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            None => 0,
        }
    }

    #[inline]
    fn set_u32(&mut self, off: u32, v: u32) {
        if let Some(b) = self.pool.get_mut(off as usize..off as usize + 4) {
            b.copy_from_slice(&v.to_le_bytes());
        }
    }

    #[inline]
    fn sym_byte(&self, s: u32) -> u8 {
        self.get_u8(s)
    }

    #[inline]
    fn sym_freq(&self, s: u32) -> u8 {
        self.get_u8(s + 1)
    }

    #[inline]
    fn set_sym_freq(&mut self, s: u32, f: u8) {
        self.set_u8(s + 1, f);
    }

    #[inline]
    fn sym_succ(&self, s: u32) -> u32 {
        self.get_u16(s + 2) as u32 | ((self.get_u16(s + 4) as u32) << 16)
    }

    #[inline]
    fn set_sym_succ(&mut self, s: u32, v: u32) {
        self.set_u16(s + 2, (v & 0xFFFF) as u16);
        self.set_u16(s + 4, (v >> 16) as u16);
    }

    #[inline]
    fn copy_state(&mut self, dst: u32, src: u32) {
        let d = dst as usize;
        let s = src as usize;
        let len = STATE_SIZE as usize;
        if s + len <= self.pool.len() && d + len <= self.pool.len() {
            self.pool.copy_within(s..s + len, d);
            return;
        }
        for i in 0..STATE_SIZE {
            let v = self.get_u8(src + i);
            self.set_u8(dst + i, v);
        }
    }

    fn swap_states(&mut self, a: u32, b: u32) {
        let mut tmp = [0u8; STATE_SIZE as usize];
        for (i, t) in tmp.iter_mut().enumerate() {
            *t = self.get_u8(a + i as u32);
        }
        for i in 0..STATE_SIZE {
            let v = self.get_u8(b + i);
            self.set_u8(a + i, v);
        }
        for (i, t) in tmp.iter().enumerate() {
            self.set_u8(b + i as u32, *t);
        }
    }

    fn copy_units(&mut self, dst: u32, src: u32, num: u32) {
        let d = dst as usize;
        let s = src as usize;
        let len = (num * UNIT_SIZE) as usize;
        if s + len <= self.pool.len() && d + len <= self.pool.len() {
            self.pool.copy_within(s..s + len, d);
            return;
        }
        for i in 0..num * UNIT_SIZE {
            let v = self.get_u8(src + i);
            self.set_u8(dst + i, v);
        }
    }

    #[inline]
    fn ctx_nsyms(&self, c: u32) -> u16 {
        self.get_u16(c)
    }

    #[inline]
    fn set_ctx_nsyms(&mut self, c: u32, v: u16) {
        self.set_u16(c, v);
    }

    #[inline]
    fn ctx_total(&self, c: u32) -> u16 {
        self.get_u16(c + 2)
    }

    #[inline]
    fn set_ctx_total(&mut self, c: u32, v: u16) {
        self.set_u16(c + 2, v);
    }

    #[inline]
    fn ctx_syms(&self, c: u32) -> u32 {
        self.get_u32(c + 4)
    }

    #[inline]
    fn set_ctx_syms(&mut self, c: u32, v: u32) {
        self.set_u32(c + 4, v);
    }

    #[inline]
    fn ctx_parent(&self, c: u32) -> u32 {
        self.get_u32(c + 8)
    }

    #[inline]
    fn set_ctx_parent(&mut self, c: u32, v: u32) {
        self.set_u32(c + 8, v);
    }

    /// The single state of a one-state context (overlays `SummFreq`).
    #[inline]
    fn one_state(c: u32) -> u32 {
        c + 2
    }

    #[inline]
    fn unit_bytes(nu: u32) -> u32 {
        nu * UNIT_SIZE
    }

    #[inline]
    fn index_of(&self, nu: u32) -> u32 {
        if nu == 0 {
            return 0;
        }
        self.units2indx.get((nu - 1) as usize).copied().unwrap_or(0) as u32
    }

    #[inline]
    fn units_of(&self, indx: u32) -> u32 {
        self.indx2units.get(indx as usize).copied().unwrap_or(0) as u32
    }
}

impl Ppmd7 {
    fn free_push(&mut self, node: u32, indx: u32) {
        self.set_u32(node, self.free[indx as usize]);
        self.free[indx as usize] = node;
    }

    fn free_pop(&mut self, indx: u32) -> u32 {
        let node = self.free[indx as usize];
        self.free[indx as usize] = self.get_u32(node);
        node
    }

    fn split_block(&mut self, ptr: u32, old_indx: u32, new_indx: u32) {
        let rem = self.units_of(old_indx) - self.units_of(new_indx);
        let tail = ptr + Self::unit_bytes(self.units_of(new_indx));
        let mut i = self.index_of(rem);
        if self.units_of(i) != rem {
            i -= 1;
            let k = self.units_of(i);
            self.free_push(tail + Self::unit_bytes(k), rem - k - 1);
        }
        self.free_push(tail, i);
    }

    /// Merge adjacent free blocks and refill the size-class free lists.
    fn glue_free_blocks(&mut self) {
        let head = self.align + self.pool_size;
        let mut n = head;
        self.glue_count = 255;

        for i in 0..NUM_INDEXES {
            let nu = self.units_of(i as u32);
            let mut next = self.free[i];
            self.free[i] = 0;
            while next != 0 {
                let node = next;
                self.set_u32(node + 4, n);
                self.set_u32(n + 8, next);
                n = next;
                next = self.get_u32(node);
                self.set_u16(node, 0);
                self.set_u16(node + 2, nu as u16);
            }
        }
        self.set_u16(head, 1);
        self.set_u32(head + 4, n);
        self.set_u32(n + 8, head);
        if self.lo_unit != self.hi_unit {
            self.set_u16(self.lo_unit, 1);
        }

        while n != head {
            let mut nu = self.get_u16(n + 2) as u32;
            loop {
                let next_node = n + nu * UNIT_SIZE;
                nu += self.get_u16(next_node + 2) as u32;
                if self.get_u16(next_node) != 0 || nu >= 0x10000 {
                    break;
                }
                let prev = self.get_u32(next_node + 8);
                let next = self.get_u32(next_node + 4);
                self.set_u32(prev + 4, next);
                self.set_u32(next + 8, prev);
                self.set_u16(n + 2, nu as u16);
            }
            n = self.get_u32(n + 4);
        }

        let mut n = self.get_u32(head + 4);
        while n != head {
            let mut node = n;
            let next = self.get_u32(n + 4);
            let mut nu = self.get_u16(node + 2) as u32;
            while nu > 128 {
                self.free_push(node, (NUM_INDEXES - 1) as u32);
                nu -= 128;
                node += 128 * UNIT_SIZE;
            }
            let mut i = self.index_of(nu);
            if self.units_of(i) != nu {
                i -= 1;
                let k = self.units_of(i);
                self.free_push(node + Self::unit_bytes(k), nu - k - 1);
            }
            self.free_push(node, i);
            n = next;
        }
    }

    fn alloc_rare(&mut self, indx: u32) -> Option<u32> {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free[indx as usize] != 0 {
                return Some(self.free_pop(indx));
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i == NUM_INDEXES as u32 {
                let bytes = Self::unit_bytes(self.units_of(indx));
                self.glue_count = self.glue_count.wrapping_sub(1);
                return if self.units_start - self.text > bytes {
                    self.units_start -= bytes;
                    Some(self.units_start)
                } else {
                    None
                };
            }
            if self.free[i as usize] != 0 {
                break;
            }
        }
        let ret = self.free_pop(i);
        self.split_block(ret, i, indx);
        Some(ret)
    }

    fn alloc(&mut self, indx: u32) -> Option<u32> {
        if self.free[indx as usize] != 0 {
            return Some(self.free_pop(indx));
        }
        let bytes = Self::unit_bytes(self.units_of(indx));
        // Saturate when a <8-unit pool leaves `hi_unit < lo_unit` after `restart_model`.
        if bytes <= self.hi_unit.saturating_sub(self.lo_unit) {
            let ret = self.lo_unit;
            self.lo_unit += bytes;
            return Some(ret);
        }
        self.alloc_rare(indx)
    }

    fn shrink_block(&mut self, old_ptr: u32, old_nu: u32, new_nu: u32) -> u32 {
        let i0 = self.index_of(old_nu);
        let i1 = self.index_of(new_nu);
        if i0 == i1 {
            return old_ptr;
        }
        if self.free[i1 as usize] != 0 {
            let ptr = self.free_pop(i1);
            self.copy_units(ptr, old_ptr, new_nu);
            self.free_push(old_ptr, i0);
            return ptr;
        }
        self.split_block(old_ptr, i0, i1);
        old_ptr
    }
}

impl Ppmd7 {
    /// Create a PPMd model over an arena of at least `UNIT_SIZE` (12) bytes.
    pub fn new(size: u32) -> Result<Ppmd7> {
        if size < UNIT_SIZE {
            return Err(Error::Malformed("ppmd memory size too small"));
        }
        let align = 4 - (size & 3);
        let mut p = Ppmd7 {
            min_context: 0,
            max_context: 0,
            found: 0,
            order_fall: 0,
            escape_init: 0,
            prev_success: 0,
            max_order: 0,
            hi_bits: 0,
            run_length: 0,
            run_length_init: 0,
            pool: vec![0u8; (align + size + UNIT_SIZE) as usize],
            pool_size: size,
            align,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            glue_count: 0,
            indx2units: [0; NUM_INDEXES],
            units2indx: [0; 128],
            free: [0; NUM_INDEXES],
            dummy_see: See::default(),
            see: vec![See::default(); 25 * 16],
            bin_summ: vec![0u16; 128 * 64],
            char_mask: [0u8; 256],
            esc_count: 1,
            rd: RangeDecoder::new(),
        };
        // Unit size classes: index i covers `step` consecutive unit counts,
        // with step = 1 for i < 4, 2 for i < 8, 3 for i < 12, 4 after that.
        let mut k = 0usize;
        for i in 0..NUM_INDEXES {
            let step = if i >= 12 { 4 } else { (i >> 2) + 1 };
            for _ in 0..step {
                p.units2indx[k] = i as u8;
                k += 1;
            }
            p.indx2units[i] = k as u8;
        }
        Ok(p)
    }

    fn restart_model(&mut self) {
        self.free = [0; NUM_INDEXES];
        self.text = self.align;
        self.hi_unit = self.text + self.pool_size;
        // Reserve 7/8 of the pool for the context/state area, 1/8 for text.
        self.lo_unit = self.hi_unit - (self.pool_size / 8 / UNIT_SIZE) * 7 * UNIT_SIZE;
        self.units_start = self.lo_unit;
        self.glue_count = 0;

        self.order_fall = self.max_order;
        self.run_length = -(self.max_order.min(12) as i32) - 1;
        self.run_length_init = self.run_length;
        self.prev_success = 0;

        // The order-0 root context: 256 symbols, each frequency 1.
        self.hi_unit -= UNIT_SIZE;
        self.min_context = self.hi_unit;
        self.max_context = self.min_context;
        self.set_ctx_parent(self.min_context, 0);
        self.set_ctx_nsyms(self.min_context, 256);
        self.set_ctx_total(self.min_context, 257);
        self.found = self.lo_unit;
        self.lo_unit += Self::unit_bytes(128);
        self.set_ctx_syms(self.min_context, self.found);
        for i in 0..256u32 {
            let s = self.found + i * STATE_SIZE;
            self.set_u8(s, i as u8);
            self.set_u8(s + 1, 1);
            self.set_sym_succ(s, 0);
        }

        for i in 0..128u32 {
            for k in 0..8u32 {
                let val = (BIN_SCALE - u32::from(INIT_BIN_ESC[k as usize]) / (i + 2)) as u16;
                for m in (0..64u32).step_by(8) {
                    self.bin_summ[(i * 64 + k + m) as usize] = val;
                }
            }
        }

        for i in 0..25u32 {
            for k in 0..16u32 {
                let idx = (i * 16 + k) as usize;
                self.see[idx].shift = (PERIOD_BITS - 4) as u8;
                self.see[idx].summ = ((5 * i + 10) << (PERIOD_BITS - 4)) as u16;
                self.see[idx].count = 4;
            }
        }
    }

    /// (Re-)initialise the range decoder from four big-endian code bytes.
    pub fn init_range_rar(&mut self, br: &mut BitReader3) -> Result<()> {
        self.rd.init(br)
    }

    /// Restart the model at `max_order` and set the initial escape count.
    pub fn init_model(&mut self, max_order: u32, init_esc: u32) {
        self.max_order = max_order;
        self.restart_model();
        self.dummy_see.shift = PERIOD_BITS as u8;
        self.dummy_see.summ = 0;
        self.dummy_see.count = 64;
        self.escape_init = init_esc;
    }

    /// Set `init_esc` without rebuilding the context tree.
    pub fn set_init_esc(&mut self, esc: u32) {
        self.escape_init = esc;
    }
}

impl Ppmd7 {
    /// Build successor contexts for every state whose successor is the
    /// "up-branch" text pointer `up_branch`.  Returns the new
    /// `min_context` on success, `None` if the arena is exhausted.
    fn create_successors(&mut self, skip: bool) -> Option<u32> {
        let mut chain = [0u32; 64];
        let mut n_chain = 0usize;
        let mut c = self.min_context;
        let up_branch = self.sym_succ(self.found);
        let target = self.sym_byte(self.found);

        if !skip {
            chain[n_chain] = self.found;
            n_chain += 1;
        }

        while self.ctx_parent(c) != 0 {
            c = self.ctx_parent(c);
            let s = if self.ctx_nsyms(c) != 1 {
                let mut s0 = self.ctx_syms(c);
                let mut guard = 0;
                while self.sym_byte(s0) != target {
                    s0 += STATE_SIZE;
                    guard += 1;
                    if guard > 4096 {
                        return None;
                    }
                }
                s0
            } else {
                Self::one_state(c)
            };
            let successor = self.sym_succ(s);
            if successor != up_branch {
                c = successor;
                if n_chain == 0 {
                    return Some(c);
                }
                break;
            }
            if n_chain >= chain.len() {
                return None;
            }
            chain[n_chain] = s;
            n_chain += 1;
        }

        let up_symbol = self.get_u8(up_branch);
        let up_freq = if self.ctx_nsyms(c) == 1 {
            self.sym_freq(Self::one_state(c))
        } else {
            let mut s = self.ctx_syms(c);
            let mut guard = 0;
            while self.sym_byte(s) != up_symbol {
                s += STATE_SIZE;
                guard += 1;
                if guard > 4096 {
                    return None;
                }
            }
            // Match unsigned underflow (`0u32.wrapping_sub(1)`) in the reference estimator.
            let cf = u32::from(self.sym_freq(s)).wrapping_sub(1);
            let s0 = (self.ctx_total(c) as u32)
                .wrapping_sub(self.ctx_nsyms(c) as u32)
                .wrapping_sub(cf);
            if s0 == 0 {
                return None;
            }
            let denom = s0.wrapping_mul(2);
            if denom == 0 {
                return None;
            }
            let two_cf = cf.wrapping_mul(2);
            let three_s0 = s0.wrapping_mul(3);
            1 + if two_cf <= s0 {
                u8::from(cf.wrapping_mul(5) > s0)
            } else {
                (two_cf.wrapping_add(three_s0).wrapping_sub(1) / denom) as u8
            }
        };
        let up_succ = up_branch.wrapping_add(1);

        while n_chain != 0 {
            let c1 = if self.hi_unit != self.lo_unit {
                self.hi_unit -= UNIT_SIZE;
                self.hi_unit
            } else if self.free[0] != 0 {
                self.free_pop(0)
            } else {
                self.alloc_rare(0)?
            };
            self.set_ctx_nsyms(c1, 1);
            self.set_u8(c1 + 2, up_symbol);
            self.set_u8(c1 + 3, up_freq);
            self.set_u16(c1 + 4, (up_succ & 0xFFFF) as u16);
            self.set_u16(c1 + 6, (up_succ >> 16) as u16);
            self.set_ctx_parent(c1, c);
            n_chain -= 1;
            self.set_sym_succ(chain[n_chain], c1);
            c = c1;
        }
        Some(c)
    }

    fn update_model(&mut self) {
        if self.sym_freq(self.found) < (MAX_FREQ / 4) as u8
            && self.ctx_parent(self.min_context) != 0
        {
            let c = self.ctx_parent(self.min_context);
            if self.ctx_nsyms(c) == 1 {
                let s = Self::one_state(c);
                if self.sym_freq(s) < 32 {
                    let f = self.sym_freq(s);
                    self.set_sym_freq(s, f + 1);
                }
            } else {
                let target = self.sym_byte(self.found);
                let mut s = self.ctx_syms(c);
                let mut guard = 0;
                if self.sym_byte(s) != target {
                    loop {
                        s += STATE_SIZE;
                        guard += 1;
                        if guard > 4096 {
                            self.restart_model();
                            return;
                        }
                        if self.sym_byte(s) == target {
                            break;
                        }
                    }
                    if self.sym_freq(s) >= self.sym_freq(s - STATE_SIZE) {
                        self.swap_states(s, s - STATE_SIZE);
                        s -= STATE_SIZE;
                    }
                }
                if self.sym_freq(s) < (MAX_FREQ - 9) as u8 {
                    let f = self.sym_freq(s);
                    self.set_sym_freq(s, f + 2);
                    let sf = self.ctx_total(c);
                    self.set_ctx_total(c, sf.wrapping_add(2));
                }
            }
        }

        if self.order_fall == 0 {
            match self.create_successors(true) {
                Some(mc) => {
                    self.min_context = mc;
                    self.max_context = mc;
                }
                None => {
                    self.restart_model();
                    return;
                }
            }
            self.set_sym_succ(self.found, self.min_context);
            return;
        }

        let symbol = self.sym_byte(self.found);
        self.set_u8(self.text, symbol);
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restart_model();
            return;
        }

        let mut f_successor = self.sym_succ(self.found);
        if f_successor != 0 {
            if f_successor <= successor {
                match self.create_successors(false) {
                    Some(cs) => f_successor = cs,
                    None => {
                        self.restart_model();
                        return;
                    }
                }
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = f_successor;
                if self.max_context != self.min_context {
                    self.text -= 1;
                }
            }
        } else {
            self.set_sym_succ(self.found, successor);
            f_successor = self.min_context;
        }

        let ns = self.ctx_nsyms(self.min_context) as u32;
        let s0 = (self.ctx_total(self.min_context) as u32)
            .wrapping_sub(ns)
            .wrapping_sub(self.sym_freq(self.found) as u32 - 1);

        let mut c = self.max_context;
        loop {
            if c == self.min_context {
                break;
            }
            let ns1 = self.ctx_nsyms(c) as u32;
            if ns1 != 1 {
                if (ns1 & 1) == 0 {
                    let old_nu = ns1 >> 1;
                    let i = self.index_of(old_nu);
                    if i != self.index_of(old_nu + 1) {
                        let ptr = match self.alloc(i + 1) {
                            Some(p) => p,
                            None => {
                                self.restart_model();
                                return;
                            }
                        };
                        let old_ptr = self.ctx_syms(c);
                        self.copy_units(ptr, old_ptr, old_nu);
                        self.free_push(old_ptr, i);
                        self.set_ctx_syms(c, ptr);
                    }
                }
                let sf = self.ctx_total(c) as u32;
                let bump = u32::from(2 * ns1 < ns) + 2 * u32::from(4 * ns1 <= ns && sf <= 8 * ns1);
                self.set_ctx_total(c, (sf + bump) as u16);
            } else {
                let s = match self.alloc(0) {
                    Some(s) => s,
                    None => {
                        self.restart_model();
                        return;
                    }
                };
                self.copy_state(s, Self::one_state(c));
                self.set_ctx_syms(c, s);
                let f = self.sym_freq(s);
                let nf = if f < (MAX_FREQ / 4 - 1) as u8 {
                    f << 1
                } else {
                    (MAX_FREQ - 4) as u8
                };
                self.set_sym_freq(s, nf);
                let sf = u32::from(nf) + self.escape_init + u32::from(ns > 3);
                self.set_ctx_total(c, sf as u16);
            }
            let mut cf = 2 * u32::from(self.sym_freq(self.found)) * (self.ctx_total(c) as u32 + 6);
            let sf = s0 + self.ctx_total(c) as u32;
            if cf < 6 * sf {
                cf = 1 + u32::from(cf > sf) + u32::from(cf >= 4 * sf);
                let v = self.ctx_total(c);
                self.set_ctx_total(c, v.wrapping_add(3));
            } else {
                cf = 4
                    + u32::from(cf >= 9 * sf)
                    + u32::from(cf >= 12 * sf)
                    + u32::from(cf >= 15 * sf);
                let v = self.ctx_total(c);
                self.set_ctx_total(c, v.wrapping_add(cf as u16));
            }
            let s = self.ctx_syms(c) + ns1 * STATE_SIZE;
            self.set_sym_succ(s, successor);
            self.set_u8(s, symbol);
            self.set_u8(s + 1, cf as u8);
            self.set_ctx_nsyms(c, (ns1 + 1) as u16);

            c = self.ctx_parent(c);
        }
        self.max_context = f_successor;
        self.min_context = f_successor;
    }

    /// Halve frequencies in `min_context` on overflow and drop zero-frequency states.
    fn rescale(&mut self) {
        let stats = self.ctx_syms(self.min_context);
        {
            let tmp_sym = self.get_u8(self.found);
            let tmp_freq = self.get_u8(self.found + 1);
            let tmp_lo = self.get_u16(self.found + 2);
            let tmp_hi = self.get_u16(self.found + 4);
            let mut t = self.found;
            let mut guard = 0;
            while t != stats {
                self.copy_state(t, t.wrapping_sub(STATE_SIZE));
                t = t.wrapping_sub(STATE_SIZE);
                guard += 1;
                if guard > 4096 {
                    return;
                }
            }
            self.set_u8(stats, tmp_sym);
            self.set_u8(stats + 1, tmp_freq);
            self.set_u16(stats + 2, tmp_lo);
            self.set_u16(stats + 4, tmp_hi);
        }
        let mut s = stats;

        let mut esc_freq =
            (self.ctx_total(self.min_context) as u32).wrapping_sub(self.sym_freq(s) as u32);
        let f = u32::from(self.sym_freq(s)) + 4;
        let adder = u32::from(self.order_fall != 0);
        let f = (f + adder) >> 1;
        self.set_u8(s + 1, f as u8);
        let mut sum_freq = f;

        let mut i = self.ctx_nsyms(self.min_context) as u32 - 1;
        loop {
            s = s.wrapping_add(STATE_SIZE);
            esc_freq = esc_freq.wrapping_sub(self.sym_freq(s) as u32);
            let f = (u32::from(self.sym_freq(s)) + adder) >> 1;
            self.set_u8(s + 1, f as u8);
            sum_freq += f;
            if self.sym_freq(s) > self.sym_freq(s.wrapping_sub(STATE_SIZE)) {
                let tmp_sym = self.get_u8(s);
                let tmp_freq = self.get_u8(s + 1);
                let tmp_lo = self.get_u16(s + 2);
                let tmp_hi = self.get_u16(s + 4);
                let mut s1 = s;
                loop {
                    self.copy_state(s1, s1.wrapping_sub(STATE_SIZE));
                    s1 = s1.wrapping_sub(STATE_SIZE);
                    if s1 == stats || tmp_freq <= self.sym_freq(s1.wrapping_sub(STATE_SIZE)) {
                        break;
                    }
                }
                self.set_u8(s1, tmp_sym);
                self.set_u8(s1 + 1, tmp_freq);
                self.set_u16(s1 + 2, tmp_lo);
                self.set_u16(s1 + 4, tmp_hi);
            }
            i -= 1;
            if i == 0 {
                break;
            }
        }

        if self.sym_freq(s) == 0 {
            let nsyms_orig = self.ctx_nsyms(self.min_context) as u32;
            let mut dropped = 0u32;
            loop {
                dropped += 1;
                s = s.wrapping_sub(STATE_SIZE);
                if self.sym_freq(s) != 0 || dropped > 4096 {
                    break;
                }
            }
            esc_freq += dropped;
            let nsyms = nsyms_orig.saturating_sub(dropped);
            self.set_ctx_nsyms(self.min_context, nsyms as u16);
            if nsyms == 1 {
                let tmp_sym = self.get_u8(stats);
                let mut freq = self.sym_freq(stats) as u32;
                let tmp_lo = self.get_u16(stats + 2);
                let tmp_hi = self.get_u16(stats + 4);
                loop {
                    freq -= freq >> 1;
                    esc_freq >>= 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                self.free_push(stats, self.index_of((nsyms_orig + 1) >> 1));
                let os = Self::one_state(self.min_context);
                self.set_u8(os, tmp_sym);
                self.set_u8(os + 1, freq as u8);
                self.set_u16(os + 2, tmp_lo);
                self.set_u16(os + 4, tmp_hi);
                self.found = os;
                return;
            }
            let n0 = (nsyms_orig + 1) >> 1;
            let n1 = (nsyms + 1) >> 1;
            if n0 != n1 {
                let shrunk = self.shrink_block(stats, n0, n1);
                self.set_ctx_syms(self.min_context, shrunk);
            }
        }
        let sf = sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1);
        self.set_ctx_total(self.min_context, sf as u16);
        self.found = self.ctx_syms(self.min_context);
    }

    /// Return `(see_index, escape_freq)` for the current context (`None` at order 0).
    fn esc_estimate(&mut self, masked: u32) -> (Option<usize>, u32) {
        let nsyms = self.ctx_nsyms(self.min_context) as u32;
        let visible = nsyms.saturating_sub(masked).max(1);
        if nsyms != 256 {
            let suffix_nsyms = self.ctx_nsyms(self.ctx_parent(self.min_context)) as u32;
            let row = ns2indx((visible - 1) as u8) as usize;
            let col = (visible < suffix_nsyms.wrapping_sub(nsyms)) as usize
                + 2 * (self.ctx_total(self.min_context) < 11 * nsyms as u16) as usize
                + 4 * (masked > visible) as usize
                + self.hi_bits as usize;
            let idx = row * 16 + col;
            let see = self.see[idx];
            let r = (see.summ >> see.shift) as u32;
            self.see[idx].summ = see.summ.wrapping_sub(r as u16);
            (Some(idx), r + u32::from(r == 0))
        } else {
            (None, 1)
        }
    }

    fn next_context(&mut self) {
        let c = self.sym_succ(self.found);
        if self.order_fall == 0 && c > self.text {
            self.min_context = c;
            self.max_context = c;
        } else {
            self.update_model();
        }
    }

    fn update_later(&mut self) {
        let s = self.found;
        let f = u32::from(self.sym_freq(s)) + 4;
        self.set_u8(s + 1, f as u8);
        let sf = self.ctx_total(self.min_context);
        self.set_ctx_total(self.min_context, sf.wrapping_add(4));
        if self.sym_freq(s) > self.sym_freq(s.wrapping_sub(STATE_SIZE)) {
            self.swap_states(s, s.wrapping_sub(STATE_SIZE));
            self.found = s.wrapping_sub(STATE_SIZE);
            if self.sym_freq(self.found) as u32 > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    fn update_first(&mut self) {
        self.prev_success = u32::from(
            2 * u32::from(self.sym_freq(self.found)) > self.ctx_total(self.min_context) as u32,
        );
        self.run_length += self.prev_success as i32;
        let sf = self.ctx_total(self.min_context);
        self.set_ctx_total(self.min_context, sf.wrapping_add(4));
        let f = u32::from(self.sym_freq(self.found)) + 4;
        self.set_u8(self.found + 1, f as u8);
        if f > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    fn update_bin(&mut self) {
        let f = self.sym_freq(self.found);
        if f < 128 {
            self.set_u8(self.found + 1, f + 1);
        }
        self.prev_success = 1;
        self.run_length += 1;
        self.next_context();
    }

    fn update_escaped(&mut self) {
        let sf = self.ctx_total(self.min_context);
        self.set_ctx_total(self.min_context, sf.wrapping_add(4));
        let f = u32::from(self.sym_freq(self.found)) + 4;
        self.set_u8(self.found + 1, f as u8);
        if f > MAX_FREQ {
            self.rescale();
        }
        self.run_length = self.run_length_init;
        self.update_model();
    }

    fn see_adapt(&mut self, idx: usize) {
        let see = &mut self.see[idx];
        if see.shift < PERIOD_BITS as u8 {
            see.count = see.count.wrapping_sub(1);
            if see.count == 0 {
                see.summ <<= 1;
                see.count = 3u8.wrapping_shl(see.shift as u32);
                see.shift += 1;
            }
        }
    }

    /// Binary-SEE index: row is the one-state symbol's frequency,
    /// column is (prev-success + suffix shape + high-bits + run-length).
    fn bin_index(&mut self) -> usize {
        let one = Self::one_state(self.min_context);
        let row = (self.sym_freq(one) as usize).saturating_sub(1).min(127);
        let suffix_nsyms = self.ctx_nsyms(self.ctx_parent(self.min_context));
        let col = self.prev_success as usize
            + ns2bsindx(suffix_nsyms.max(1).saturating_sub(1) as u8) as usize
            + {
                self.hi_bits = u32::from(hb2flag(self.sym_byte(self.found)));
                self.hi_bits as usize
            }
            + 2 * usize::from(hb2flag(self.sym_byte(one)))
            + ((self.run_length >> 26) & 0x20) as usize;
        row * 64 + col.min(63)
    }
}

impl Ppmd7 {
    /// Decode one symbol (`0..=255`), or return `-1` / `-2` on corrupt escape/count.
    pub fn decode_symbol(&mut self, br: &mut BitReader3) -> Result<i32> {
        let nsyms = self.ctx_nsyms(self.min_context);
        if nsyms == 0 {
            return Err(Error::Malformed("ppmd empty context"));
        }

        if nsyms != 1 {
            let count = self.rd.threshold(self.ctx_total(self.min_context) as u32)?;
            let mut s = self.ctx_syms(self.min_context);
            let mut cum = self.sym_freq(s) as u32;
            if count < cum {
                self.rd.consume(br, 0, cum)?;
                self.found = s;
                let symbol = self.sym_byte(s);
                self.update_first();
                return Ok(i32::from(symbol));
            }
            self.prev_success = 0;
            let mut remaining = self.ctx_nsyms(self.min_context) as u32 - 1;
            loop {
                s += STATE_SIZE;
                cum += self.sym_freq(s) as u32;
                if cum > count {
                    let f = self.sym_freq(s) as u32;
                    self.rd.consume(br, cum - f, f)?;
                    self.found = s;
                    let symbol = self.sym_byte(s);
                    self.update_later();
                    return Ok(i32::from(symbol));
                }
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
            if count >= self.ctx_total(self.min_context) as u32 {
                return Ok(-2);
            }
            self.hi_bits = u32::from(hb2flag(self.sym_byte(self.found)));
            let total = self.ctx_total(self.min_context) as u32;
            self.rd.consume(br, cum, total.wrapping_sub(cum))?;
            if self.esc_count == 255 {
                self.char_mask.fill(0);
                self.esc_count = 1;
            } else {
                self.esc_count += 1;
            }
            let tag = self.esc_count;
            let mut s = self.ctx_syms(self.min_context);
            let mut n = self.ctx_nsyms(self.min_context) as u32;
            while n > 0 {
                self.char_mask[self.sym_byte(s) as usize] = tag;
                s += STATE_SIZE;
                n -= 1;
            }
        } else {
            let idx = self.bin_index();
            let prob = self.bin_summ[idx];
            if self.rd.decode_bit(br, u32::from(prob))? == 0 {
                self.bin_summ[idx] =
                    (u32::from(prob) + (1 << INT_BITS) - see_mean(u32::from(prob))) as u16;
                let os = Self::one_state(self.min_context);
                self.found = os;
                let symbol = self.sym_byte(os);
                self.update_bin();
                return Ok(i32::from(symbol));
            }
            self.bin_summ[idx] = (u32::from(prob) - see_mean(u32::from(prob))) as u16;
            self.escape_init = u32::from(EXP_ESCAPE[usize::from(self.bin_summ[idx] >> 10)]);
            if self.esc_count == 255 {
                self.char_mask.fill(0);
                self.esc_count = 1;
            } else {
                self.esc_count += 1;
            }
            let tag = self.esc_count;
            self.char_mask[self.sym_byte(Self::one_state(self.min_context)) as usize] = tag;
            self.prev_success = 0;
        }
        let mask_tag = self.esc_count;

        let mut candidates = [0u32; 256];
        loop {
            let masked = self.ctx_nsyms(self.min_context) as u32;
            loop {
                self.order_fall += 1;
                let parent = self.ctx_parent(self.min_context);
                if parent == 0 {
                    return Ok(-1);
                }
                self.min_context = parent;
                let parent_nsyms = self.ctx_nsyms(self.min_context) as u32;
                if parent_nsyms == 0 {
                    return Err(Error::Malformed("ppmd empty context"));
                }
                if parent_nsyms != masked {
                    if parent_nsyms < masked {
                        return Err(Error::Malformed("ppmd context underflow"));
                    }
                    break;
                }
            }

            let mut visible_freq = 0u32;
            let mut s = self.ctx_syms(self.min_context);
            let mut n_visible = 0usize;
            let expected = (self.ctx_nsyms(self.min_context) as u32 - masked) as usize;
            let mut scanned = 0usize;
            loop {
                if self.char_mask[self.sym_byte(s) as usize] != mask_tag {
                    if n_visible >= candidates.len() {
                        return Err(Error::Malformed("ppmd escape candidate overflow"));
                    }
                    visible_freq += self.sym_freq(s) as u32;
                    candidates[n_visible] = s;
                    n_visible += 1;
                }
                s += STATE_SIZE;
                scanned += 1;
                if n_visible == expected || scanned > 4096 {
                    break;
                }
            }
            if n_visible != expected {
                return Err(Error::Malformed("ppmd escape accounting"));
            }

            let (see_idx, mut esc_freq) = self.esc_estimate(masked);
            esc_freq += visible_freq;
            let count = self.rd.threshold(esc_freq)?;

            if count < visible_freq {
                let mut cum = 0u32;
                let mut pick = 0usize;
                loop {
                    cum += self.sym_freq(candidates[pick]) as u32;
                    if cum > count {
                        break;
                    }
                    pick += 1;
                    if pick >= candidates.len() {
                        return Err(Error::Malformed("ppmd escape pick"));
                    }
                }
                let s = candidates[pick];
                let f = self.sym_freq(s) as u32;
                self.rd.consume(br, cum - f, f)?;
                if let Some(idx) = see_idx {
                    self.see_adapt(idx);
                }
                self.found = s;
                let symbol = self.sym_byte(s);
                self.update_escaped();
                return Ok(i32::from(symbol));
            }
            if count >= esc_freq {
                return Ok(-2);
            }
            self.rd
                .consume(br, visible_freq, esc_freq.wrapping_sub(visible_freq))?;
            if let Some(idx) = see_idx {
                let summ = self.see[idx].summ;
                self.see[idx].summ = summ.wrapping_add(esc_freq as u16);
            }
            let mut i = n_visible;
            while i > 0 {
                i -= 1;
                self.char_mask[self.sym_byte(candidates[i]) as usize] = mask_tag;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unpack3::BitReader3;
    use alloc::vec::Vec;

    #[test]
    fn new_rejects_a_heap_smaller_than_one_unit() {
        assert!(Ppmd7::new(UNIT_SIZE - 1).is_err());
        assert!(Ppmd7::new(0).is_err());
        assert!(Ppmd7::new(UNIT_SIZE).is_ok());
    }

    #[test]
    fn order_zero_root_starts_with_256_unit_frequency_symbols() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        p.init_model(2, 2);
        assert_eq!(p.ctx_nsyms(p.min_context), 256);
        assert_eq!(p.ctx_total(p.min_context), 257);
        let base = p.ctx_syms(p.min_context);
        for i in 0..256u32 {
            assert_eq!(p.sym_byte(base + i * STATE_SIZE), i as u8);
            assert_eq!(p.sym_freq(base + i * STATE_SIZE), 1);
        }
    }

    #[test]
    fn unit_size_classes_cover_one_through_128() {
        let p = Ppmd7::new(1 << 12).unwrap();
        for nu in 1..=128u32 {
            let idx = p.index_of(nu);
            assert!(idx < NUM_INDEXES as u32);
            assert!(
                p.units_of(idx) >= nu,
                "index_of({nu}) = {idx} holds only {} units",
                p.units_of(idx)
            );
        }
    }

    #[test]
    fn range_init_refuses_an_all_ones_code() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        let mut br = BitReader3::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        assert!(p.init_range_rar(&mut br).is_err());
    }

    #[test]
    fn range_init_accepts_a_non_saturating_code() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        let mut br = BitReader3::new(&[0x00, 0x01, 0x02, 0x03]);
        assert!(p.init_range_rar(&mut br).is_ok());
    }

    #[test]
    fn range_init_truncates_cleanly() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        let mut br = BitReader3::new(&[0x01, 0x02]);
        assert!(p.init_range_rar(&mut br).is_err());
    }

    #[test]
    fn range_threshold_divides_range_and_returns_code_quotient() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        let mut br = BitReader3::new(&[0x41, 0x00, 0x00, 0x00]);
        p.init_range_rar(&mut br).unwrap();
        assert_eq!(p.rd.range, 0xFFFF_FFFF);
        let v = p.rd.threshold(257).unwrap();
        assert_eq!(v, 65);
        assert_eq!(p.rd.range, 0x00FF_00FF);
    }

    #[test]
    fn range_decode_bit_returns_zero_when_code_is_below_size0() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        let mut br = BitReader3::new(&[0x00, 0x00, 0x00, 0x00]);
        p.init_range_rar(&mut br).unwrap();
        let bit = p.rd.decode_bit(&mut br, 0x4000).unwrap();
        assert_eq!(bit, 0);
    }

    #[test]
    fn order_zero_context_decodes_a_crafted_symbol() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        let mut br = BitReader3::new(&[0x41, 0x00, 0x00, 0x00]);
        p.init_range_rar(&mut br).unwrap();
        p.init_model(2, 2);
        assert_eq!(p.decode_symbol(&mut br).unwrap(), 65);
    }

    #[test]
    fn escaping_past_order_zero_returns_the_corrupt_sentinel() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        let mut br = BitReader3::new(&[0xFF, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00]);
        p.init_range_rar(&mut br).unwrap();
        p.init_model(2, 2);
        assert_eq!(p.decode_symbol(&mut br).unwrap(), -1);
    }

    #[test]
    fn see_adaptation_doubles_the_estimate_when_the_countdown_expires() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        p.init_model(2, 2);
        let idx = 0;
        p.see[idx].shift = 0;
        p.see[idx].summ = 100;
        p.see[idx].count = 1;
        p.see_adapt(idx);
        assert_eq!(p.see[idx].summ, 200);
        assert_eq!(p.see[idx].shift, 1);
        assert_eq!(p.see[idx].count, 3);
    }

    #[test]
    fn see_adaptation_stops_at_the_period_ceiling() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        p.init_model(2, 2);
        let idx = 0;
        p.see[idx].shift = PERIOD_BITS as u8;
        p.see[idx].summ = 100;
        p.see[idx].count = 1;
        p.see_adapt(idx);
        assert_eq!(p.see[idx].summ, 100);
        assert_eq!(p.see[idx].count, 1);
    }

    #[test]
    fn esc_estimate_on_the_root_returns_the_dummy_frequency() {
        let mut p = Ppmd7::new(1 << 16).unwrap();
        p.init_model(2, 2);
        let (idx, esc) = p.esc_estimate(0);
        assert!(idx.is_none());
        assert_eq!(esc, 1);
    }

    #[test]
    fn unit_pool_allocation_failure_is_clean_not_a_panic() {
        let mut p = Ppmd7::new(UNIT_SIZE * 4).unwrap();
        p.init_model(2, 2);
        let mut count = 0;
        while p.alloc(0).is_some() {
            count += 1;
            if count > 1000 {
                break;
            }
        }
        let _ = p.alloc(0);
    }

    #[test]
    fn free_list_round_trips_a_block() {
        let mut p = Ppmd7::new(1 << 12).unwrap();
        p.init_model(2, 2);
        let node = p.alloc(0).expect("one unit");
        p.free_push(node, 0);
        assert_eq!(p.free_pop(0), node);
    }

    #[test]
    fn decode_never_panics_on_arbitrary_bytes() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for max_order in [2u32, 4, 8, 16] {
            for len in [0usize, 1, 3, 4, 5, 16, 64, 256] {
                let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xFF) as u8).collect();
                let mut p = match Ppmd7::new(1 << 12) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                p.init_model(max_order, 2);
                let mut br = BitReader3::new(&bytes);
                if p.init_range_rar(&mut br).is_err() {
                    continue;
                }
                for _ in 0..64 {
                    match p.decode_symbol(&mut br) {
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
    }

    #[test]
    fn decode_does_not_grow_the_arena() {
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let arena_size = 1 << 12;
        let mut p = Ppmd7::new(arena_size).unwrap();
        let pool_len = p.pool.len();
        p.init_model(4, 2);
        let bytes: Vec<u8> = (0..128).map(|_| (next() & 0xFF) as u8).collect();
        let mut br = BitReader3::new(&bytes);
        if p.init_range_rar(&mut br).is_ok() {
            for _ in 0..32 {
                if p.decode_symbol(&mut br).is_err() {
                    break;
                }
            }
        }
        assert_eq!(p.pool.len(), pool_len);
    }
}
