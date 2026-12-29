// SPDX-License-Identifier: AGPL-3.0-only

//! `#![no_std] + alloc` hash-consed Boolean register-tape compiler (`fredkin::lower`) for
//! candidate-file metadata fact filtering.
//!
//! Lowers compound Boolean filter ASTs (`AND`, `OR`, `NOT`, `XOR`, `ITE`/`MUX`) through a
//! hash-consed [`IteDag`] into a branchless linear register tape ([`FactBitmaskTape`]) over
//! [`BitmaskOp`] (`And`, `Xor`, `Mux`) with:
//! - **Free polarity inversion** ([`BitmaskVal`] `{ reg, neg }`, constant-`0` sentinel `u32::MAX`),
//! - **Gate-table algebraic reductions** (`ite` collapses to `And`, De Morgan `Or`, or `Xor`
//!   whenever operands are constant or related; `Mux` normalizes control and `then`-branch
//!   polarity to maximize CSE sharing),
//! - **Dead-code elimination** (`remove_dead` reverse liveness sweep dropping unreachable or
//!   cancelled intermediate instructions and compacting registers densely),
//! - **Single-pass branchless evaluation** across `u64` (64 files), `[u64; 8]` (512 files), and
//!   arbitrary `&[[u64; N]]` batches, wired directly to [`crate::filter::Filter`] via
//!   [`CompiledFilterTape`].

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::filter::{Expr, Field, Filter, Op as FilterOp, predicate_matches};

/// Node identifier inside an [`IteDag`].
pub type TermId = u32;

/// Single node in a hash-consed `ite(c, t, e)` Boolean DAG.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IteNode {
    /// Constant Boolean (`false` or `true`).
    Const(bool),
    /// Atom bitmask slot index (`0..vars`).
    Var(u32),
    /// Controlled choice `if c then t else e`.
    Ite(TermId, TermId, TermId),
}

const EMPTY_SLOT: u32 = u32::MAX;

#[inline]
fn hash_ite_node(node: IteNode) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |v: u32| {
        for b in v.to_le_bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    match node {
        IteNode::Const(b) => {
            mix(0);
            mix(u32::from(b));
        }
        IteNode::Var(v) => {
            mix(1);
            mix(v);
        }
        IteNode::Ite(c, t, e) => {
            mix(2);
            mix(c);
            mix(t);
            mix(e);
        }
    }
    h ^ (h >> 32)
}

/// `#![no_std]` hash-consed `ite` DAG arena for Boolean filter lowering.
#[derive(Clone, Debug)]
pub struct IteDag {
    nodes: Vec<IteNode>,
    buckets: Vec<u32>,
}

impl Default for IteDag {
    fn default() -> Self {
        Self::new()
    }
}

impl IteDag {
    /// Create a fresh arena pre-populated with `Const(false)` (`0`) and `Const(true)` (`1`).
    #[must_use]
    pub fn new() -> Self {
        let mut dag = Self {
            nodes: Vec::with_capacity(32),
            buckets: vec![EMPTY_SLOT; 64],
        };
        let f = dag.intern(IteNode::Const(false));
        let t = dag.intern(IteNode::Const(true));
        debug_assert_eq!(f, 0);
        debug_assert_eq!(t, 1);
        dag
    }

    fn grow(&mut self) {
        let cap = (self.buckets.len() * 2).max(64);
        let mut next = vec![EMPTY_SLOT; cap];
        let mask = cap - 1;
        for (idx, &node) in self.nodes.iter().enumerate() {
            let mut slot = (hash_ite_node(node) as usize) & mask;
            while next[slot] != EMPTY_SLOT {
                slot = (slot + 1) & mask;
            }
            next[slot] = idx as u32;
        }
        self.buckets = next;
    }

    /// Intern `node`, returning its unique [`TermId`].
    pub fn intern(&mut self, node: IteNode) -> TermId {
        if (self.nodes.len() + 1) * 10 >= self.buckets.len() * 7 {
            self.grow();
        }
        let mask = self.buckets.len() - 1;
        let mut slot = (hash_ite_node(node) as usize) & mask;
        loop {
            let cur = self.buckets[slot];
            if cur == EMPTY_SLOT {
                let id = self.nodes.len() as TermId;
                self.nodes.push(node);
                self.buckets[slot] = id;
                return id;
            }
            if self.nodes[cur as usize] == node {
                return cur;
            }
            slot = (slot + 1) & mask;
        }
    }

    #[inline]
    pub fn konst(&mut self, b: bool) -> TermId {
        u32::from(b)
    }

    #[inline]
    pub fn var(&mut self, slot: u32) -> TermId {
        self.intern(IteNode::Var(slot))
    }

    #[inline]
    pub fn ite(&mut self, c: TermId, t: TermId, e: TermId) -> TermId {
        self.intern(IteNode::Ite(c, t, e))
    }

    #[inline]
    pub fn not(&mut self, a: TermId) -> TermId {
        self.ite(a, 0, 1)
    }

    #[inline]
    pub fn and(&mut self, a: TermId, b: TermId) -> TermId {
        self.ite(a, b, 0)
    }

    #[inline]
    pub fn or(&mut self, a: TermId, b: TermId) -> TermId {
        self.ite(a, 1, b)
    }

    #[inline]
    pub fn xor(&mut self, a: TermId, b: TermId) -> TermId {
        let nb = self.not(b);
        self.ite(a, nb, b)
    }

    #[inline]
    #[must_use]
    pub fn get(&self, id: TermId) -> IteNode {
        self.nodes[id as usize]
    }

    /// Post-order topological listing of distinct subterms reachable from `root`.
    #[must_use]
    pub fn subterms(&self, root: TermId) -> Vec<TermId> {
        let mut seen = vec![false; self.nodes.len()];
        let mut order = Vec::new();
        let mut stack = vec![(root, false)];
        while let Some((id, expanded)) = stack.pop() {
            if expanded {
                order.push(id);
            } else if !seen[id as usize] {
                seen[id as usize] = true;
                stack.push((id, true));
                if let IteNode::Ite(c, t, e) = self.get(id) {
                    stack.push((e, false));
                    stack.push((t, false));
                    stack.push((c, false));
                }
            }
        }
        order
    }

    #[inline]
    #[must_use]
    pub fn dsize(&self, root: TermId) -> usize {
        self.subterms(root).len()
    }

    /// Evaluate `root` directly on scalar Boolean inputs.
    #[must_use]
    pub fn eval_bool(&self, root: TermId, atoms: &[bool]) -> bool {
        let subs = self.subterms(root);
        let mut vals: BTreeMap<TermId, bool> = BTreeMap::new();
        for id in subs {
            let v = match self.get(id) {
                IteNode::Const(b) => b,
                IteNode::Var(i) => atoms.get(i as usize).copied().unwrap_or(false),
                IteNode::Ite(c, t, e) => {
                    if vals[&c] {
                        vals[&t]
                    } else {
                        vals[&e]
                    }
                }
            };
            vals.insert(id, v);
        }
        vals[&root]
    }
}

/// Compound Boolean filter AST (`Const`, `Var`, `Not`, `And`, `Or`, `Xor`, `Ite`) over atom slots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactBoolExpr {
    Const(bool),
    Var(u32),
    Not(Box<FactBoolExpr>),
    And(Box<FactBoolExpr>, Box<FactBoolExpr>),
    Or(Box<FactBoolExpr>, Box<FactBoolExpr>),
    Xor(Box<FactBoolExpr>, Box<FactBoolExpr>),
    Ite(Box<FactBoolExpr>, Box<FactBoolExpr>, Box<FactBoolExpr>),
}

impl FactBoolExpr {
    #[inline]
    #[must_use]
    pub fn konst(b: bool) -> Self {
        Self::Const(b)
    }

    #[inline]
    #[must_use]
    pub fn var(slot: u32) -> Self {
        Self::Var(slot)
    }

    #[inline]
    #[must_use]
    pub fn atom(slot: u32) -> Self {
        Self::Var(slot)
    }

    #[inline]
    #[must_use]
    #[allow(clippy::should_implement_trait)]
    pub fn not(a: Self) -> Self {
        Self::Not(Box::new(a))
    }

    #[inline]
    #[must_use]
    pub fn and(a: Self, b: Self) -> Self {
        Self::And(Box::new(a), Box::new(b))
    }

    #[inline]
    #[must_use]
    pub fn or(a: Self, b: Self) -> Self {
        Self::Or(Box::new(a), Box::new(b))
    }

    #[inline]
    #[must_use]
    pub fn xor(a: Self, b: Self) -> Self {
        Self::Xor(Box::new(a), Box::new(b))
    }

    #[inline]
    #[must_use]
    pub fn ite(c: Self, t: Self, e: Self) -> Self {
        Self::Ite(Box::new(c), Box::new(t), Box::new(e))
    }

    #[inline]
    #[must_use]
    pub fn mux(c: Self, t: Self, e: Self) -> Self {
        Self::ite(c, t, e)
    }

    /// Highest referenced atom slot + 1 (`0` if purely constant).
    #[must_use]
    pub fn num_vars(&self) -> u32 {
        match self {
            Self::Const(_) => 0,
            Self::Var(i) => i.saturating_add(1),
            Self::Not(a) => a.num_vars(),
            Self::And(a, b) | Self::Or(a, b) | Self::Xor(a, b) => a.num_vars().max(b.num_vars()),
            Self::Ite(c, t, e) => c.num_vars().max(t.num_vars()).max(e.num_vars()),
        }
    }

    /// Reference recursive scalar AST evaluator.
    #[must_use]
    pub fn eval_bool(&self, atoms: &[bool]) -> bool {
        match self {
            Self::Const(b) => *b,
            Self::Var(i) => atoms.get(*i as usize).copied().unwrap_or(false),
            Self::Not(a) => !a.eval_bool(atoms),
            Self::And(a, b) => a.eval_bool(atoms) && b.eval_bool(atoms),
            Self::Or(a, b) => a.eval_bool(atoms) || b.eval_bool(atoms),
            Self::Xor(a, b) => a.eval_bool(atoms) ^ b.eval_bool(atoms),
            Self::Ite(c, t, e) => {
                if c.eval_bool(atoms) {
                    t.eval_bool(atoms)
                } else {
                    e.eval_bool(atoms)
                }
            }
        }
    }

    /// Lower this AST into `dag`, returning its hash-consed [`TermId`].
    pub fn lower_into(&self, dag: &mut IteDag) -> TermId {
        match self {
            Self::Const(b) => dag.konst(*b),
            Self::Var(i) => dag.var(*i),
            Self::Not(a) => {
                let ia = a.lower_into(dag);
                dag.not(ia)
            }
            Self::And(a, b) => {
                let ia = a.lower_into(dag);
                let ib = b.lower_into(dag);
                dag.and(ia, ib)
            }
            Self::Or(a, b) => {
                let ia = a.lower_into(dag);
                let ib = b.lower_into(dag);
                dag.or(ia, ib)
            }
            Self::Xor(a, b) => {
                let ia = a.lower_into(dag);
                let ib = b.lower_into(dag);
                dag.xor(ia, ib)
            }
            Self::Ite(c, t, e) => {
                let ic = c.lower_into(dag);
                let it = t.lower_into(dag);
                let ie = e.lower_into(dag);
                dag.ite(ic, it, ie)
            }
        }
    }
}

/// Register operand with free polarity inversion (`reg == u32::MAX` denotes constant `0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BitmaskVal {
    pub reg: u32,
    pub neg: bool,
}

impl BitmaskVal {
    pub const FALSE: Self = Self {
        reg: u32::MAX,
        neg: false,
    };
    pub const TRUE: Self = Self {
        reg: u32::MAX,
        neg: true,
    };

    #[inline]
    #[must_use]
    pub const fn inv(self) -> Self {
        Self {
            reg: self.reg,
            neg: !self.neg,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_const(self) -> Option<bool> {
        if self.reg == u32::MAX {
            Some(self.neg)
        } else {
            None
        }
    }
}

/// Linear bitwise instruction on [`BitmaskVal`] registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BitmaskOp {
    And(BitmaskVal, BitmaskVal),
    Xor(BitmaskVal, BitmaskVal),
    Mux(BitmaskVal, BitmaskVal, BitmaskVal),
}

#[derive(Default)]
struct TapeBuilder {
    vars: u32,
    ops: Vec<BitmaskOp>,
    seen: BTreeMap<BitmaskOp, u32>,
}

impl TapeBuilder {
    fn emit(&mut self, op: BitmaskOp) -> BitmaskVal {
        let reg = *self.seen.entry(op).or_insert_with(|| {
            self.ops.push(op);
            self.vars + self.ops.len() as u32 - 1
        });
        BitmaskVal { reg, neg: false }
    }

    fn and(&mut self, a: BitmaskVal, b: BitmaskVal) -> BitmaskVal {
        if a == BitmaskVal::FALSE || b == BitmaskVal::FALSE || a == b.inv() {
            return BitmaskVal::FALSE;
        }
        if a == BitmaskVal::TRUE || a == b {
            return b;
        }
        if b == BitmaskVal::TRUE {
            return a;
        }
        self.emit(BitmaskOp::And(a.min(b), a.max(b)))
    }

    fn xor(&mut self, a: BitmaskVal, b: BitmaskVal) -> BitmaskVal {
        let neg = a.neg ^ b.neg;
        let x = BitmaskVal { neg: false, ..a };
        let y = BitmaskVal { neg: false, ..b };
        let r = if x == y {
            BitmaskVal::FALSE
        } else if x.reg == u32::MAX {
            y
        } else if y.reg == u32::MAX {
            x
        } else if x.reg >= self.vars
            && let BitmaskOp::Xor(u, v) = self.ops[(x.reg - self.vars) as usize]
            && (u == y || v == y)
        {
            if u == y { v } else { u }
        } else if y.reg >= self.vars
            && let BitmaskOp::Xor(u, v) = self.ops[(y.reg - self.vars) as usize]
            && (u == x || v == x)
        {
            if u == x { v } else { u }
        } else {
            self.emit(BitmaskOp::Xor(x.min(y), x.max(y)))
        };
        BitmaskVal {
            neg: r.neg ^ neg,
            ..r
        }
    }

    fn ite(&mut self, c: BitmaskVal, t: BitmaskVal, e: BitmaskVal) -> BitmaskVal {
        if c == BitmaskVal::TRUE {
            return t;
        }
        if c == BitmaskVal::FALSE {
            return e;
        }
        if c.neg {
            return self.ite(c.inv(), e, t);
        }
        if t == e {
            return t;
        }
        if t == BitmaskVal::TRUE || t == c {
            return self.and(c.inv(), e.inv()).inv();
        }
        if t == BitmaskVal::FALSE || t == c.inv() {
            return self.and(c.inv(), e);
        }
        if e == BitmaskVal::FALSE || e == c {
            return self.and(c, t);
        }
        if e == BitmaskVal::TRUE || e == c.inv() {
            return self.and(c, t.inv()).inv();
        }
        if t == e.inv() {
            return self.xor(c, e);
        }
        if t.neg {
            return self.ite(c, t.inv(), e.inv()).inv();
        }
        self.emit(BitmaskOp::Mux(c, t, e))
    }
}

#[inline]
fn op_operands(op: BitmaskOp) -> ([BitmaskVal; 3], usize) {
    match op {
        BitmaskOp::And(x, y) | BitmaskOp::Xor(x, y) => ([x, y, x], 2),
        BitmaskOp::Mux(c, x, y) => ([c, x, y], 3),
    }
}

const STACK_REGS_U64: usize = 128;
const STACK_REGS_512: usize = 64;

/// Compiled branchless register tape for candidate-file fact bitmasks (`0..vars` = input atom
/// registers, `vars + i` = output of `ops[i]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactBitmaskTape {
    pub vars: u32,
    pub ops: Vec<BitmaskOp>,
    pub out: BitmaskVal,
}

impl FactBitmaskTape {
    /// Compile a [`FactBoolExpr`] AST into a minimal hash-consed register tape.
    #[must_use]
    pub fn compile(expr: &FactBoolExpr) -> Self {
        let vars = expr.num_vars();
        let mut dag = IteDag::new();
        let root = expr.lower_into(&mut dag);
        Self::from_ite_dag(&dag, root, vars)
    }

    /// Lower `root` of an [`IteDag`] over `vars` atom slots into a dead-code-eliminated register tape.
    #[must_use]
    pub fn from_ite_dag(dag: &IteDag, root: TermId, vars: u32) -> Self {
        let mut b = TapeBuilder {
            vars,
            ..TapeBuilder::default()
        };
        let subs = dag.subterms(root);
        let mut val_map: BTreeMap<TermId, BitmaskVal> = BTreeMap::new();
        for u in subs {
            let v = match dag.get(u) {
                IteNode::Const(k) => {
                    if k {
                        BitmaskVal::TRUE
                    } else {
                        BitmaskVal::FALSE
                    }
                }
                IteNode::Var(i) => BitmaskVal { reg: i, neg: false },
                IteNode::Ite(c, t, e) => b.ite(val_map[&c], val_map[&t], val_map[&e]),
            };
            val_map.insert(u, v);
        }
        let mut tape = Self {
            vars,
            ops: b.ops,
            out: val_map[&root],
        };
        tape.remove_dead();
        tape
    }

    /// Total register slots required (`vars as usize + ops.len()`).
    #[inline]
    #[must_use]
    pub fn total_regs(&self) -> usize {
        self.vars as usize + self.ops.len()
    }

    /// Mask of which input variable slots (`0..vars`) are actually read by `ops` or `out`.
    #[must_use]
    pub fn live_input_vars(&self) -> Vec<bool> {
        let n = self.vars as usize;
        let mut used = vec![false; n];
        if (self.out.reg as usize) < n {
            used[self.out.reg as usize] = true;
        }
        for &op in &self.ops {
            let (vals, k) = op_operands(op);
            for v in &vals[..k] {
                if (v.reg as usize) < n {
                    used[v.reg as usize] = true;
                }
            }
        }
        used
    }

    /// Reverse liveness pass dropping unreachable ops and renumbering live registers densely.
    pub fn remove_dead(&mut self) {
        let n = self.vars as usize;
        let mut live = vec![false; n + self.ops.len()];
        if self.out.reg != u32::MAX {
            live[self.out.reg as usize] = true;
        }
        for i in (0..self.ops.len()).rev() {
            if live[n + i] {
                let (vals, k) = op_operands(self.ops[i]);
                for v in &vals[..k] {
                    if v.reg != u32::MAX {
                        live[v.reg as usize] = true;
                    }
                }
            }
        }
        let mut remap: Vec<u32> = (0..self.vars).collect();
        let mut kept = Vec::with_capacity(self.ops.len());
        let fix = |v: BitmaskVal, map: &[u32]| {
            if v.reg == u32::MAX {
                v
            } else {
                BitmaskVal {
                    reg: map[v.reg as usize],
                    neg: v.neg,
                }
            }
        };
        for (i, &op) in self.ops.iter().enumerate() {
            let new_reg = if live[n + i] {
                kept.push(match op {
                    BitmaskOp::And(x, y) => BitmaskOp::And(fix(x, &remap), fix(y, &remap)),
                    BitmaskOp::Xor(x, y) => BitmaskOp::Xor(fix(x, &remap), fix(y, &remap)),
                    BitmaskOp::Mux(c, x, y) => {
                        BitmaskOp::Mux(fix(c, &remap), fix(x, &remap), fix(y, &remap))
                    }
                });
                self.vars + kept.len() as u32 - 1
            } else {
                u32::MAX
            };
            remap.push(new_reg);
        }
        self.out = fix(self.out, &remap);
        self.ops = kept;
    }

    /// Evaluate the tape branchlessly across 64 parallel candidate files (`u64`) using
    /// caller-provided `regs` (`regs.len() >= self.total_regs()`), performing **zero heap allocations**.
    #[inline]
    #[must_use]
    pub fn eval_u64_with_scratch(&self, atoms: &[u64], regs: &mut [u64]) -> u64 {
        if let Some(k) = self.out.is_const() {
            return if k { !0u64 } else { 0u64 };
        }
        let n_vars = self.vars as usize;
        assert!(regs.len() >= n_vars + self.ops.len());
        for (i, slot) in regs.iter_mut().enumerate().take(n_vars) {
            *slot = atoms.get(i).copied().unwrap_or(0);
        }
        #[inline(always)]
        fn rd(regs: &[u64], v: BitmaskVal) -> u64 {
            let r = if v.reg == u32::MAX {
                0u64
            } else {
                regs[v.reg as usize]
            };
            if v.neg { !r } else { r }
        }
        for (i, &op) in self.ops.iter().enumerate() {
            regs[n_vars + i] = match op {
                BitmaskOp::And(x, y) => rd(regs, x) & rd(regs, y),
                BitmaskOp::Xor(x, y) => rd(regs, x) ^ rd(regs, y),
                BitmaskOp::Mux(c, x, y) => {
                    let (cv, xv, yv) = (rd(regs, c), rd(regs, x), rd(regs, y));
                    yv ^ (cv & (xv ^ yv))
                }
            };
        }
        rd(regs, self.out)
    }

    /// Evaluate the tape branchlessly across 64 parallel candidate files (`u64`), using a stack
    /// register file with **zero heap allocations** whenever `total_regs() <= 128`.
    #[inline]
    #[must_use]
    pub fn eval_u64(&self, atoms: &[u64]) -> u64 {
        if let Some(k) = self.out.is_const() {
            return if k { !0u64 } else { 0u64 };
        }
        let need = self.total_regs();
        if need <= STACK_REGS_U64 {
            let mut stack = [0u64; STACK_REGS_U64];
            self.eval_u64_with_scratch(atoms, &mut stack[..need])
        } else {
            let mut heap = vec![0u64; need];
            self.eval_u64_with_scratch(atoms, &mut heap)
        }
    }

    /// Evaluate the tape branchlessly across `64 * N` parallel items (`&[[u64; N]]`) using
    /// caller-provided `regs`, performing **zero heap allocations**.
    #[inline]
    #[must_use]
    pub fn eval_lanes_with_scratch<const N: usize>(
        &self,
        atoms: &[[u64; N]],
        regs: &mut [[u64; N]],
    ) -> [u64; N] {
        if let Some(k) = self.out.is_const() {
            return if k { [!0u64; N] } else { [0u64; N] };
        }
        let n_vars = self.vars as usize;
        assert!(regs.len() >= n_vars + self.ops.len());
        for (i, slot) in regs.iter_mut().enumerate().take(n_vars) {
            *slot = atoms.get(i).copied().unwrap_or([0u64; N]);
        }
        #[inline(always)]
        fn rd<const N: usize>(regs: &[[u64; N]], v: BitmaskVal) -> [u64; N] {
            let mut r = if v.reg == u32::MAX {
                [0u64; N]
            } else {
                regs[v.reg as usize]
            };
            if v.neg {
                for w in &mut r {
                    *w = !*w;
                }
            }
            r
        }
        for (i, &op) in self.ops.iter().enumerate() {
            let mut r = [0u64; N];
            match op {
                BitmaskOp::And(x, y) => {
                    let (xv, yv) = (rd(regs, x), rd(regs, y));
                    for k in 0..N {
                        r[k] = xv[k] & yv[k];
                    }
                }
                BitmaskOp::Xor(x, y) => {
                    let (xv, yv) = (rd(regs, x), rd(regs, y));
                    for k in 0..N {
                        r[k] = xv[k] ^ yv[k];
                    }
                }
                BitmaskOp::Mux(c, x, y) => {
                    let (cv, xv, yv) = (rd(regs, c), rd(regs, x), rd(regs, y));
                    for k in 0..N {
                        r[k] = yv[k] ^ (cv[k] & (xv[k] ^ yv[k]));
                    }
                }
            }
            regs[n_vars + i] = r;
        }
        rd(regs, self.out)
    }

    /// Evaluate the tape branchlessly across `64 * N` parallel items (`&[[u64; N]]`).
    #[inline]
    #[must_use]
    pub fn eval_lanes<const N: usize>(&self, atoms: &[[u64; N]]) -> [u64; N] {
        if let Some(k) = self.out.is_const() {
            return if k { [!0u64; N] } else { [0u64; N] };
        }
        let need = self.total_regs();
        if N <= 8 && need <= STACK_REGS_512 {
            let mut stack = [[0u64; N]; STACK_REGS_512];
            self.eval_lanes_with_scratch(atoms, &mut stack[..need])
        } else {
            let mut heap = vec![[0u64; N]; need];
            self.eval_lanes_with_scratch(atoms, &mut heap)
        }
    }

    /// Evaluate the tape branchlessly across 512 candidate files (`[u64; 8]`) using caller-provided
    /// `regs`, performing **zero heap allocations**.
    #[inline]
    #[must_use]
    pub fn eval_u64x8_with_scratch(&self, atoms: &[[u64; 8]], regs: &mut [[u64; 8]]) -> [u64; 8] {
        self.eval_lanes_with_scratch::<8>(atoms, regs)
    }

    /// Evaluate the tape branchlessly across 512 candidate files (`[u64; 8]`), using a stack
    /// register file with **zero heap allocations** whenever `total_regs() <= 64`.
    #[inline]
    #[must_use]
    pub fn eval_u64x8(&self, atoms: &[[u64; 8]]) -> [u64; 8] {
        self.eval_lanes::<8>(atoms)
    }

    /// Single-file scalar Boolean evaluator.
    #[inline]
    #[must_use]
    pub fn eval_bool(&self, atoms: &[bool]) -> bool {
        let mut buf = [0u64; STACK_REGS_U64];
        let n = (self.vars as usize).min(STACK_REGS_U64);
        for (slot, &b) in buf[..n].iter_mut().zip(atoms) {
            *slot = u64::from(b);
        }
        (self.eval_u64(&buf[..n]) & 1) != 0
    }
}

/// Deduplicated atomic fact predicate `(path, op, value)` referenced by a [`CompiledFilterTape`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilterAtom {
    pub path: String,
    pub op: FilterOp,
    pub value: String,
}

impl FilterAtom {
    #[must_use]
    pub fn new(path: &str, op: FilterOp, value: &str) -> Self {
        Self {
            path: String::from(path),
            op,
            value: String::from(value),
        }
    }

    /// Evaluate this atomic predicate against a single file's `facts`.
    #[inline]
    #[must_use]
    pub fn matches(&self, facts: &[Field]) -> bool {
        predicate_matches(&self.path, self.op, &self.value, facts)
    }
}

/// Compiled `rgx` fact filter combining deduplicated [`FilterAtom`]s with a dead-code-eliminated
/// [`FactBitmaskTape`] evaluated across `u64` / `[u64; 8]` candidate-file batches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledFilterTape {
    pub atoms: Vec<FilterAtom>,
    pub live_atoms: Vec<bool>,
    pub tape: FactBitmaskTape,
}

impl CompiledFilterTape {
    /// Compile a parsed [`Filter`] into a [`CompiledFilterTape`].
    #[must_use]
    pub fn from_filter(filter: &Filter) -> Self {
        Self::from_expr(&filter.expr)
    }

    /// Compile a [`crate::filter::Expr`] (`AND`/`OR`/`NOT` over atomic fact predicates) into a
    /// deduplicated [`CompiledFilterTape`].
    #[must_use]
    pub fn from_expr(expr: &Expr) -> Self {
        fn lower_filter_expr(
            e: &Expr,
            dag: &mut IteDag,
            atom_index: &mut BTreeMap<FilterAtom, u32>,
            atoms: &mut Vec<FilterAtom>,
        ) -> TermId {
            match e {
                Expr::And(a, b) => {
                    let la = lower_filter_expr(a, dag, atom_index, atoms);
                    let lb = lower_filter_expr(b, dag, atom_index, atoms);
                    dag.and(la, lb)
                }
                Expr::Or(a, b) => {
                    let la = lower_filter_expr(a, dag, atom_index, atoms);
                    let lb = lower_filter_expr(b, dag, atom_index, atoms);
                    dag.or(la, lb)
                }
                Expr::Xor(a, b) => {
                    let la = lower_filter_expr(a, dag, atom_index, atoms);
                    let lb = lower_filter_expr(b, dag, atom_index, atoms);
                    dag.xor(la, lb)
                }
                Expr::Ite(c, t, f) => {
                    let lc = lower_filter_expr(c, dag, atom_index, atoms);
                    let lt = lower_filter_expr(t, dag, atom_index, atoms);
                    let lf = lower_filter_expr(f, dag, atom_index, atoms);
                    dag.ite(lc, lt, lf)
                }
                Expr::Not(inner) => {
                    let li = lower_filter_expr(inner, dag, atom_index, atoms);
                    dag.not(li)
                }
                Expr::Predicate { path, op, value } => {
                    let key = FilterAtom {
                        path: path.clone(),
                        op: *op,
                        value: value.clone(),
                    };
                    let slot = if let Some(&existing) = atom_index.get(&key) {
                        existing
                    } else {
                        let idx = atoms.len() as u32;
                        atoms.push(key.clone());
                        atom_index.insert(key, idx);
                        idx
                    };
                    dag.var(slot)
                }
            }
        }

        let mut dag = IteDag::new();
        let mut atom_index = BTreeMap::new();
        let mut atoms = Vec::new();
        let root = lower_filter_expr(expr, &mut dag, &mut atom_index, &mut atoms);
        let tape = FactBitmaskTape::from_ite_dag(&dag, root, atoms.len() as u32);
        let live_atoms = tape.live_input_vars();
        Self {
            atoms,
            live_atoms,
            tape,
        }
    }

    /// Compile an arbitrary compound [`FactBoolExpr`] (`AND`/`OR`/`NOT`/`XOR`/`ITE`) over an
    /// explicit list of [`FilterAtom`]s.
    #[must_use]
    pub fn from_compound(atoms: Vec<FilterAtom>, expr: &FactBoolExpr) -> Self {
        let mut dag = IteDag::new();
        let root = expr.lower_into(&mut dag);
        let vars = (atoms.len() as u32).max(expr.num_vars());
        let tape = FactBitmaskTape::from_ite_dag(&dag, root, vars);
        let live_atoms = tape.live_input_vars();
        Self {
            atoms,
            live_atoms,
            tape,
        }
    }

    /// Evaluate the compiled filter tape on a single file's `facts`, combining CSE memoization,
    /// dead-code elimination, and demand-mask short-circuiting with zero heap allocations.
    #[inline]
    #[must_use]
    pub fn matches(&self, facts: &[Field]) -> bool {
        (self.eval_batch_u64(&[facts]) & 1) != 0
    }

    /// Demand-driven 64-lane evaluator combining CSE memoization (`computed[r]`), dead-code
    /// elimination, and `ctz64` lane-mask short-circuiting (`And` passes `missing & vx` to `y`;
    /// `Mux` splits `missing & vc` and `missing & !vc`) with zero heap allocations.
    #[inline]
    fn eval_word64_demand<T, F>(
        &self,
        chunk: &[T],
        facts_of: &F,
        vals: &mut [u64],
        computed: &mut [u64],
    ) -> u64
    where
        F: Fn(&T) -> &[Field],
    {
        let count = chunk.len().min(64);
        if count == 0 {
            return 0;
        }
        let tail_mask = if count == 64 {
            !0u64
        } else {
            (1u64 << count) - 1
        };
        if let Some(k) = self.tape.out.is_const() {
            return if k { tail_mask } else { 0 };
        }
        let need = self.tape.total_regs();
        vals[..need].fill(0);
        computed[..need].fill(0);

        fn go<T, F>(
            this: &CompiledFilterTape,
            v: BitmaskVal,
            care: u64,
            chunk: &[T],
            facts_of: &F,
            vals: &mut [u64],
            computed: &mut [u64],
        ) -> u64
        where
            F: Fn(&T) -> &[Field],
        {
            if care == 0 {
                return 0;
            }
            if v.reg == u32::MAX {
                return if v.neg { care } else { 0 };
            }
            let r = v.reg as usize;
            let missing = care & !computed[r];
            if missing != 0 {
                let n_vars = this.tape.vars as usize;
                let new_v = if r < n_vars {
                    let mut m = 0u64;
                    if let Some(atom) = this.atoms.get(r) {
                        let mut rem = missing;
                        while rem != 0 {
                            let b = rem.trailing_zeros() as usize;
                            rem &= rem - 1;
                            if atom.matches(facts_of(&chunk[b])) {
                                m |= 1u64 << b;
                            }
                        }
                    }
                    m
                } else {
                    match this.tape.ops[r - n_vars] {
                        BitmaskOp::And(x, y) => {
                            let vx = go(this, x, missing, chunk, facts_of, vals, computed);
                            let vy = go(this, y, missing & vx, chunk, facts_of, vals, computed);
                            vx & vy
                        }
                        BitmaskOp::Xor(x, y) => {
                            let vx = go(this, x, missing, chunk, facts_of, vals, computed);
                            let vy = go(this, y, missing, chunk, facts_of, vals, computed);
                            (vx ^ vy) & missing
                        }
                        BitmaskOp::Mux(c, x, y) => {
                            let vc = go(this, c, missing, chunk, facts_of, vals, computed);
                            let vx = go(this, x, missing & vc, chunk, facts_of, vals, computed);
                            let vy = go(this, y, missing & !vc, chunk, facts_of, vals, computed);
                            (vx & vc) | (vy & !vc)
                        }
                    }
                };
                vals[r] |= new_v & missing;
                computed[r] |= missing;
            }
            let raw = vals[r];
            (if v.neg { !raw } else { raw }) & care
        }

        go(
            self,
            self.tape.out,
            tail_mask,
            chunk,
            facts_of,
            vals,
            computed,
        )
    }

    /// Evaluate up to 64 candidate files in one branchless/demand-masked `u64` register-tape pass.
    #[must_use]
    pub fn eval_batch_u64(&self, files: &[&[Field]]) -> u64 {
        let count = files.len().min(64);
        if count == 0 {
            return 0;
        }
        let need = self.tape.total_regs();
        if need <= STACK_REGS_U64 {
            let mut vals = [0u64; STACK_REGS_U64];
            let mut comp = [0u64; STACK_REGS_U64];
            self.eval_word64_demand(&files[..count], &|f: &&[Field]| *f, &mut vals, &mut comp)
        } else {
            let mut vals = vec![0u64; need];
            let mut comp = vec![0u64; need];
            self.eval_word64_demand(&files[..count], &|f: &&[Field]| *f, &mut vals, &mut comp)
        }
    }

    /// Evaluate up to 512 candidate files in eight demand-masked `u64` register-tape passes.
    #[must_use]
    pub fn eval_batch_512(&self, files: &[&[Field]]) -> [u64; 8] {
        let count = files.len().min(512);
        if count == 0 {
            return [0u64; 8];
        }
        let need = self.tape.total_regs().max(1);
        let mut out = [0u64; 8];
        if need <= STACK_REGS_U64 {
            let mut vals = [0u64; STACK_REGS_U64];
            let mut comp = [0u64; STACK_REGS_U64];
            for (w, slot) in out.iter_mut().enumerate() {
                let base = w * 64;
                if base >= count {
                    break;
                }
                let end = (base + 64).min(count);
                *slot = self.eval_word64_demand(
                    &files[base..end],
                    &|f: &&[Field]| *f,
                    &mut vals,
                    &mut comp,
                );
            }
        } else {
            let mut vals = vec![0u64; need];
            let mut comp = vec![0u64; need];
            for (w, slot) in out.iter_mut().enumerate() {
                let base = w * 64;
                if base >= count {
                    break;
                }
                let end = (base + 64).min(count);
                *slot = self.eval_word64_demand(
                    &files[base..end],
                    &|f: &&[Field]| *f,
                    &mut vals,
                    &mut comp,
                );
            }
        }
        out
    }

    /// Filter an arbitrary slice of items in demand-masked 64-item `u64` passes, writing packed
    /// `u64` match bitmasks into `out_words` and returning the total hit count.
    pub fn filter_with_into<T>(
        &self,
        items: &[T],
        facts_of: impl Fn(&T) -> &[Field],
        out_words: &mut Vec<u64>,
    ) -> usize {
        let n_items = items.len();
        let n_words = n_items.div_ceil(64);
        out_words.clear();
        out_words.resize(n_words, 0);
        if n_items == 0 {
            return 0;
        }
        if let Some(k) = self.tape.out.is_const() {
            if !k {
                return 0;
            }
            out_words.fill(!0u64);
            let rem = n_items & 63;
            if rem != 0 {
                *out_words.last_mut().unwrap() &= (1u64 << rem) - 1;
            }
            return n_items;
        }

        let need = self.tape.total_regs().max(1);
        let mut vals = vec![0u64; need];
        let mut comp = vec![0u64; need];
        let mut total_hits = 0usize;
        for (w_idx, slot) in out_words.iter_mut().enumerate() {
            let base = w_idx * 64;
            let end = (base + 64).min(n_items);
            let res = self.eval_word64_demand(&items[base..end], &facts_of, &mut vals, &mut comp);
            *slot = res;
            total_hits += res.count_ones() as usize;
        }
        total_hits
    }

    /// Filter a slice of candidate file fact slices (`&[&[Field]]`) in 512-file `[u64; 8]` passes.
    pub fn filter_files_into(&self, files: &[&[Field]], out_words: &mut Vec<u64>) -> usize {
        self.filter_with_into(files, |f| *f, out_words)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_truth_table_equivalence_against_ast_evaluation() {
        // 1. All 256 3-variable truth tables built via Shannon expansion + XOR/AND/OR/NOT/ITE
        for tt in 0..=255u8 {
            let x = FactBoolExpr::var;
            let leaf = |b: u8| FactBoolExpr::konst((tt >> b) & 1 == 1);
            let b00 = FactBoolExpr::ite(x(0), leaf(1), leaf(0));
            let b01 = FactBoolExpr::ite(x(0), leaf(3), leaf(2));
            let b10 = FactBoolExpr::ite(x(0), leaf(5), leaf(4));
            let b11 = FactBoolExpr::ite(x(0), leaf(7), leaf(6));
            let lo = FactBoolExpr::ite(x(1), b01, b00);
            let hi = FactBoolExpr::ite(x(1), b11, b10);
            let expr = FactBoolExpr::ite(x(2), hi, lo);

            let tape = FactBitmaskTape::compile(&expr);
            let basis = [
                0xAAAA_AAAA_AAAA_AAAAu64,
                0xCCCC_CCCC_CCCC_CCCCu64,
                0xF0F0_F0F0_F0F0_F0F0u64,
            ];
            let got = tape.eval_u64(&basis) & 0xFF;
            assert_eq!(
                got as u8, tt,
                "3-var truth table mismatch for tt={tt:#010b}"
            );
            for row in 0..8usize {
                let a = [row & 1 != 0, (row >> 1) & 1 != 0, (row >> 2) & 1 != 0];
                assert_eq!(tape.eval_bool(&a), expr.eval_bool(&a));
            }
        }

        // 2. 9-variable (512 truth-table assignments) compound expression evaluated in ONE `[u64; 8]` pass
        let x = FactBoolExpr::var;
        let expr9 = FactBoolExpr::xor(
            FactBoolExpr::ite(
                FactBoolExpr::not(FactBoolExpr::or(x(0), FactBoolExpr::not(x(1)))),
                FactBoolExpr::ite(x(2), x(3), FactBoolExpr::not(x(4))),
                FactBoolExpr::xor(x(3), FactBoolExpr::and(x(4), x(5))),
            ),
            FactBoolExpr::ite(
                x(6),
                FactBoolExpr::or(x(7), FactBoolExpr::not(x(8))),
                FactBoolExpr::xor(x(7), x(8)),
            ),
        );
        let tape9 = FactBitmaskTape::compile(&expr9);
        let basis_u64: [u64; 6] = [
            0xAAAA_AAAA_AAAA_AAAA,
            0xCCCC_CCCC_CCCC_CCCC,
            0xF0F0_F0F0_F0F0_F0F0,
            0xFF00_FF00_FF00_FF00,
            0xFFFF_0000_FFFF_0000,
            0xFFFF_FFFF_0000_0000,
        ];
        let mut basis_512 = [[0u64; 8]; 9];
        for v in 0..6 {
            basis_512[v] = [basis_u64[v]; 8];
        }
        for (v, lane) in basis_512.iter_mut().enumerate().skip(6) {
            for (w, slot) in lane.iter_mut().enumerate() {
                *slot = if ((w >> (v - 6)) & 1) == 1 {
                    !0u64
                } else {
                    0u64
                };
            }
        }
        let got_512 = tape9.eval_u64x8(&basis_512);
        for row in 0..512usize {
            let assign: [bool; 9] = core::array::from_fn(|i| ((row >> i) & 1) == 1);
            let want = expr9.eval_bool(&assign);
            let got = ((got_512[row / 64] >> (row % 64)) & 1) == 1;
            assert_eq!(got, want, "9-var 512-way mismatch at row={row:09b}");
        }
    }

    #[test]
    fn demorgan_mux_to_xor_mux_to_and_reduction_counts_and_dce() {
        let x = FactBoolExpr::var;

        // De Morgan: `!(x0 | x1)` and `!x0 & !x1` both compile to 1 `And` op (0 `Not` ops!)
        let t_demorgan_1 =
            FactBitmaskTape::compile(&FactBoolExpr::not(FactBoolExpr::or(x(0), x(1))));
        let t_demorgan_2 = FactBitmaskTape::compile(&FactBoolExpr::and(
            FactBoolExpr::not(x(0)),
            FactBoolExpr::not(x(1)),
        ));
        assert_eq!(t_demorgan_1.ops.len(), 1);
        assert!(matches!(t_demorgan_1.ops[0], BitmaskOp::And(_, _)));
        assert_eq!(t_demorgan_1, t_demorgan_2);

        // MUX -> XOR: `ite(x0, !x1, x1)` reduces to 1 `Xor` op (0 `Mux` ops)
        let t_mux_xor =
            FactBitmaskTape::compile(&FactBoolExpr::ite(x(0), FactBoolExpr::not(x(1)), x(1)));
        assert_eq!(t_mux_xor.ops.len(), 1);
        assert!(matches!(t_mux_xor.ops[0], BitmaskOp::Xor(_, _)));

        // MUX -> AND: `ite(x0, x1, false)`, `ite(x0, x1, x0)`, and `ite(x0, false, x1)` each reduce to 1 `And` op
        for e in [
            FactBoolExpr::ite(x(0), x(1), FactBoolExpr::konst(false)),
            FactBoolExpr::ite(x(0), x(1), x(0)),
            FactBoolExpr::ite(x(0), FactBoolExpr::konst(false), x(1)),
        ] {
            let t = FactBitmaskTape::compile(&e);
            assert_eq!(t.ops.len(), 1);
            assert!(matches!(t.ops[0], BitmaskOp::And(_, _)));
        }

        // MUX -> OR (via De Morgan And + free output negation): `ite(x0, true, x1)` and `ite(x0, x0, x1)` -> 1 `And` op
        for e in [
            FactBoolExpr::ite(x(0), FactBoolExpr::konst(true), x(1)),
            FactBoolExpr::ite(x(0), x(0), x(1)),
        ] {
            let t = FactBitmaskTape::compile(&e);
            assert_eq!(t.ops.len(), 1);
            assert!(matches!(t.ops[0], BitmaskOp::And(_, _)));
            assert!(t.out.neg);
        }

        // Dead-code elimination: `((mux(x0, x1, x2) & (x3 | x4)) ^ x5) ^ (mux(x0, x1, x2) & (x3 | x4))` -> `x5` (0 ops!)
        let dead_sub = FactBoolExpr::and(
            FactBoolExpr::ite(x(0), x(1), x(2)),
            FactBoolExpr::or(x(3), x(4)),
        );
        let expr_dce = FactBoolExpr::xor(FactBoolExpr::xor(dead_sub.clone(), x(5)), dead_sub);
        let t_dce = FactBitmaskTape::compile(&expr_dce);
        assert!(t_dce.ops.is_empty());
        assert_eq!(t_dce.out, BitmaskVal { reg: 5, neg: false });
        assert_eq!(
            t_dce.live_input_vars(),
            vec![false, false, false, false, false, true]
        );
    }

    #[test]
    fn compiled_filter_tape_512_file_batch_matches_rgx_filter_dsl_ast() {
        // Build 650 synthetic candidate files (> 512 so both `[u64; 8]` and `u64` tail passes execute)
        let mut corpus: Vec<Vec<Field>> = Vec::with_capacity(650);
        for i in 0..650usize {
            let ext = match i % 4 {
                0 => "pdf",
                1 => "rs",
                2 => "epub",
                _ => "json",
            };
            let pages = match i % 5 {
                0 => "4",
                1 => "12",
                2 => "48",
                3 => "120",
                _ => "300",
            };
            let author = if i % 3 == 0 { "Jane Doe" } else { "John Smith" };
            let mut f = crate::filter::file_facts(&alloc::format!("docs/item_{i}.{ext}"), ext);
            f.push(Field::new("pages", pages));
            f.push(Field::new("author", author));
            if i % 7 == 0 {
                f.push(Field::new("exif.gps", "35.68,139.76"));
            }
            corpus.push(f);
        }
        let refs: Vec<&[Field]> = corpus.iter().map(Vec::as_slice).collect();

        // Compound DSL filter with repeated atoms (`ext:pdf` appears twice -> deduplicated to 1 atom slot!)
        let dsl = "(ext:pdf AND pages:>=12 AND NOT author:\"John Smith\") \
                   OR (ext:pdf AND exif:gps) \
                   OR (lang:rust AND pages:!=4 AND NOT ext:epub)";
        let filter = Filter::parse(dsl).unwrap();
        let compiled = filter.compile_bitmask_tape();
        assert_eq!(
            compiled.atoms.len(),
            7,
            "duplicate `ext:pdf` predicate (8 total -> 7 unique) must share a single atom slot"
        );

        // Verify 512-file single chunk (`eval_batch_512`)
        let mask_512 = compiled.eval_batch_512(&refs[..512]);
        for i in 0..512usize {
            let bit = ((mask_512[i / 64] >> (i % 64)) & 1) == 1;
            let want = filter.matches(refs[i]);
            assert_eq!(bit, want, "eval_batch_512 mismatch at file {i}");
            assert_eq!(compiled.matches(refs[i]), want);
        }

        // Verify full 650-file multi-chunk pass (`filter_files_into`)
        let mut mask_words = Vec::new();
        let hits = compiled.filter_files_into(&refs, &mut mask_words);
        let mut want_hits = 0usize;
        for (i, facts) in refs.iter().enumerate() {
            let want = filter.matches(facts);
            if want {
                want_hits += 1;
            }
            let got = ((mask_words[i / 64] >> (i % 64)) & 1) == 1;
            assert_eq!(got, want, "filter_files_into mismatch at file {i}");
        }
        assert_eq!(hits, want_hits);

        // Verify compound XOR + ITE filter tape over FilterAtoms across all 650 files
        let atoms = vec![
            FilterAtom::new("ext", FilterOp::Contains, "pdf"),
            FilterAtom::new("pages", FilterOp::GreaterEq, "48"),
            FilterAtom::new("exif", FilterOp::Contains, "gps"),
        ];
        let compound_ast = FactBoolExpr::ite(
            FactBoolExpr::var(0),
            FactBoolExpr::xor(FactBoolExpr::var(1), FactBoolExpr::var(2)),
            FactBoolExpr::and(
                FactBoolExpr::var(1),
                FactBoolExpr::not(FactBoolExpr::var(2)),
            ),
        );
        let compound_tape = CompiledFilterTape::from_compound(atoms.clone(), &compound_ast);
        let mut compound_words = Vec::new();
        let compound_hits = compound_tape.filter_files_into(&refs, &mut compound_words);
        let mut expected_compound = 0usize;
        for (i, facts) in refs.iter().enumerate() {
            let a = [
                atoms[0].matches(facts),
                atoms[1].matches(facts),
                atoms[2].matches(facts),
            ];
            let want = compound_ast.eval_bool(&a);
            if want {
                expected_compound += 1;
            }
            let got = ((compound_words[i / 64] >> (i % 64)) & 1) == 1;
            assert_eq!(got, want, "compound ITE/XOR mismatch at file {i}");
        }
        assert_eq!(compound_hits, expected_compound);
    }
}
