// SPDX-License-Identifier: Apache-2.0

//! Compiling an [`Ast`] to a Thompson NFA.
//!
//! # Fragments, and why the builder returns a pair
//!
//! A concatenation of two patterns is not "compile the first, then
//! compile the second and hope": the first pattern's *outgoing* edges
//! have to be spliced into the second pattern's entry, and those edges
//! are not known until the first pattern is finished. A builder that
//! returned only an entry point cannot express that, and the splice
//! ends up joining the wrong end.
//!
//! So a fragment is a pair: an entry `pc`, and the list of `pc`s whose
//! outgoing edge is still dangling. The caller that consumes the
//! fragment patches exactly those, and only those, to its own entry.
//! `a` followed by `b` patches `a`'s exits to `b`'s entry; `a|b` patches
//! both to whatever follows; `a*` patches its own exits back to its own
//! entry.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::byteclass::ByteSet;
use super::syntax::{Assert, Ast, SyntaxError};

/// One NFA instruction.
///
/// `pc` is the index of an instruction and the "next" in a `Split` is
/// another `pc`, so every edge is a plain `usize` and the program is a
/// flat `Vec` the VM can walk without indirection.
///
/// The `Byte` variant carries a `u16` index into [`Program::sets`]
/// rather than the 256-bit `ByteSet` itself: a 100-instruction program
/// with the table inline sized every `Inst` to 48 bytes (Rust rounds
/// the variant to the widest member's alignment), and a Pike VM whose
/// program touches an L1 cache line per inst paid for a 2x reduction
/// in instruction density. The pool typically has 3 to 8 distinct sets
/// for a normal pattern, and the indirect load
/// (`prog.sets[id].contains(b)`) is what the VM's epsilon walk
/// already does for the same set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inst {
    /// Consume one byte from the set, then go to `next`.
    ///
    /// The successor is explicit rather than implied by `pc + 1`. Every
    /// other edge in the program is a patchable field, and a fragment's
    /// dangling edges are exactly those fields; an implicit successor
    /// would mean a `Byte` had an exit nothing could patch, and the
    /// first concatenation would try to patch it.
    Byte(u16, usize),
    /// Try `first`, then `second`. `first` is the higher priority.
    Split(usize, usize),
    /// Fall through to `next`.
    Jump(usize),
    /// Record a capture slot, then fall through to `next`.
    Save(usize, usize),
    /// A zero-width condition; falls through to `next` when it holds.
    Assert(Assert, usize),
    /// Accept. The VM reads captures here.
    Match,
}

/// A compiled pattern.
#[derive(Debug, Clone)]
pub struct Program {
    pub insts: Vec<Inst>,
    /// The deduped set of byte classes referenced by `Inst::Byte`. A
    /// pattern that compiles to a hundred `Byte` instructions and three
    /// distinct classes (literal `f`, `.`, `\d`) stores one entry per
    /// class here; the `Inst` body holds the index.
    pub sets: Vec<ByteSet>,
    /// `pc` of the pattern's entry.
    pub start: usize,
    /// Capture slot count, i.e. `2 * (groups + 1)`.
    pub slots: usize,
    /// Whether any path can consume a byte. A pattern that cannot
    /// (`a*`, `^x$` with no way to reach it) still has a `Match`, but a
    /// searcher can skip a whole file when this is false.
    pub consumes: bool,
}

/// A partially built pattern: where to enter, and which dangling edges
/// still need patching.
struct Fragment {
    entry: usize,
    exits: Vec<usize>,
}

/// Index one past the end of the program, standing in for "not yet
/// known". Patched by [`Nfa::patch`].
const UNSET: usize = usize::MAX;

pub fn compile(ast: &Ast, groups: usize) -> Program {
    try_compile(ast, groups).expect("NFA byte-class pool overflow (>= 65536 classes)")
}

/// Compile `ast` into a Pike VM [`Program`], returning a [`SyntaxError`] if the
/// distinct byte-class pool exceeds `u16::MAX`.
pub fn try_compile(ast: &Ast, groups: usize) -> Result<Program, SyntaxError> {
    let mut nfa = Nfa::new();
    let body = nfa.build(ast)?;
    // Slot 0 spans the whole match and slot 1 its end; the VM reads the
    // start out of slot 0, so a pattern compiled without these two
    // instructions would report every match as starting where it ended.
    let open = nfa.push(Inst::Save(0, body.entry));
    let close = nfa.push(Inst::Save(1, UNSET));
    nfa.patch(&body.exits, close);
    let m = nfa.push(Inst::Match);
    nfa.patch(&[close], m);
    let mut insts = nfa.insts;
    fold_epsilons(&mut insts);
    // `try_intern_set` already deduplicated byte classes at insertion time,
    // keeping `set_pool` within the distinct class count across the whole build.
    let sets = core::mem::take(&mut nfa.set_pool);
    Ok(Program {
        insts,
        sets,
        start: open,
        slots: 2 * (groups + 1),
        consumes: consumes_byte(ast),
    })
}

struct Nfa {
    insts: Vec<Inst>,
    /// Deduplicated set of distinct `ByteSet`s referenced by `Inst::Byte`.
    set_pool: Vec<ByteSet>,
    /// Populated once `set_pool` grows past a tiny linear threshold to keep
    /// class interning O(log K) without paying map allocations for small patterns.
    set_map: BTreeMap<ByteSet, u16>,
}

impl Nfa {
    fn new() -> Self {
        Self {
            insts: Vec::new(),
            set_pool: Vec::new(),
            set_map: BTreeMap::new(),
        }
    }

    /// Reserve or reuse a pool id for `set`, returning a clean [`SyntaxError`] if
    /// the pattern uses more than 65,535 distinct byte classes.
    fn intern_set(&mut self, set: ByteSet) -> Result<u16, SyntaxError> {
        if self.set_map.is_empty() && self.set_pool.len() < 16 {
            if let Some(pos) = self.set_pool.iter().position(|s| *s == set) {
                return Ok(pos as u16);
            }
            let id = self.set_pool.len() as u16;
            self.set_pool.push(set);
            if self.set_pool.len() == 16 {
                for (i, s) in self.set_pool.iter().enumerate() {
                    self.set_map.insert(*s, i as u16);
                }
            }
            return Ok(id);
        }
        if let Some(&id) = self.set_map.get(&set) {
            return Ok(id);
        }
        let Ok(id) = u16::try_from(self.set_pool.len()) else {
            return Err(SyntaxError {
                message: String::from("NFA byte-class pool overflow (>= 65536 distinct classes)"),
                at: 0,
            });
        };
        if id == u16::MAX {
            return Err(SyntaxError {
                message: String::from("NFA byte-class pool overflow (>= 65536 distinct classes)"),
                at: 0,
            });
        }
        self.set_pool.push(set);
        self.set_map.insert(set, id);
        Ok(id)
    }
}

impl Nfa {
    fn push(&mut self, inst: Inst) -> usize {
        self.insts.push(inst);
        self.insts.len() - 1
    }

    /// Points every *dangling* edge at `target`.
    ///
    /// A `Split` is not patched wholesale. Its first arm is a real edge
    /// — the body of a `*`, or the preferred branch of an alternation —
    /// and only the second arm is ever left hanging. Setting both would
    /// silently turn `x*` into a loop that can only exit: the greedy
    /// arm would be overwritten with the exit and the repetition would
    /// match exactly once.
    fn patch(&mut self, exits: &[usize], target: usize) {
        for &pc in exits {
            match &mut self.insts[pc] {
                Inst::Jump(next) => *next = target,
                Inst::Split(a, b) => {
                    if *a == UNSET {
                        *a = target;
                    }
                    if *b == UNSET {
                        *b = target;
                    }
                }
                Inst::Save(_, next) => *next = target,
                Inst::Assert(_, next) => *next = target,
                Inst::Byte(_, next) => *next = target,
                Inst::Match => panic!("cannot patch out of Match"),
            }
        }
    }

    /// Builds `ast`, leaving its outgoing edges dangling.
    fn build(&mut self, ast: &Ast) -> Result<Fragment, SyntaxError> {
        Ok(match ast {
            // An empty pattern is a Jump whose target is patched later.
            Ast::Empty => {
                let pc = self.push(Inst::Jump(UNSET));
                Fragment {
                    entry: pc,
                    exits: vec![pc],
                }
            }
            Ast::Class(set) => {
                let id = self.intern_set(*set)?;
                let pc = self.push(Inst::Byte(id, UNSET));
                Fragment {
                    entry: pc,
                    exits: vec![pc],
                }
            }
            Ast::Assert(a) => {
                let pc = self.push(Inst::Assert(*a, UNSET));
                Fragment {
                    entry: pc,
                    exits: vec![pc],
                }
            }
            Ast::Concat(items) => {
                let mut frag = self.build(&items[0])?;
                for item in &items[1..] {
                    let next = self.build(item)?;
                    self.patch(&frag.exits, next.entry);
                    frag.exits = next.exits;
                }
                frag
            }
            Ast::Alt(branches) => {
                // A chain of splits, each branch hanging off the next.
                // Built back to front so each `Split`'s second target is
                // already known. Accumulate exits in one Vec (O(K)).
                let last = self.build(&branches[branches.len() - 1])?;
                let mut entry = last.entry;
                let mut exits = last.exits;
                for branch in branches[..branches.len() - 1].iter().rev() {
                    let b = self.build(branch)?;
                    entry = self.push(Inst::Split(b.entry, entry));
                    exits.extend(b.exits);
                }
                Fragment { entry, exits }
            }
            Ast::Group { index, node } => {
                let inner = self.build(node)?;
                match index {
                    None => inner,
                    Some(i) => {
                        let start_slot = 2 * i;
                        let end_slot = start_slot + 1;
                        let open = self.push(Inst::Save(start_slot, inner.entry));
                        let close = self.push(Inst::Save(end_slot, UNSET));
                        self.patch(&inner.exits, close);
                        Fragment {
                            entry: open,
                            exits: vec![close],
                        }
                    }
                }
            }
            Ast::Repeat {
                node,
                min,
                max,
                greedy,
            } => self.build_repeat(node, *min, *max, *greedy)?,
        })
    }

    /// Repetition by expansion.
    ///
    /// Every bounded repetition is unrolled into copies of the body.
    /// That is linear in the bound and linear in program size, which is
    /// the wrong trade at `{100000}` — the parser caps the bound (see
    /// `MAX_REPEAT`) and says so rather than producing a program that
    /// takes a gigabyte to build. The unbounded forms loop, which costs
    /// nothing.
    fn build_repeat(
        &mut self,
        node: &Ast,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    ) -> Result<Fragment, SyntaxError> {
        match max {
            // `x{m,}` — the mandatory copies, then a star.
            None => {
                if min == 0 {
                    return self.build_star(node, greedy);
                }
                let mut frag = self.build_mandatory(node, min)?;
                let star = self.build_star(node, greedy)?;
                self.patch(&frag.exits, star.entry);
                frag.exits = star.exits;
                Ok(frag)
            }
            Some(max) => {
                if min == 0 {
                    // `x{0,n}` is n optional copies, with no mandatory
                    // prefix to splice them onto.
                    return self.build_optional(node, max, greedy);
                }
                let mut frag = self.build_mandatory(node, min)?;
                let optional = self.build_optional(node, max - min, greedy)?;
                self.patch(&frag.exits, optional.entry);
                frag.exits = optional.exits;
                Ok(frag)
            }
        }
    }

    /// `count` copies back to back, all of them taken.
    fn build_mandatory(&mut self, node: &Ast, count: u32) -> Result<Fragment, SyntaxError> {
        let mut frag = self.build(node)?;
        for _ in 1..count {
            let next = self.build(node)?;
            self.patch(&frag.exits, next.entry);
            frag.exits = next.exits;
        }
        Ok(frag)
    }

    /// `count` copies, each of which may be skipped: `x?x?x?`.
    ///
    /// Built iteratively so large bounded optionals (e.g. `a{0,10000}`)
    /// do not exhaust the call stack.
    fn build_optional(
        &mut self,
        node: &Ast,
        count: u32,
        greedy: bool,
    ) -> Result<Fragment, SyntaxError> {
        if count == 0 {
            // Matches the empty string; the caller patches the jump.
            let pc = self.push(Inst::Jump(UNSET));
            return Ok(Fragment {
                entry: pc,
                exits: vec![pc],
            });
        }
        let mut entry = UNSET;
        let mut prev_split: Option<usize> = None;
        let mut prev_exits: Vec<usize> = Vec::new();
        for _ in 0..count {
            let split = self.push(Inst::Split(UNSET, UNSET));
            let body = self.build(node)?;
            // A greedy copy prefers the body; a lazy one prefers skipping.
            // `patch` always fills the single remaining `UNSET` arm on `split`.
            self.insts[split] = if greedy {
                Inst::Split(body.entry, UNSET)
            } else {
                Inst::Split(UNSET, body.entry)
            };
            if entry == UNSET {
                entry = split;
            }
            if let Some(prev) = prev_split {
                self.patch(&[prev], split);
            }
            if !prev_exits.is_empty() {
                self.patch(&prev_exits, split);
            }
            prev_split = Some(split);
            prev_exits = body.exits;
        }
        let tail = self.push(Inst::Jump(UNSET));
        if let Some(prev) = prev_split {
            self.patch(&[prev], tail);
        }
        self.patch(&prev_exits, tail);
        Ok(Fragment {
            entry,
            exits: vec![tail],
        })
    }

    /// `x*` or `x*?`.
    fn build_star(&mut self, node: &Ast, greedy: bool) -> Result<Fragment, SyntaxError> {
        let split = self.push(Inst::Split(UNSET, UNSET));
        let body = self.build(node)?;
        self.insts[split] = if greedy {
            Inst::Split(body.entry, UNSET)
        } else {
            Inst::Split(UNSET, body.entry)
        };
        self.patch(&body.exits, split);
        // The split's second arm is the exit, and the body loops back to
        // the split, so the split is both the entry and the exit.
        Ok(Fragment {
            entry: split,
            exits: vec![split],
        })
    }
}

/// Epsilon-closure shortcutting: collapse chains of `Jump` so the VM
/// never executes a `Jump` whose only successor is another `Jump`,
/// and prune the second arm of a `Split` whose first arm is already
/// the same target.
fn fold_epsilons(insts: &mut [Inst]) {
    loop {
        let mut changed = false;
        for pc in 0..insts.len() {
            let resolved = match insts[pc] {
                Inst::Jump(t) => chase_jump(insts, t),
                _ => continue,
            };
            if let Inst::Jump(t) = &insts[pc]
                && *t != resolved
            {
                insts[pc] = Inst::Jump(resolved);
                changed = true;
            }
        }
        for pc in 0..insts.len() {
            if let Inst::Split(a, b) = insts[pc] {
                let ra = chase_jump(insts, a);
                let rb = chase_jump(insts, b);
                if ra == rb {
                    insts[pc] = Inst::Jump(ra);
                    changed = true;
                } else if ra != a || rb != b {
                    insts[pc] = Inst::Split(ra, rb);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

/// Follow a chain of `Jump` instructions to the first non-`Jump` pc.
/// Bounded to a step cap so a fuzzed / corrupt program cannot trap in a cycle.
fn chase_jump(insts: &[Inst], start: usize) -> usize {
    let mut pc = start;
    let mut guard = 0usize;
    while guard < 1 << 16 {
        match insts.get(pc) {
            Some(Inst::Jump(t)) => pc = *t,
            _ => return pc,
        }
        guard += 1;
    }
    pc
}

/// Whether any path through the tree consumes a byte.
fn consumes_byte(ast: &Ast) -> bool {
    match ast {
        Ast::Empty | Ast::Assert(_) => false,
        Ast::Class(_) => true,
        Ast::Concat(items) => items.iter().any(consumes_byte),
        Ast::Alt(branches) => branches.iter().any(consumes_byte),
        Ast::Repeat { node, min, .. } => *min > 0 && consumes_byte(node),
        Ast::Group { node, .. } => consumes_byte(node),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax::parse;

    /// `Inst` must fit in 24 bytes. The previous layout (256-bit
    /// `ByteSet` inline) sized the whole enum to 48 bytes; the pool
    /// move shrinks it to 24. The remaining 16 bytes come from
    /// `Split`/`Save` (two `usize`s each, the lower bound on any
    /// instruction with two outgoing edges) plus 8 bytes of
    /// discriminant padding. A 100-instruction program now occupies
    /// 2.4 KiB instead of 4.8 KiB, and the VM's per-byte program walk
    /// pays for that with half the L1i misses.
    #[test]
    fn inst_size_is_24_bytes() {
        assert_eq!(core::mem::size_of::<Inst>(), 24);
    }

    /// The compile pass must collapse duplicate byte classes into a
    /// single pool entry. A pattern that emits three `\d` instructions
    /// should still report exactly one set in the pool, and every
    /// instruction should reference the same id.
    #[test]
    fn dedupe_collapses_identical_classes() {
        let ast = parse(br"\d\d\d").unwrap().ast;
        let prog = compile(&ast, 0);
        assert_eq!(
            prog.sets.len(),
            1,
            "expected one deduped set, got {:?}",
            prog.sets.len()
        );
        let only_id = match prog.insts[1] {
            Inst::Byte(id, _) => id,
            other => panic!("expected Byte, got {other:?}"),
        };
        for inst in &prog.insts {
            if let Inst::Byte(id, _) = inst {
                assert_eq!(*id, only_id, "every Byte should reference the same pool id");
            }
        }
    }

    /// A pattern with two distinct classes (literal `a` and `.`) keeps
    /// both in the pool, distinct ids.
    #[test]
    fn dedupe_keeps_distinct_classes() {
        let ast = parse(br"a.").unwrap().ast;
        let prog = compile(&ast, 0);
        assert_eq!(prog.sets.len(), 2);
    }

    #[test]
    fn large_optional_does_not_overflow_stack() {
        let ast = parse(br"a{0,10000}").unwrap().ast;
        let prog = compile(&ast, 0);
        assert!(prog.insts.len() > 10_000);
    }
}
