// SPDX-License-Identifier: AGPL-3.0-only

//! Pike VM executing Thompson NFA [`Program`]s over byte slices with leftmost-first priority.

use alloc::vec;
use alloc::vec::Vec;

use super::byteclass::ByteSet;
use super::nfa::{Inst, Program};
use super::syntax::Assert;

#[derive(Clone, Default)]
struct Thread<S> {
    pc: usize,
    /// Haystack offset; for `Inst::Match` threads, holds the match end offset.
    at: usize,
    slots: S,
}

/// Visited-`pc` set for epsilon closure: inline `u64` (<= 64 insts), inline `[u64; 4]` (<= 256),
/// or $O(1)$-reset generation-stamped [`crate::bpath_prim::GenStamp`] (> 256).
enum Mark {
    Bits(u64),
    Wide([u64; 4]),
    Stamped(super::bpath_prim::GenStamp),
}

impl Mark {
    fn new(width: usize) -> Self {
        if width <= 64 {
            Mark::Bits(0)
        } else if width <= 256 {
            Mark::Wide([0; 4])
        } else {
            Mark::Stamped(super::bpath_prim::GenStamp::with_capacity(width))
        }
    }

    #[inline]
    fn get(&self, i: usize) -> bool {
        match self {
            Mark::Bits(b) => (*b & (1u64 << (i & 63))) != 0,
            Mark::Wide(w) => {
                if i < 256 {
                    (w[i >> 6] & (1u64 << (i & 63))) != 0
                } else {
                    false
                }
            }
            Mark::Stamped(gs) => gs.get(i),
        }
    }

    #[inline]
    fn set(&mut self, i: usize) {
        match self {
            Mark::Bits(b) => *b |= 1u64 << (i & 63),
            Mark::Wide(w) => {
                if i < 256 {
                    w[i >> 6] |= 1u64 << (i & 63);
                }
            }
            Mark::Stamped(gs) => gs.set(i),
        }
    }

    #[inline]
    fn clear(&mut self) {
        match self {
            Mark::Bits(b) => *b = 0,
            Mark::Wide(w) => *w = [0; 4],
            Mark::Stamped(gs) => gs.clear(),
        }
    }
}

/// Per-thread capture slot storage, monomorphized over inline `[u32; N]` or heap `Vec`.
trait Slots: Clone {
    fn blank(n: usize) -> Self;
    fn len(&self) -> usize;
    fn set(&mut self, i: usize, v: Option<usize>);
    fn get(&self, i: usize) -> Option<usize>;
}

const UNSET: u32 = u32::MAX;

/// Maximum haystack length addressable by `u32` [`Inline`] slots (`u32::MAX` is reserved for [`UNSET`]).
const MAX_NARROW_OFFSET: usize = (UNSET - 1) as usize;

struct Inline<const N: usize>([u32; N]);

impl<const N: usize> Default for Inline<N> {
    fn default() -> Self {
        Inline([UNSET; N])
    }
}

impl<const N: usize> Clone for Inline<N> {
    fn clone(&self) -> Self {
        Inline(self.0)
    }
}

impl<const N: usize> Slots for Inline<N> {
    fn blank(_n: usize) -> Self {
        Inline([UNSET; N])
    }
    fn len(&self) -> usize {
        N
    }
    fn set(&mut self, i: usize, v: Option<usize>) {
        if let Some(cell) = self.0.get_mut(i) {
            *cell = match v {
                Some(x) => x as u32,
                None => UNSET,
            };
        }
    }
    fn get(&self, i: usize) -> Option<usize> {
        self.0
            .get(i)
            .copied()
            .filter(|&c| c != UNSET)
            .map(|c| c as usize)
    }
}

#[derive(Clone, Default)]
struct Heap(Vec<Option<usize>>);

impl Slots for Heap {
    fn blank(n: usize) -> Self {
        Heap(vec![None; n])
    }
    fn len(&self) -> usize {
        self.0.len()
    }
    fn set(&mut self, i: usize, v: Option<usize>) {
        if let Some(cell) = self.0.get_mut(i) {
            *cell = v;
        }
    }
    fn get(&self, i: usize) -> Option<usize> {
        self.0.get(i).copied().flatten()
    }
}

/// Max program instruction count eligible for inline thread lists (`add_thread` admits each `pc` at most once).
const LIST_CAP: usize = 64;
const INLINE_LIST_CAP: usize = 2 * LIST_CAP;

/// Double-buffered active/next thread lists (`K = INLINE_LIST_CAP` inline, `K = 0` heap).
struct Lists<S, const K: usize> {
    buf: [core::mem::MaybeUninit<Thread<S>>; K],
    heap: Vec<Thread<S>>,
    len: [usize; 2],
    cur: usize,
    cap: usize,
}

impl<S, const K: usize> Drop for Lists<S, K> {
    fn drop(&mut self) {
        if K != 0 && core::mem::needs_drop::<S>() {
            for half in 0..2 {
                let base = half * (K / 2);
                for i in 0..self.len[half] {
                    // SAFETY: slots `base..base + self.len[half]` were initialized by `.write()`.
                    unsafe { self.buf[base + i].assume_init_drop() };
                }
            }
        }
    }
}

impl<S: Slots + Default, const K: usize> Lists<S, K> {
    fn new(cap: usize) -> Self {
        Self {
            buf: [const { core::mem::MaybeUninit::uninit() }; K],
            heap: if K == 0 {
                vec![Thread::default(); 2 * cap]
            } else {
                Vec::new()
            },
            len: [0; 2],
            cur: 0,
            cap,
        }
    }

    #[inline]
    fn select(&mut self, half: usize) {
        self.cur = half;
        if K != 0 && core::mem::needs_drop::<S>() {
            let base = half * (K / 2);
            for i in 0..self.len[half] {
                // SAFETY: slots `base..base + self.len[half]` were initialized by `.write()`.
                unsafe { self.buf[base + i].assume_init_drop() };
            }
        }
        self.len[half] = 0;
    }

    #[inline]
    fn base(&self, half: usize) -> usize {
        if K == 0 {
            half * self.cap
        } else {
            half * (K / 2)
        }
    }

    #[inline]
    fn push(&mut self, t: Thread<S>) {
        let half = self.cur;
        let i = self.base(half) + self.len[half];
        if K == 0 {
            self.heap[i] = t;
        } else {
            self.buf[i].write(t);
        }
        self.len[half] += 1;
    }

    #[inline]
    fn len_at(&self, half: usize) -> usize {
        self.len[half]
    }

    #[inline]
    fn pc_at_b(&self, base: usize, i: usize) -> usize {
        self.cell_b(base + i).pc
    }

    #[inline]
    fn end_at_b(&self, base: usize, i: usize) -> usize {
        self.cell_b(base + i).at
    }

    #[inline]
    fn slots_at_b(&self, base: usize, i: usize) -> &S {
        &self.cell_b(base + i).slots
    }

    #[inline]
    fn cell_b(&self, j: usize) -> &Thread<S> {
        if K == 0 {
            &self.heap[j]
        } else {
            // SAFETY: only indices `< base + len[half]` written via `.write()` are read.
            unsafe { self.buf[j].assume_init_ref() }
        }
    }
}

/// A successful match: where it starts and ends, and the groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub start: usize,
    pub end: usize,
    /// `groups[i]` is `(start, end)` for capture group `i`, counting
    /// from 1. A group that did not participate is `None`.
    pub groups: Vec<Option<(usize, usize)>>,
}

/// Leftmost-first match at or after `at`, or `None`.
pub fn find(prog: &Program, hay: &[u8], at: usize) -> Option<Match> {
    dispatch(prog, hay, at, false, false)
}

/// Returns `true` if a match begins at `at`, stopping at the first accepting state without scanning greedy tails.
pub fn matches_at(prog: &Program, hay: &[u8], at: usize) -> bool {
    dispatch(prog, hay, at, true, true).is_some()
}

/// Returns `true` if a match begins anywhere in `hay`, stopping at the first accepting state.
pub fn matches_anywhere(prog: &Program, hay: &[u8]) -> bool {
    dispatch(prog, hay, 0, false, true).is_some()
}

/// Leftmost-first match anchored at `at`, or `None` (does not seed threads past `at`).
pub fn find_at(prog: &Program, hay: &[u8], at: usize) -> Option<Match> {
    dispatch(prog, hay, at, true, false)
}

fn dispatch(prog: &Program, hay: &[u8], at: usize, anchored: bool, boolean: bool) -> Option<Match> {
    if boolean {
        return pick::<Inline<0>, true>(prog, hay, at, anchored);
    }
    let slots = if hay.len() <= MAX_NARROW_OFFSET {
        prog.slots
    } else {
        usize::MAX
    };
    match slots {
        0..=2 => pick::<Inline<2>, false>(prog, hay, at, anchored),
        3..=4 => pick::<Inline<4>, false>(prog, hay, at, anchored),
        5..=8 => pick::<Inline<8>, false>(prog, hay, at, anchored),
        _ => pick::<Heap, false>(prog, hay, at, anchored),
    }
}

fn pick<S: Slots + Default, const BOOLEAN: bool>(
    prog: &Program,
    hay: &[u8],
    at: usize,
    anchored: bool,
) -> Option<Match> {
    match prog.insts.len() <= LIST_CAP {
        true => run::<S, INLINE_LIST_CAP, BOOLEAN>(prog, hay, at, anchored),
        false => run::<S, 0, BOOLEAN>(prog, hay, at, anchored),
    }
}

fn run<S: Slots + Default, const K: usize, const BOOLEAN: bool>(
    prog: &Program,
    hay: &[u8],
    at: usize,
    anchored: bool,
) -> Option<Match> {
    let n = hay.len();
    if at > n {
        return None;
    }
    let blank = S::blank(prog.slots);
    let width = prog.insts.len();

    let mut lists = Lists::<S, K>::new(width);
    let mut on = Mark::new(width);
    let _ = add_thread(prog, hay, &mut lists, &mut on, prog.start, at, blank);

    let mut pos = at;
    loop {
        if pos >= n {
            let cur = lists.cur;
            let base = lists.base(cur);
            for i in 0..lists.len_at(cur) {
                if matches!(prog.insts[lists.pc_at_b(base, i)], Inst::Match) {
                    return Some(finish(
                        lists.slots_at_b(base, i),
                        prog.slots,
                        lists.end_at_b(base, i),
                    ));
                }
            }
            return None;
        }

        let cur = lists.cur;
        if anchored && lists.len_at(cur) == 0 {
            return None;
        }
        // In span mode (`!BOOLEAN`), only the highest-priority head thread may finish early
        // (preserving higher-priority greedy/longer branches); in boolean mode any `Match` suffices.
        let base = lists.base(cur);
        if lists.len_at(cur) > 0 {
            let hit = if BOOLEAN && lists.len_at(cur) > 1 {
                (0..lists.len_at(cur))
                    .find(|&i| matches!(prog.insts[lists.pc_at_b(base, i)], Inst::Match))
            } else if matches!(prog.insts[lists.pc_at_b(base, 0)], Inst::Match) {
                Some(0)
            } else {
                None
            };
            if let Some(i) = hit {
                return Some(finish(
                    lists.slots_at_b(base, i),
                    prog.slots,
                    lists.end_at_b(base, i),
                ));
            }
        }

        let b = hay[pos];

        lists.select(1 - cur);
        on.clear();
        for i in 0..lists.len_at(cur) {
            let pc = lists.pc_at_b(base, i);
            match prog.insts[pc] {
                Inst::Byte(set, next) => {
                    if prog.sets[set as usize].contains(b) {
                        let t_slots = lists.slots_at_b(base, i).clone();
                        let _ = add_thread(prog, hay, &mut lists, &mut on, next, pos + 1, t_slots);
                    }
                }
                // Carry completed fallback matches forward with their original `t_end` intact.
                Inst::Match => {
                    if !on.get(pc) {
                        on.set(pc);
                        let t_end = lists.end_at_b(base, i);
                        let t_slots = lists.slots_at_b(base, i).clone();
                        lists.push(Thread {
                            pc,
                            at: t_end,
                            slots: t_slots,
                        });
                    }
                }
                Inst::Jump(_) | Inst::Split(_, _) | Inst::Save(_, _) | Inst::Assert(_, _) => {
                    unreachable!("epsilon instruction survived add_thread")
                }
            }
        }
        if !anchored {
            let _ = add_thread(
                prog,
                hay,
                &mut lists,
                &mut on,
                prog.start,
                pos + 1,
                S::blank(prog.slots),
            );
        }

        pos += 1;
    }
}

// Iterative epsilon-closure frame; propagates capture slots to a `Split` exit only
// when the first branch hit a cycle without advancing any capture slot (e.g. `(a*)*` on `""`).
enum EpsFrame<S> {
    AfterFirst { b: usize, pre_slots: S },
    AfterSecond { first: (S, usize) },
}

const EPS_INLINE_CAP: usize = 64;

struct EpsStack<S> {
    inline: [core::mem::MaybeUninit<EpsFrame<S>>; EPS_INLINE_CAP],
    inline_len: usize,
    heap: Vec<EpsFrame<S>>,
}

impl<S> EpsStack<S> {
    #[inline]
    fn new() -> Self {
        Self {
            inline: [const { core::mem::MaybeUninit::uninit() }; EPS_INLINE_CAP],
            inline_len: 0,
            heap: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, frame: EpsFrame<S>) {
        if self.inline_len < EPS_INLINE_CAP {
            self.inline[self.inline_len].write(frame);
            self.inline_len += 1;
        } else {
            self.heap.push(frame);
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<EpsFrame<S>> {
        if let Some(frame) = self.heap.pop() {
            return Some(frame);
        }
        if self.inline_len > 0 {
            self.inline_len -= 1;
            // SAFETY: `inline[inline_len]` was initialized by `.write()` and is no longer counted in `inline_len`.
            return Some(unsafe { self.inline[self.inline_len].assume_init_read() });
        }
        None
    }
}

impl<S> Drop for EpsStack<S> {
    fn drop(&mut self) {
        if core::mem::needs_drop::<S>() {
            for i in 0..self.inline_len {
                // SAFETY: `inline[0..inline_len]` were initialized by `.write()`.
                unsafe { self.inline[i].assume_init_drop() };
            }
        }
    }
}

fn add_thread<S: Slots + Default, const K: usize>(
    prog: &Program,
    hay: &[u8],
    list: &mut Lists<S, K>,
    on: &mut Mark,
    start_pc: usize,
    pos: usize,
    start_slots: S,
) -> Option<(S, usize)> {
    let mut stack = EpsStack::<S>::new();
    let mut pc = start_pc;
    let mut slots = start_slots;
    loop {
        let mut ret = loop {
            if on.get(pc) {
                break Some((slots, pos));
            }
            on.set(pc);
            match prog.insts[pc] {
                Inst::Jump(t) => pc = t,
                Inst::Split(a, b) => {
                    stack.push(EpsFrame::AfterFirst {
                        b,
                        pre_slots: slots.clone(),
                    });
                    pc = a;
                }
                Inst::Save(slot, next) => {
                    slots.set(slot, Some(pos));
                    pc = next;
                }
                Inst::Assert(kind, next) => {
                    if assert_holds(kind, hay, pos) {
                        pc = next;
                    } else {
                        break None;
                    }
                }
                Inst::Byte(_, _) | Inst::Match => {
                    list.push(Thread { pc, at: pos, slots });
                    break None;
                }
            }
        };

        loop {
            match stack.pop() {
                None => return ret,
                Some(EpsFrame::AfterFirst { b, pre_slots }) => {
                    let first = ret.take();
                    let exit_slots = match &first {
                        Some((looped, _)) if !advanced_any(looped, &pre_slots) => looped.clone(),
                        _ => pre_slots,
                    };
                    if let Some(first_val) = first {
                        stack.push(EpsFrame::AfterSecond { first: first_val });
                    }
                    pc = b;
                    slots = exit_slots;
                    break;
                }
                Some(EpsFrame::AfterSecond { first }) => {
                    if ret.is_none() {
                        ret = Some(first);
                    }
                }
            }
        }
    }
}

fn advanced_any<S: Slots>(after: &S, before: &S) -> bool {
    (0..after.len()).any(|i| match (after.get(i), before.get(i)) {
        (Some(x), Some(b)) => x > b,
        _ => false,
    })
}

fn assert_holds(kind: Assert, hay: &[u8], pos: usize) -> bool {
    let n = hay.len();
    match kind {
        Assert::StartText => pos == 0,
        Assert::EndText => pos == n,
        Assert::StartLine => pos == 0 || hay[pos - 1] == b'\n',
        Assert::EndLine => pos == n || hay[pos] == b'\n',
        Assert::WordBoundary => is_word_at(hay, pos.wrapping_sub(1)) != is_word_at(hay, pos),
        Assert::NotWordBoundary => is_word_at(hay, pos.wrapping_sub(1)) == is_word_at(hay, pos),
    }
}

fn is_word_at(hay: &[u8], i: usize) -> bool {
    match hay.get(i) {
        Some(&b) => b.is_ascii_alphanumeric() || b == b'_',
        None => false,
    }
}

fn finish<S: Slots>(slots: &S, used: usize, end: usize) -> Match {
    let start = slots.get(0).unwrap_or(end);
    let mut groups = Vec::new();
    // Bound by `used` (`prog.slots`), not `slots.len()`, because `Inline<N>` may have spare padding cells.
    let mut i = 1;
    while 2 * i + 1 < used {
        let open = slots.get(2 * i);
        let close = slots.get(2 * i + 1);
        groups.push(match (open, close) {
            (Some(a), Some(b)) if b >= a => Some((a, b)),
            _ => None,
        });
        i += 1;
    }
    Match { start, end, groups }
}

/// Union of byte classes reachable from `prog.start` via epsilon transitions (`None` if empty).
pub fn first_bytes(prog: &Program) -> Option<ByteSet> {
    let mut out = ByteSet::empty();
    let mut seen = vec![false; prog.insts.len()];
    let mut stack = vec![prog.start];
    while let Some(pc) = stack.pop() {
        if seen[pc] {
            continue;
        }
        seen[pc] = true;
        match prog.insts[pc] {
            Inst::Byte(set, _) => out = out.union(&prog.sets[set as usize]),
            Inst::Jump(t) => stack.push(t),
            Inst::Split(a, b) => {
                stack.push(a);
                stack.push(b);
            }
            Inst::Save(_, next) | Inst::Assert(_, next) => stack.push(next),
            Inst::Match => {}
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

#[cfg(test)]
mod list_capacity_tests {
    use alloc::borrow::ToOwned;
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{Inline, Match, Program, find, find_at, matches_anywhere, run};

    fn demand(p: &Program) -> usize {
        p.insts
            .iter()
            .filter(|i| matches!(i, super::Inst::Byte(..) | super::Inst::Match))
            .count()
    }

    fn prog(pat: &str) -> Program {
        let parsed = crate::syntax::parse(pat.as_bytes()).expect("pattern parses");
        crate::nfa::compile(&parsed.ast, parsed.groups)
    }

    type Tier<'p> = (
        &'static str,
        Box<dyn for<'h> Fn(&'h [u8], usize, bool) -> Option<Match> + 'p>,
    );

    fn tiers_for<'p>(p: &'p Program) -> Vec<Tier<'p>> {
        let mut v: Vec<Tier<'p>> = Vec::new();
        if p.insts.len() <= super::LIST_CAP {
            v.push((
                "inline",
                Box::new(move |h: &[u8], at, an| {
                    run::<Inline<2>, { super::INLINE_LIST_CAP }, false>(p, h, at, an)
                }),
            ));
        }
        v.push((
            "heap",
            Box::new(move |h: &[u8], at, an| run::<Inline<2>, 0, false>(p, h, at, an)),
        ));
        v
    }

    fn patterns() -> Vec<String> {
        let mut v: Vec<String> = ["a", "ab", "abc", "a|b|c|d", "a(b|c)d(e|f)", "(a|b)(c|d)"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        for n in 1..=8usize {
            v.push(format!("a{{{n}}}b"));
            v.push(format!("a{{{n}}}b."));
            v.push(format!("a{{{n}}}[bc]"));
        }
        v.push("a{70}b".to_owned());
        v
    }

    fn haystacks() -> Vec<Vec<u8>> {
        vec![
            b"abcd|abc|def|ghiaabcd|efababcghiaabcdabc".to_vec(),
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(),
            b"aaaaaaaaaabaaaaaaaaac".to_vec(),
            b"ab".to_vec(),
            b"".to_vec(),
            b"xyz".to_vec(),
        ]
    }

    #[test]
    fn the_inline_table_holds_the_program_and_agrees_with_the_heap() {
        for pat in patterns() {
            let p = prog(&pat);
            let tiers = tiers_for(&p);
            for hay in haystacks() {
                for at in 0..=hay.len() {
                    for anchored in [true, false] {
                        let want = tiers.last().expect("the heap arm is always legal").1(
                            &hay, at, anchored,
                        );
                        for (name, f) in &tiers[..tiers.len() - 1] {
                            assert_eq!(
                                f(&hay, at, anchored),
                                want,
                                "{name} disagrees with the heap arm on {pat:?} ({} wide, demand {}, \
                                 anchored={anchored}) at {at}",
                                p.insts.len(),
                                demand(&p)
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_public_entry_points_agree_with_the_heap_arm() {
        for pat in patterns() {
            let p = prog(&pat);
            for hay in haystacks() {
                for at in 0..=hay.len() {
                    let want =
                        run::<Inline<2>, 0, false>(&p, &hay, at, true).map(|m| (m.start, m.end));
                    let got = find_at(&p, &hay, at).map(|m| (m.start, m.end));
                    assert_eq!(got, want, "find_at on {pat:?} at {at}");
                }
                assert_eq!(
                    find(&p, &hay, 0).map(|m| (m.start, m.end)),
                    run::<Inline<2>, 0, false>(&p, &hay, 0, false).map(|m| (m.start, m.end)),
                    "find on {pat:?}"
                );
                assert_eq!(
                    matches_anywhere(&p, &hay),
                    run::<Inline<2>, 0, true>(&p, &hay, 0, false).is_some(),
                    "matches_anywhere on {pat:?}"
                );
            }
        }
    }

    #[test]
    fn a_program_is_searched_inline_exactly_when_it_fits() {
        for pat in patterns() {
            let p = prog(&pat);
            let inline = p.insts.len() <= super::LIST_CAP;
            let tiers = tiers_for(&p);
            assert_eq!(
                tiers.len() == 2,
                inline,
                "{pat:?} is {} wide: {}",
                p.insts.len(),
                if inline {
                    "should be inline"
                } else {
                    "should be on the heap"
                }
            );
        }
    }

    #[test]
    fn inline_tier_holds_full_list_cap_threads_per_half() {
        let p5 = prog(r"\d\d\d\d\d");
        assert!(p5.insts.len() <= super::LIST_CAP);
        let m5 = super::find(&p5, b"12345", 0).expect("5 digits must match without panicking");
        assert_eq!((m5.start, m5.end), (0, 5));

        let pa = prog(r"\d\d\d\da");
        assert!(pa.insts.len() <= super::LIST_CAP);
        let ma = super::find(&pa, b"12341234a", 0)
            .expect("overlapping 4 digits before suffix must match");
        assert_eq!((ma.start, ma.end), (4, 9));
    }
}
