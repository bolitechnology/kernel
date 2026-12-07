// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! The locking script (paper Section 6 and Appendix C) and the witness layout it implies. The stack depths are not
//! copied from the paper: a small stack model derives them, and a test compares them with the paper's formulas.

use crate::params::Params;

pub const OP_0: u8 = 0x00;
pub const OP_1: u8 = 0x51;
pub const OP_3: u8 = 0x53;
pub const OP_CODESEPARATOR: u8 = 0xab;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKSIGVERIFY: u8 = 0xad;
pub const OP_SIZE: u8 = 0x82;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_ADD: u8 = 0x93;
pub const OP_RIPEMD160: u8 = 0xa6;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_OVER: u8 = 0x78;
pub const OP_PICK: u8 = 0x79;
pub const OP_ROLL: u8 = 0x7a;
pub const OP_2DROP: u8 = 0x6d;
pub const OP_DROP: u8 = 0x75;

/// Minimal encoding of a Script number.
pub fn script_num(mut n: u32) -> Vec<u8> {
    let mut v = vec![];
    while n > 0 { v.push((n & 0xff) as u8); n >>= 8; }
    if let Some(&last) = v.last() { if last & 0x80 != 0 { v.push(0); } }
    v
}
/// Push of a small non-negative number as the shortest script opcode sequence.
fn push_num(out: &mut Vec<u8>, n: u32) {
    match n {
        0 => out.push(OP_0),
        1..=16 => out.push(OP_1 + (n as u8 - 1)),
        _ => { let v = script_num(n); out.push(v.len() as u8); out.extend(v); }
    }
}

/// What an item on the modelled stack is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum K { Ord, Pool, Idx(usize), B(usize), Sig(usize), A(usize), T(usize), Tag(usize), Temp }

struct Sim { st: Vec<K> }
impl Sim {
    /// Depth of the topmost item of the given kind (0 = top).
    fn depth(&self, k: K) -> u32 { (self.st.len() - 1 - self.st.iter().rposition(|x| *x == k).expect("item present")) as u32 }
    fn take(&mut self, k: K) { let i = self.st.iter().rposition(|x| *x == k).unwrap(); self.st.remove(i); }
    /// Removes some pool item (which one depends on the witness) and puts a temporary on top.
    fn roll_pool(&mut self) { let i = self.st.iter().rposition(|x| *x == K::Pool).unwrap(); self.st.remove(i); self.st.push(K::Temp); }
}

pub struct Script {
    pub bytes: Vec<u8>,
    /// Byte offsets of the h OP_CODESEPARATOR instructions. The script code after the l-th (1-based) starts at offset+1.
    pub seps: Vec<usize>,
    /// Stack depths used, recorded for the tests: per position (index copy, opening copy, index, tag) as in the paper.
    pub depths: Vec<[Option<u32>; 4]>,
}

impl Script {
    /// The script code a signature check sees after `executed` separators have run (BIP143).
    pub fn script_code(&self, executed: usize) -> &[u8] {
        if executed == 0 { &self.bytes } else { &self.bytes[self.seps[executed - 1] + 1..] }
    }
}

/// Builds the lock for the given commitments (HASH160 of each opening, in pool order: the first is deepest) and ordinary key.
pub fn build(p: &Params, commitments: &[[u8; 20]], ordinary_pk: &[u8; 33]) -> Script {
    assert_eq!(commitments.len(), p.n);
    let mut out = vec![];
    for c in commitments { out.push(0x14); out.extend_from_slice(c); }

    // Witness, bottom to top: the ordinary signature, then positions h..1, each [tag] T A Sigma B index.
    let mut sim = Sim { st: vec![K::Ord] };
    for l in (1..=p.h).rev() {
        if l <= p.c { sim.st.push(K::Tag(l)); }
        sim.st.extend([K::T(l), K::A(l), K::Sig(l), K::B(l), K::Idx(l)]);
    }
    for _ in 0..p.n { sim.st.push(K::Pool); }

    let mut depths = vec![];
    for l in 1..=p.h {
        let mut rec = [None; 4];
        if l <= p.c {
            let i = l as u32;
            let d_idx = sim.depth(K::Idx(l)); rec[0] = Some(d_idx);
            push_num(&mut out, d_idx); out.push(OP_PICK); sim.st.push(K::Temp); // copy of the index
            sim.st.pop(); out.push(OP_ROLL); sim.roll_pool(); // select
            let d_open = sim.depth(K::Sig(l)); rec[1] = Some(d_open);
            push_num(&mut out, d_open); out.push(OP_PICK); out.push(OP_HASH160); out.push(OP_EQUALVERIFY); sim.st.pop(); // check opening
            let d_i = sim.depth(K::Idx(l)); rec[2] = Some(d_i);
            push_num(&mut out, d_i); out.push(OP_ROLL); sim.take(K::Idx(l)); sim.st.push(K::Temp);
            if i > 1 { push_num(&mut out, i - 1); out.push(OP_ADD); }
            sim.st.pop(); out.push(OP_ROLL); sim.roll_pool();
            let d_tag = sim.depth(K::Tag(l)); rec[3] = Some(d_tag);
            push_num(&mut out, d_tag); out.push(OP_ROLL); sim.take(K::Tag(l)); sim.st.push(K::Temp);
            out.push(OP_RIPEMD160); out.push(OP_EQUALVERIFY); sim.st.pop(); sim.st.pop();
        } else {
            let d_idx = sim.depth(K::Idx(l)); rec[2] = Some(d_idx);
            push_num(&mut out, d_idx); out.push(OP_ROLL); sim.take(K::Idx(l)); sim.st.push(K::Temp);
            sim.st.pop(); out.push(OP_ROLL); sim.roll_pool();
            let d_open = sim.depth(K::Sig(l)); rec[1] = Some(d_open);
            push_num(&mut out, d_open); out.push(OP_PICK); out.push(OP_HASH160); out.push(OP_EQUALVERIFY); sim.st.pop();
        }
        depths.push(rec);
    }
    // Drop the commitments that were not used.
    let mut left = p.leftover();
    while left >= 2 { out.push(OP_2DROP); left -= 2; }
    if left == 1 { out.push(OP_DROP); }

    let mut seps = vec![];
    for l in 0..p.h {
        out.extend([OP_OVER, OP_3, OP_PICK, OP_CHECKSIGVERIFY]);
        out.extend([OP_3, OP_PICK, OP_SIZE, 0x01, p.d[l] as u8, OP_EQUALVERIFY]);
        out.extend([OP_OVER, OP_CHECKSIGVERIFY]);
        seps.push(out.len());
        out.push(OP_CODESEPARATOR);
        out.extend([OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY]);
    }
    out.push(33); out.extend_from_slice(ordinary_pk); out.push(OP_CHECKSIG);
    Script { bytes: out, seps, depths }
}

/// Counted operations: every opcode above OP_16 (Bitcoin Core's nOpCount rule), for checking against the 201 limit.
pub fn count_ops(script: &[u8]) -> usize {
    let (mut i, mut n) = (0, 0);
    while i < script.len() {
        let op = script[i]; i += 1;
        match op { 1..=75 => i += op as usize, 0x4c => i += 1 + script[i] as usize, 0x4d => i += 2 + u16::from_le_bytes([script[i], script[i + 1]]) as usize, _ => {} }
        if op > 0x60 { n += 1; }
    }
    n
}
