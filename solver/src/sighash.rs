// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! BIP143 signature hashes for a single-input P2WSH spend, with the varying fields (nSequence, nLockTime) exposed so the
//! search can reuse SHA-256 midstates. SHA-256 is the `sha2` crate throughout.

use sha2::digest::generic_array::GenericArray;
use sha2::{Digest, Sha256};

pub const SIGHASH_ALL: u32 = 1;

pub fn sha256(b: &[u8]) -> [u8; 32] { Sha256::digest(b).into() }
pub fn sha256d(b: &[u8]) -> [u8; 32] { sha256(&sha256(b)) }

pub const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

#[inline(always)]
pub fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    // [u8; 64] and GenericArray<u8, U64> have the same layout.
    let ga: &[GenericArray<u8, sha2::digest::consts::U64>] =
        unsafe { std::slice::from_raw_parts(blocks.as_ptr() as *const GenericArray<u8, sha2::digest::consts::U64>, blocks.len()) };
    sha2::compress256(state, ga);
}

pub fn varint(n: usize) -> Vec<u8> {
    if n < 0xfd { vec![n as u8] } else { let mut v = vec![0xfd]; v.extend((n as u16).to_le_bytes()); v }
}

/// The fixed part of a spend: everything except nSequence and nLockTime.
#[derive(Clone, Debug)]
pub struct SpendCore {
    pub version: u32,
    /// Previous txid in internal (little-endian, wire) byte order.
    pub txid_wire: [u8; 32],
    pub vout: u32,
    pub value_sats: u64,
    /// (scriptPubKey, value) in order.
    pub outputs: Vec<(Vec<u8>, u64)>,
}

impl SpendCore {
    pub fn hash_outputs(&self) -> [u8; 32] {
        let mut b = vec![];
        for (spk, v) in &self.outputs { b.extend(v.to_le_bytes()); b.extend(varint(spk.len())); b.extend(spk); }
        sha256d(&b)
    }
    /// The BIP143 preimage up to (not including) nLockTime, for the given script code and nSequence.
    pub fn prefix(&self, script_code: &[u8], sequence: u32) -> Vec<u8> {
        let mut outpoint = self.txid_wire.to_vec();
        outpoint.extend(self.vout.to_le_bytes());
        let mut p = vec![];
        p.extend(self.version.to_le_bytes());
        p.extend(sha256d(&outpoint));
        p.extend(sha256d(&sequence.to_le_bytes()));
        p.extend(&outpoint);
        p.extend(varint(script_code.len()));
        p.extend(script_code);
        p.extend(self.value_sats.to_le_bytes());
        p.extend(sequence.to_le_bytes());
        p.extend(self.hash_outputs());
        p
    }
    /// Reference implementation: the digest by plain double SHA-256 of the whole preimage.
    pub fn digest(&self, script_code: &[u8], sequence: u32, locktime: u32) -> [u8; 32] {
        let mut p = self.prefix(script_code, sequence);
        p.extend(locktime.to_le_bytes());
        p.extend(SIGHASH_ALL.to_le_bytes());
        sha256d(&p)
    }
}

/// A preimage prepared for repeated hashing with different nLockTime values: the blocks before the one holding nLockTime are
/// compressed once into `mid`, and only the remaining one or two blocks are compressed per trial.
#[derive(Clone)]
pub struct Prepared {
    pub mid: [u32; 8],
    pub tail: [[u8; 64]; 2],
    pub ntail: usize,
    /// Offset of the 4 locktime bytes within the first tail block (they may run into the second).
    pub lt_off: usize,
    /// All blocks of the message, for the variant that does not reuse a midstate.
    pub all: Vec<[u8; 64]>,
    pub lt_block: usize,
}

impl Prepared {
    pub fn new(prefix: &[u8]) -> Prepared {
        let mut msg = prefix.to_vec();
        let lt_pos = msg.len();
        msg.extend([0u8; 4]);
        msg.extend(SIGHASH_ALL.to_le_bytes());
        let bits = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 { msg.push(0); }
        msg.extend(bits.to_be_bytes());
        let all: Vec<[u8; 64]> = msg.chunks(64).map(|c| c.try_into().unwrap()).collect();
        let lt_block = lt_pos / 64;
        let mut mid = IV;
        compress(&mut mid, &all[..lt_block]);
        let ntail = all.len() - lt_block;
        assert!(ntail <= 2);
        let mut tail = [[0u8; 64]; 2];
        for i in 0..ntail { tail[i] = all[lt_block + i]; }
        Prepared { mid, tail, ntail, lt_off: lt_pos % 64, all, lt_block }
    }
    /// The digest as eight words, with the midstate reused.
    #[inline(always)]
    pub fn hash_words(&self, lt: u32) -> [u32; 8] {
        let mut t = self.tail;
        let b = lt.to_le_bytes();
        for k in 0..4 { let pos = self.lt_off + k; t[pos / 64][pos % 64] = b[k]; }
        let mut s = self.mid;
        compress(&mut s, &t[..self.ntail]);
        outer(&s)
    }
    /// The digest with every block compressed from the start (no midstate reuse).
    pub fn hash_words_full(&self, lt: u32) -> [u32; 8] {
        let mut all = self.all.clone();
        let b = lt.to_le_bytes();
        let lt_pos = self.lt_block * 64 + self.lt_off;
        for k in 0..4 { let pos = lt_pos + k; all[pos / 64][pos % 64] = b[k]; }
        let mut s = IV;
        compress(&mut s, &all);
        outer(&s)
    }
}

/// SHA-256 of a 32-byte value given as state words.
#[inline(always)]
pub fn outer(s: &[u32; 8]) -> [u32; 8] {
    let mut blk = [0u8; 64];
    for i in 0..8 { blk[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_be_bytes()); }
    blk[32] = 0x80;
    blk[62] = 0x01; // length 256 bits = 0x0100
    let mut st = IV;
    compress(&mut st, std::slice::from_ref(&blk));
    st
}
pub fn words_to_bytes(w: &[u32; 8]) -> [u8; 32] {
    let mut r = [0u8; 32];
    for i in 0..8 { r[i * 4..i * 4 + 4].copy_from_slice(&w[i].to_be_bytes()); }
    r
}
