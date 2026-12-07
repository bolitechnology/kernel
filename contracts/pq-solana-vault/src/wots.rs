// SPDX-License-Identifier: MIT OR Apache-2.0
//! Stand-alone WOTS+ verification as in RFC 8391 section 3.1 (w 16, n 32, SHA-256), the registry scheme
//! `wots-plus-sha2-256`. No primitive is written here: this file only arranges SHA-256 calls (the `sol_sha256`
//! syscall on chain) the way the RFC says, and must agree byte for byte with `src/signer/hashsig.ts` and the
//! conformance vectors made from the XMSS reference implementation.

use solana_program::hash::hashv;

pub const N: usize = 32;
pub const LEN: usize = 67;
pub const PUBLIC_KEY_LEN: usize = 2 * N;
pub const SIGNATURE_LEN: usize = LEN * N;

const fn pad(tag: u8) -> [u8; 32] {
    let mut p = [0u8; 32];
    p[31] = tag;
    p
}
const PAD_F: [u8; 32] = pad(0);
const PAD_H: [u8; 32] = pad(1);
const PAD_PRF: [u8; 32] = pad(3);

/// The 32-byte hash address of RFC 8391 section 2.5: eight big-endian words.
struct Adrs([u8; 32]);
impl Adrs {
    fn set(&mut self, word: usize, value: u32) {
        self.0[word * 4..word * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    fn set_type(&mut self, t: u32) {
        self.set(3, t);
        self.0[16..].fill(0);
    }
}

fn prf(seed: &[u8], a: &Adrs) -> [u8; 32] {
    hashv(&[&PAD_PRF, seed, &a.0]).to_bytes()
}

fn xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = a[i] ^ b[i];
    }
    o
}

fn chain(x: [u8; 32], start: u32, steps: u32, seed: &[u8], a: &mut Adrs) -> [u8; 32] {
    let mut t = x;
    for j in start..start + steps {
        a.set(6, j);
        a.set(7, 0);
        let key = prf(seed, a);
        a.set(7, 1);
        let bm = prf(seed, a);
        t = hashv(&[&PAD_F, &key, &xor(&t, &bm)]).to_bytes();
    }
    t
}

fn rand_hash(l: &[u8; 32], r: &[u8; 32], seed: &[u8], a: &mut Adrs) -> [u8; 32] {
    a.set(7, 0);
    let key = prf(seed, a);
    a.set(7, 1);
    let b0 = prf(seed, a);
    a.set(7, 2);
    let b1 = prf(seed, a);
    hashv(&[&PAD_H, &key, &xor(l, &b0), &xor(r, &b1)]).to_bytes()
}

/// Base-16 digits of the digest followed by the three checksum digits.
fn digits(digest: &[u8; 32]) -> [u8; LEN] {
    let mut d = [0u8; LEN];
    let mut csum: u32 = 0;
    for (i, b) in digest.iter().enumerate() {
        d[2 * i] = b >> 4;
        d[2 * i + 1] = b & 15;
        csum += 30 - (d[2 * i] as u32) - (d[2 * i + 1] as u32);
    }
    csum <<= 4;
    d[64] = ((csum >> 12) & 15) as u8;
    d[65] = ((csum >> 8) & 15) as u8;
    d[66] = ((csum >> 4) & 15) as u8;
    d
}

/// The compressed public key a signature implies for a digest (RFC 8391 algorithms 6 and 8, leaf address 0).
pub fn leaf_from_signature(signature: &[u8], digest: &[u8; 32], seed: &[u8]) -> Option<[u8; 32]> {
    if signature.len() != SIGNATURE_LEN || seed.len() != N {
        return None;
    }
    let mut a = Adrs([0u8; 32]);
    a.set_type(0);
    let d = digits(digest);
    let mut pk: Vec<[u8; 32]> = Vec::with_capacity(LEN);
    for i in 0..LEN {
        a.set(5, i as u32);
        let mut start = [0u8; 32];
        start.copy_from_slice(&signature[i * N..i * N + N]);
        pk.push(chain(start, d[i] as u32, 15 - d[i] as u32, seed, &mut a));
    }
    a.set_type(1);
    let mut len = LEN;
    let mut height = 0u32;
    while len > 1 {
        a.set(5, height);
        for i in 0..len / 2 {
            a.set(6, i as u32);
            pk[i] = rand_hash(&pk[2 * i], &pk[2 * i + 1], seed, &mut a);
        }
        if len % 2 == 1 {
            pk[len / 2] = pk[len - 1];
        }
        len = (len + 1) / 2;
        height += 1;
    }
    Some(pk[0])
}

/// True when `signature` is a WOTS+ signature of `digest` under `public_key` (public seed, then the compressed key).
pub fn verify_digest(public_key: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY_LEN {
        return false;
    }
    match leaf_from_signature(signature, digest, &public_key[..N]) {
        Some(leaf) => leaf[..] == public_key[N..],
        None => false,
    }
}

/// Verification as the registry scheme defines it: the signed value is SHA-256(data).
pub fn verify(public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    verify_digest(public_key, &hashv(&[data]).to_bytes(), signature)
}
