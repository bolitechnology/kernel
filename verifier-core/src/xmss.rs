// SPDX-License-Identifier: MIT OR Apache-2.0
//! XMSS-SHA2_10_256 verification (RFC 8391, OID 0x00000001): n = 32, w = 16, h = 10, one tree.
//! The only primitive is SHA-256 (sha2 crate); this file composes it exactly as RFC 8391 sections 3.1 and 4.1 do
//! and is pinned by known-answer signatures made by the reference implementation (github.com/XMSS/xmss-reference,
//! CC0), see vectors/signature-pq.json. Verification only: this crate never signs and holds no key state.

use sha2::{Digest, Sha256};

pub const OID: u32 = 1;
pub const PUBLIC_KEY: usize = 4 + 32 + 32;
const N: usize = 32;
const LEN: usize = 67;
const H: usize = 10;
pub const SIGNATURE: usize = 4 + N + LEN * N + H * N;

fn hash(tag: u8, key: &[u8], msg: &[u8]) -> [u8; N] {
    let mut h = Sha256::new();
    h.update([0u8; 31]);
    h.update([tag]);
    h.update(key);
    h.update(msg);
    h.finalize().into()
}

#[derive(Clone, Copy, Default)]
struct Adrs([u32; 8]);
impl Adrs {
    fn bytes(&self) -> [u8; 32] {
        let mut o = [0u8; 32];
        for (i, w) in self.0.iter().enumerate() {
            o[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        o
    }
    fn set_type(&mut self, t: u32) {
        self.0[3] = t;
        for w in &mut self.0[4..] {
            *w = 0;
        }
    }
}

fn prf(seed: &[u8], a: &Adrs) -> [u8; N] {
    hash(3, seed, &a.bytes())
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

fn rand_hash(l: &[u8], r: &[u8], seed: &[u8], a: &mut Adrs) -> [u8; N] {
    a.0[7] = 0;
    let key = prf(seed, a);
    a.0[7] = 1;
    let b0 = prf(seed, a);
    a.0[7] = 2;
    let b1 = prf(seed, a);
    let mut m = xor(l, &b0);
    m.extend(xor(r, &b1));
    hash(1, &key, &m)
}

fn chain(x: &[u8; N], start: u32, steps: u32, seed: &[u8], a: &mut Adrs) -> [u8; N] {
    let mut t = *x;
    for j in start..start + steps {
        a.0[6] = j;
        a.0[7] = 0;
        let key = prf(seed, a);
        a.0[7] = 1;
        let bm = prf(seed, a);
        t = hash(0, &key, &xor(&t, &bm));
    }
    t
}

fn base_w_digits(msg: &[u8; N]) -> [u32; LEN] {
    let mut d = [0u32; LEN];
    for (i, b) in msg.iter().enumerate() {
        d[2 * i] = (b >> 4) as u32;
        d[2 * i + 1] = (b & 15) as u32;
    }
    let csum: u32 = d[..64].iter().map(|x| 15 - x).sum::<u32>() << 4;
    d[64] = (csum >> 12) & 15;
    d[65] = (csum >> 8) & 15;
    d[66] = (csum >> 4) & 15;
    d
}

/// WOTS+ public key from signature (RFC 8391 algorithm 6) compressed with the L-tree (algorithm 8). `a` holds the key pair's OTS address.
fn leaf_from_sig(sig: &[u8], digest: &[u8; N], seed: &[u8], a: &mut Adrs, addr: u32) -> [u8; N] {
    let digits = base_w_digits(digest);
    a.set_type(0);
    a.0[4] = addr;
    let mut pk: Vec<[u8; N]> = Vec::with_capacity(LEN);
    for (i, d) in digits.iter().enumerate() {
        let mut sig_i = [0u8; N];
        sig_i.copy_from_slice(&sig[i * N..i * N + N]);
        a.0[5] = i as u32;
        pk.push(chain(&sig_i, *d, 15 - *d, seed, a));
    }
    a.set_type(1);
    a.0[4] = addr;
    let mut len = LEN;
    let mut height = 0u32;
    while len > 1 {
        a.0[5] = height;
        for i in 0..len / 2 {
            a.0[6] = i as u32;
            pk[i] = rand_hash(&pk[2 * i], &pk[2 * i + 1], seed, a);
        }
        if len % 2 == 1 {
            pk[len / 2] = pk[len - 1];
        }
        len = len.div_ceil(2);
        height += 1;
    }
    pk[0]
}

pub const WOTS_PUBLIC_KEY: usize = 64;
pub const WOTS_SIGNATURE: usize = LEN * N;

/// Stand-alone WOTS+ (RFC 8391 section 3.1, one key pair, all address words zero): `public_key` is public seed || compressed
/// public key (64 bytes), `signature` is 67 chains (2144 bytes), the signed value is SHA-256(data). One key signs once.
pub fn verify_wots(public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != WOTS_PUBLIC_KEY || signature.len() != WOTS_SIGNATURE {
        return false;
    }
    let digest: [u8; N] = Sha256::digest(data).into();
    let mut a = Adrs::default();
    leaf_from_sig(signature, &digest, &public_key[..32], &mut a, 0).as_slice() == &public_key[32..]
}

/// `public_key` is OID || root || public seed (68 bytes); `signature` is idx || r || WOTS+ signature || authentication path (2500 bytes).
pub fn verify(public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY || signature.len() != SIGNATURE || public_key[..4] != OID.to_be_bytes() {
        return false;
    }
    let (root, seed) = (&public_key[4..36], &public_key[36..68]);
    let idx = u32::from_be_bytes([signature[0], signature[1], signature[2], signature[3]]);
    if idx >= 1 << H {
        return false;
    }
    let r = &signature[4..36];
    let mut key = Vec::with_capacity(3 * N);
    key.extend_from_slice(r);
    key.extend_from_slice(root);
    let mut idx_n = [0u8; N];
    idx_n[N - 4..].copy_from_slice(&idx.to_be_bytes());
    key.extend_from_slice(&idx_n);
    let m = hash(2, &key, data);
    let mut a = Adrs::default();
    let mut node = leaf_from_sig(&signature[36..36 + LEN * N], &m, seed, &mut a, idx);
    // hash tree
    a.set_type(2);
    a.0[6] = idx;
    let auth = &signature[36 + LEN * N..];
    for k in 0..H {
        a.0[5] = k as u32;
        let sib = &auth[k * N..k * N + N];
        if (idx >> k) & 1 == 0 {
            a.0[6] /= 2;
            node = rand_hash(&node, sib, seed, &mut a);
        } else {
            a.0[6] = (a.0[6] - 1) / 2;
            node = rand_hash(sib, &node, seed, &mut a);
        }
    }
    node.as_slice() == root
}
