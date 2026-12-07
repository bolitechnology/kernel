// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! Key material of a vault: the N committed scalars, and the owner's ordinary ECDSA key (paper Sections 5.2.1, 6.1, 8.3).

use crate::params::{l_of, Params};
use crate::sighash::sha256;
use crate::u256::{self, U};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use ripemd::{Digest, Ripemd160};
use serde::{Deserialize, Serialize};

/// The fixed ECDSA r: x-coordinate of kappa*G, kappa = 1/2 mod q (21 bytes, paper Section 5.2.4).
pub const R_HEX: &str = "000000000000000000000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63"; // padded to 64 digits below
pub fn r_value() -> U { u256::from_hex(&R_HEX[R_HEX.len() - 64..]).unwrap() }

#[derive(Clone, Serialize, Deserialize)]
pub struct KeyFile {
    pub format: String,
    /// The layout the keys were generated for (name from Params::level).
    pub level: String,
    /// The N secret scalars, hex, in pool order (first is deepest). SECRET until the vault is spent.
    pub scalars: Vec<String>,
    /// The owner's ordinary ECDSA secret key, hex. SECRET.
    pub ordinary_secret: String,
}

pub struct Keys {
    pub scalars: Vec<U>,
    pub ordinary_secret: [u8; 32],
}

impl Keys {
    pub fn to_file(&self, level: &str) -> KeyFile {
        KeyFile { format: "boli-solver-keys-1".into(), level: level.into(), scalars: self.scalars.iter().map(u256::hex).collect(), ordinary_secret: hex::encode(self.ordinary_secret) }
    }
    pub fn from_file(f: &KeyFile) -> Result<Keys, String> {
        if f.format != "boli-solver-keys-1" { return Err("unknown key file format".into()); }
        let scalars = f.scalars.iter().map(|s| u256::from_hex(s)).collect::<Result<Vec<_>, _>>()?;
        let sk: [u8; 32] = hex::decode(&f.ordinary_secret).map_err(|e| e.to_string())?.try_into().map_err(|_| "ordinary secret must be 32 bytes")?;
        Ok(Keys { scalars, ordinary_secret: sk })
    }

    /// Samples N scalars so that all 2N sets W_L +- s_j are pairwise disjoint (Section 5.2.1): the interval (0, q/2) is cut
    /// into N slots wider than 2L, each scalar is uniform inside its slot, and the slot order is shuffled. With a seed the
    /// output is deterministic (tests); without one the system random source is used.
    pub fn generate(p: &Params, seed: Option<u64>) -> Keys {
        let mut rng: Box<dyn RngCore> = match seed { Some(s) => Box::new(ChaCha8Rng::seed_from_u64(s)), None => Box::new(rand::rngs::OsRng) };
        let l = l_of(*p.d.iter().max().unwrap());
        // gap g = 2L + 2
        let g = u256::add_carry(&u256::add_carry(&l, &l).0, &[0, 0, 0, 2]).0;
        let half_q = u256::half_mod(&u256::sub_borrow(&u256::Q, &[0, 0, 0, 1]).0); // (q-1)/2
        let range = u256::sub_borrow(&half_q, &g).0;
        let w = div_small(&range, p.n as u64);
        let omax = u256::sub_borrow(&w, &g).0;
        assert!(omax[0] >> 63 == 0 && w > g, "slots too narrow for this layout");
        let bits = bitlen(&omax);
        let mut order: Vec<usize> = (0..p.n).collect();
        for i in (1..order.len()).rev() { let j = rng.gen_range(0..=i); order.swap(i, j); }
        let mut scalars = vec![ZERO; p.n];
        let half_g = u256::half_mod(&g);
        for (slot, &pos) in order.iter().enumerate() {
            let o = loop {
                let mut b = [0u8; 32];
                rng.fill_bytes(&mut b);
                let mut v = u256::from_be_bytes(&b);
                for bit in bits..256 { v[3 - bit / 64] &= !(1u64 << (bit % 64)); } // keep the low `bits` bits, then reject above omax
                if v <= omax { break v; }
            };
            let base = u256::add_carry(&half_g, &mul_small(&w, slot as u64)).0;
            scalars[pos] = u256::add_carry(&base, &o).0;
        }
        let ordinary_secret = loop {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            if secp256k1::SecretKey::from_slice(&b).is_ok() { break b; }
        };
        Keys { scalars, ordinary_secret }
    }

    /// The opening Sigma_j: DER (r, s_j) with SIGHASH_ALL, the encoded ECDSA signature the lock commits to.
    pub fn opening(&self, j: usize) -> Vec<u8> { der_sig(&r_value(), &self.scalars[j]) }
    pub fn commitments(&self) -> Vec<[u8; 20]> { (0..self.scalars.len()).map(|j| hash160(&self.opening(j))).collect() }
    pub fn ordinary_pubkey(&self) -> [u8; 33] {
        let sk = secp256k1::SecretKey::from_slice(&self.ordinary_secret).unwrap();
        secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &sk).serialize()
    }
}
const ZERO: U = [0; 4];

pub fn hash160(b: &[u8]) -> [u8; 20] { Ripemd160::digest(sha256(b)).into() }

/// DER integer payload of a positive scalar: minimal big-endian bytes, with a leading zero if the top bit is set.
pub fn der_int(x: &U) -> Vec<u8> {
    let b = u256::to_be_bytes(x);
    let first = b.iter().position(|&v| v != 0).unwrap_or(31);
    let mut v = b[first..].to_vec();
    if v[0] & 0x80 != 0 { v.insert(0, 0); }
    v
}
/// Length of the DER integer payload (Len in the paper).
pub fn len_int(x: &U) -> usize { der_int(x).len() }
/// 30 len 02 lr r 02 ls s 01
pub fn der_sig(r: &U, s: &U) -> Vec<u8> {
    let (rb, sb) = (der_int(r), der_int(s));
    let mut v = vec![0x30, (4 + rb.len() + sb.len()) as u8, 0x02, rb.len() as u8];
    v.extend(rb);
    v.extend([0x02, sb.len() as u8]);
    v.extend(sb);
    v.push(0x01);
    v
}

fn bitlen(a: &U) -> usize { for i in 0..4 { if a[i] != 0 { return (3 - i) * 64 + 64 - a[i].leading_zeros() as usize; } } 0 }
fn div_small(a: &U, d: u64) -> U {
    let mut r = [0u64; 4];
    let mut rem: u128 = 0;
    for i in 0..4 { let cur = (rem << 64) | a[i] as u128; r[i] = (cur / d as u128) as u64; rem = cur % d as u128; }
    r
}
fn mul_small(a: &U, m: u64) -> U {
    let mut r = [0u64; 4];
    let mut carry: u128 = 0;
    for i in (0..4).rev() { let cur = a[i] as u128 * m as u128 + carry; r[i] = cur as u64; carry = cur >> 64; }
    r
}
