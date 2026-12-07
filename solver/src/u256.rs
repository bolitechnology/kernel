// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! 256-bit unsigned integers as four big-endian 64-bit limbs (index 0 is the most significant), and arithmetic modulo
//! the secp256k1 group order q. These are public values (digests, committed scalars), so none of this needs to be
//! constant time. It is the arithmetic of the distance predicate, not a cryptographic primitive.

pub type U = [u64; 4];

/// The secp256k1 group order q.
pub const Q: U = [0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFE, 0xBAAE_DCE6_AF48_A03B, 0xBFD2_5E8C_D036_4141];
pub const ZERO: U = [0; 4];

pub fn from_be_bytes(b: &[u8; 32]) -> U {
    let mut r = [0u64; 4];
    for i in 0..4 {
        r[i] = u64::from_be_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    r
}
pub fn to_be_bytes(a: &U) -> [u8; 32] {
    let mut r = [0u8; 32];
    for i in 0..4 {
        r[i * 8..i * 8 + 8].copy_from_slice(&a[i].to_be_bytes());
    }
    r
}
/// Builds a value from words as produced by SHA-256 (eight big-endian 32-bit words, most significant first).
#[inline(always)]
pub fn from_words(w: &[u32; 8]) -> U {
    [
        ((w[0] as u64) << 32) | w[1] as u64,
        ((w[2] as u64) << 32) | w[3] as u64,
        ((w[4] as u64) << 32) | w[5] as u64,
        ((w[6] as u64) << 32) | w[7] as u64,
    ]
}

/// a + b, returning the sum and the carry out.
#[inline(always)]
pub fn add_carry(a: &U, b: &U) -> (U, bool) {
    let mut r = [0u64; 4];
    let mut c = false;
    for i in (0..4).rev() {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(c as u64);
        r[i] = s2;
        c = c1 | c2;
    }
    (r, c)
}
/// a - b, returning the difference and the borrow out.
#[inline(always)]
pub fn sub_borrow(a: &U, b: &U) -> (U, bool) {
    let mut r = [0u64; 4];
    let mut c = false;
    for i in (0..4).rev() {
        let (s1, c1) = a[i].overflowing_sub(b[i]);
        let (s2, c2) = s1.overflowing_sub(c as u64);
        r[i] = s2;
        c = c1 | c2;
    }
    (r, c)
}

/// Reduces any 256-bit value to [0, q). Since q > 2^255, one subtraction suffices.
#[inline(always)]
pub fn reduce(a: &U) -> U {
    if *a >= Q { sub_borrow(a, &Q).0 } else { *a }
}
#[inline(always)]
pub fn add_mod(a: &U, b: &U) -> U {
    let (s, c) = add_carry(a, b);
    if c || s >= Q { sub_borrow(&s, &Q).0 } else { s }
}
#[inline(always)]
pub fn sub_mod(a: &U, b: &U) -> U {
    let (d, borrow) = sub_borrow(a, b);
    if borrow { add_carry(&d, &Q).0 } else { d }
}
pub fn neg_mod(a: &U) -> U { if *a == ZERO { ZERO } else { sub_borrow(&Q, a).0 } }
/// a / 2 mod q (that is, a times kappa = (q+1)/2).
pub fn half_mod(a: &U) -> U {
    let (v, carry) = if a[3] & 1 == 1 { add_carry(a, &Q) } else { (*a, false) };
    let mut r = [0u64; 4];
    let mut hi = carry as u64;
    for i in 0..4 {
        r[i] = (v[i] >> 1) | (hi << 63);
        hi = v[i] & 1;
    }
    r
}
/// a * b mod q by double-and-add. Used only to build a witness, a handful of times per spend.
pub fn mul_mod(a: &U, b: &U) -> U {
    let mut acc = ZERO;
    for i in 0..4 {
        for bit in (0..64).rev() {
            acc = add_mod(&acc, &acc);
            if (b[i] >> bit) & 1 == 1 { acc = add_mod(&acc, a); }
        }
    }
    acc
}
pub fn inv_mod(a: &U) -> U {
    // a^(q-2) by square-and-multiply
    let e = sub_borrow(&Q, &[0, 0, 0, 2]).0;
    let mut r = [0, 0, 0, 1];
    for i in 0..4 {
        for bit in (0..64).rev() {
            r = mul_mod(&r, &r);
            if (e[i] >> bit) & 1 == 1 { r = mul_mod(&r, a); }
        }
    }
    r
}
pub fn from_u64(x: u64) -> U { [0, 0, 0, x] }
/// 2^k - 1 (k <= 255).
pub fn pow2_minus_1(k: u32) -> U {
    let mut r = ZERO;
    for bit in 0..k {
        let limb = 3 - (bit / 64) as usize;
        r[limb] |= 1u64 << (bit % 64);
    }
    r
}
/// The absolute distance between two values mod q: min(|a-b|, q-|a-b|).
pub fn dist_mod(a: &U, b: &U) -> U {
    let d = sub_mod(a, b);
    let n = neg_mod(&d);
    if d <= n { d } else { n }
}
pub fn hex(a: &U) -> String { hex::encode(to_be_bytes(a)) }
pub fn from_hex(s: &str) -> Result<U, String> {
    let v = hex::decode(s).map_err(|e| e.to_string())?;
    let b: [u8; 32] = v.try_into().map_err(|_| "need 32 bytes".to_string())?;
    Ok(from_be_bytes(&b))
}
