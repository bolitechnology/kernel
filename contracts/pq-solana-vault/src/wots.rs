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
    // Four 64-bit words instead of 32 byte steps: same result, far fewer SBF instructions (no SIMD on SBF).
    let mut o = [0u8; 32];
    for i in 0..4 {
        let x = u64::from_ne_bytes(a[8 * i..8 * i + 8].try_into().unwrap())
            ^ u64::from_ne_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
        o[8 * i..8 * i + 8].copy_from_slice(&x.to_ne_bytes());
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

#[cfg(test)]
mod checksum_tests {
    //! Checksum hardening tests. The in-test signer is test-only. `Mode::NoChecksum` models the broken v0.1
    //! public Solana Winternitz vaults (checksum chains absent) so the forgery test is shown to have teeth.
    use super::*;

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Real,
        NoChecksum,
    }

    fn digits_m(digest: &[u8; 32], m: Mode) -> [u8; LEN] {
        let mut d = digits(digest);
        if m == Mode::NoChecksum {
            d[64..].fill(0);
        }
        d
    }

    const SEED: [u8; 32] = [7u8; 32];

    fn sk(i: usize) -> [u8; 32] {
        hashv(&[b"test-sk", &(i as u32).to_be_bytes()]).to_bytes()
    }

    fn adrs_chain(i: usize) -> Adrs {
        let mut a = Adrs([0u8; 32]);
        a.set_type(0);
        a.set(5, i as u32);
        a
    }

    fn compress(mut pk: Vec<[u8; 32]>) -> [u8; 32] {
        let mut a = Adrs([0u8; 32]);
        a.set_type(1);
        let mut len = LEN;
        let mut height = 0u32;
        while len > 1 {
            a.set(5, height);
            for i in 0..len / 2 {
                a.set(6, i as u32);
                pk[i] = rand_hash(&pk[2 * i], &pk[2 * i + 1], &SEED, &mut a);
            }
            if len % 2 == 1 {
                pk[len / 2] = pk[len - 1];
            }
            len = (len + 1) / 2;
            height += 1;
        }
        pk[0]
    }

    fn public_key() -> Vec<u8> {
        let pk: Vec<[u8; 32]> = (0..LEN).map(|i| chain(sk(i), 0, 15, &SEED, &mut adrs_chain(i))).collect();
        let mut out = SEED.to_vec();
        out.extend_from_slice(&compress(pk));
        out
    }

    fn sign(digest: &[u8; 32], m: Mode) -> Vec<u8> {
        let d = digits_m(digest, m);
        (0..LEN).flat_map(|i| chain(sk(i), 0, d[i] as u32, &SEED, &mut adrs_chain(i))).collect()
    }

    fn verify_m(pk: &[u8], digest: &[u8; 32], sig: &[u8], m: Mode) -> bool {
        let d = digits_m(digest, m);
        let v: Vec<[u8; 32]> = (0..LEN)
            .map(|i| {
                let mut s = [0u8; 32];
                s.copy_from_slice(&sig[i * N..i * N + N]);
                chain(s, d[i] as u32, 15 - d[i] as u32, &SEED, &mut adrs_chain(i))
            })
            .collect();
        compress(v)[..] == pk[N..]
    }

    fn orig_digest() -> [u8; 32] {
        let mut d = [0u8; 32];
        for (i, b) in d.iter_mut().enumerate() {
            *b = ((i * 37 + 5) as u8) & 0x77; // nibbles <= 7, so every nibble can be advanced
        }
        d
    }

    /// Digest whose every nibble is >= the original, and strictly greater in at least one.
    fn forged_digest(o: &[u8; 32]) -> [u8; 32] {
        let mut f = *o;
        for b in f.iter_mut() {
            *b = (((*b >> 4) + 1) << 4) | ((*b & 15) + 1);
        }
        f
    }

    /// Attacker: advance each message chain by (forged - original) steps, keep checksum elements unchanged.
    fn forge(sig: &[u8], o: &[u8; 32], f: &[u8; 32]) -> Vec<u8> {
        let (od, fd) = (digits(o), digits(f));
        let mut out = sig.to_vec();
        for i in 0..64 {
            assert!(fd[i] >= od[i]);
            let mut s = [0u8; 32];
            s.copy_from_slice(&sig[i * N..i * N + N]);
            let adv = chain(s, od[i] as u32, (fd[i] - od[i]) as u32, &SEED, &mut adrs_chain(i));
            out[i * N..i * N + N].copy_from_slice(&adv);
        }
        out
    }

    #[test]
    fn checksum_digits_are_sum_of_complements() {
        let d = digits(&[0u8; 32]);
        assert_eq!(64 * 15 * 16, 0x3c00 << 0); // all-zero digest: csum 960, <<4 = 0x3c00
        assert_eq!(&d[64..], &[3, 12, 0]);
        let d = digits(&[0xffu8; 32]);
        assert_eq!(&d[64..], &[0, 0, 0]);
    }

    #[test]
    fn valid_signature_verifies() {
        let (pk, o) = (public_key(), orig_digest());
        let sig = sign(&o, Mode::Real);
        assert!(verify_digest(&pk, &o, &sig));
        assert!(verify_m(&pk, &o, &sig, Mode::Real)); // helper agrees with production
        let data = b"spend 1 SOL";
        assert!(verify(&pk, data, &sign(&hashv(&[data]).to_bytes(), Mode::Real)));
    }

    #[test]
    fn monotone_forgery_without_checksum_update_is_rejected() {
        let (pk, o) = (public_key(), orig_digest());
        let f = forged_digest(&o);
        let forged = forge(&sign(&o, Mode::Real), &o, &f);
        assert!(!verify_digest(&pk, &f, &forged));
    }

    #[test]
    fn mutation_without_checksum_forgery_succeeds() {
        let (pk, o) = (public_key(), orig_digest());
        let f = forged_digest(&o);
        let sig = sign(&o, Mode::NoChecksum);
        assert!(verify_m(&pk, &o, &sig, Mode::NoChecksum));
        let (od, fd) = (digits_m(&o, Mode::NoChecksum), digits_m(&f, Mode::NoChecksum));
        let mut forged = sig.clone();
        for i in 0..64 {
            let mut s = [0u8; 32];
            s.copy_from_slice(&sig[i * N..i * N + N]);
            let adv = chain(s, od[i] as u32, (fd[i] - od[i]) as u32, &SEED, &mut adrs_chain(i));
            forged[i * N..i * N + N].copy_from_slice(&adv);
        }
        assert_ne!(o, f);
        assert!(verify_m(&pk, &f, &forged, Mode::NoChecksum), "mutant must accept the forgery");
        assert!(!verify_digest(&pk, &f, &forged), "production must reject the same forgery");
    }

    #[test]
    fn tampering_is_rejected() {
        let (pk, o) = (public_key(), orig_digest());
        let sig = sign(&o, Mode::Real);
        for i in 0..LEN {
            let mut t = sig.clone();
            t[i * N + 3] ^= 1;
            assert!(!verify_digest(&pk, &o, &t), "chain element {i} (checksum: {})", i >= 64);
        }
        for bit in [0usize, 100, 255] {
            let mut d = o;
            d[bit / 8] ^= 1 << (bit % 8);
            assert!(!verify_digest(&pk, &d, &sig));
        }
        assert!(!verify(&pk, b"other", &sig));
        let mut bad = pk.clone();
        bad[40] ^= 1;
        assert!(!verify_digest(&bad, &o, &sig));
        assert!(!verify_digest(&pk, &o, &sig[..sig.len() - 1]));
    }
}
