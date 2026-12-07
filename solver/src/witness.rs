// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! Turns a found nonce into the witness (paper Sections 5.2.3, 5.2.4 and 6.1), and checks it with an independent
//! ECDSA verification of the 4h relations before it is returned.

use crate::keys::{der_sig, r_value, Keys};
use crate::params::Params;
use crate::predicate::{challenge, Assignment};
use crate::script::{script_num, Script};
use crate::u256::{self, U};
use secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1, SecretKey};

pub struct Witness {
    /// Witness items bottom to top, ending with the witness script.
    pub stack: Vec<Vec<u8>>,
}

fn pubkey_of(s: &U) -> Result<PublicKey, String> {
    let sk = SecretKey::from_slice(&u256::to_be_bytes(s)).map_err(|_| "zero key (retry another nonce)".to_string())?;
    Ok(PublicKey::from_secret_key(&Secp256k1::new(), &sk))
}

/// `digests[l]` is the raw 32-byte digest of the script context after l separators (l = 0..=h).
pub fn build(p: &Params, keys: &Keys, script: &Script, a: &Assignment, digests: &[[u8; 32]]) -> Result<Witness, String> {
    let r = r_value();
    let rinv = u256::inv_mod(&r);
    let z: Vec<U> = digests.iter().map(|d| u256::reduce(&u256::from_be_bytes(d))).collect();
    let mut groups: Vec<Vec<Vec<u8>>> = vec![];
    for l in 0..p.h {
        let s = keys.scalars[a.keys[l]];
        let x = if a.neg[l] { u256::neg_mod(&s) } else { s };
        let d = challenge(&z[l], &z[l + 1]);
        let t = u256::dist_mod(&x, &d);
        let es = u256::neg_mod(&x); // e*s
        let a_num = u256::sub_mod(&u256::half_mod(&es), &z[l]);
        let b_num = u256::sub_mod(&u256::half_mod(&x), &z[l + 1]);
        let pa = pubkey_of(&u256::mul_mod(&a_num, &rinv))?.serialize().to_vec();
        let pb = pubkey_of(&u256::mul_mod(&b_num, &rinv))?.serialize().to_vec();
        let tsig = der_sig(&r, &t);
        if tsig.len() as u32 != p.d[l] { return Err(format!("position {} short signature has {} bytes, wanted {}", l + 1, tsig.len(), p.d[l])); }
        let mut g: Vec<Vec<u8>> = vec![];
        if l < p.c { g.push(crate::sighash::sha256(&keys.opening(a.pins[l]))[..].to_vec()); }
        g.push(tsig); g.push(pa); g.push(keys.opening(a.keys[l])); g.push(pb); g.push(script_num(a.index[l]));
        groups.push(g);
    }
    let sk = SecretKey::from_slice(&keys.ordinary_secret).map_err(|e| e.to_string())?;
    let msg = Message::from_digest(digests[p.h]);
    let mut osig = Secp256k1::new().sign_ecdsa(&msg, &sk).serialize_der().to_vec();
    osig.push(0x01);
    let mut stack = vec![osig];
    for g in groups.into_iter().rev() { stack.extend(g); }
    stack.push(script.bytes.clone());
    Ok(Witness { stack })
}

/// Independent check of the 4h ECDSA relations (the ones the script's CHECKSIGs perform) and of the lengths.
pub fn verify_relations(p: &Params, wit: &Witness, digests: &[[u8; 32]]) -> Result<(), String> {
    let secp = Secp256k1::new();
    let mut at = wit.stack.len() - 1; // index of the script
    for l in 0..p.h {
        // positions are stored in reverse: position 1 is nearest the script
        let n = if l < p.c { 6 } else { 5 };
        let g = &wit.stack[at - n..at];
        at -= n;
        let off = if l < p.c { 1 } else { 0 };
        let (t, a, sig, b) = (&g[off], &g[off + 1], &g[off + 2], &g[off + 3]);
        if t.len() as u32 != p.d[l] { return Err(format!("position {}: T length", l + 1)); }
        let pa = PublicKey::from_slice(a).map_err(|e| e.to_string())?;
        let pb = PublicKey::from_slice(b).map_err(|e| e.to_string())?;
        let sg = Signature::from_der(&sig[..sig.len() - 1]).map_err(|e| e.to_string())?;
        let tg = Signature::from_der(&t[..t.len() - 1]).map_err(|e| e.to_string())?;
        let m = |i: usize| Message::from_digest(digests[i]);
        let checks = [(&sg, &pa, l), (&tg, &pb, l), (&sg, &pb, l + 1), (&tg, &pa, l + 1)];
        for (k, (sgn, pk, ctx)) in checks.iter().enumerate() {
            secp.verify_ecdsa(&m(*ctx), sgn, pk).map_err(|e| format!("position {} check {}: {}", l + 1, k + 1, e))?;
        }
    }
    Ok(())
}
