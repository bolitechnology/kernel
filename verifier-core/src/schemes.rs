// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signature schemes by identifier. Every operation is a call to a vetted crate:
//! ed25519-dalek (strict verification), ml-dsa (FIPS 204), slh-dsa (FIPS 205), p256 (ECDSA), sha2.
//! `verify_signature` never panics and answers false for anything it cannot make sense of.

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, MlDsa87, Signature as MlSignature, VerifyingKey as MlKey};
use p256::ecdsa::{signature::Verifier, Signature as P256Signature, VerifyingKey as P256Key};
use serde_json::Value;
use slh_dsa::{Sha2_128s, Sha2_256f, Sha2_256s, Signature as SlhSignature, VerifyingKey as SlhKey};

pub const ML_DSA_65_PUBLIC_KEY: usize = 1952;
pub const ML_DSA_65_SIGNATURE: usize = 3309;

/// Only the canonical base64 text of a key or signature counts: text that decodes to the same bytes
/// but is written differently (no padding, URL-safe alphabet, whitespace, spare bits) is refused.
pub fn decode_canonical_base64(s: &str) -> Option<Vec<u8>> {
    let bytes = Base64::decode_vec(s).ok()?;
    if Base64::encode_string(&bytes) == s { Some(bytes) } else { None }
}

fn ed25519(public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public_key), <[u8; 64]>::try_from(signature)) else { return false };
    let Ok(key) = EdKey::from_bytes(&pk) else { return false };
    key.verify_strict(data, &EdSignature::from_bytes(&sig)).is_ok()
}

/// FIPS 204 pure ML-DSA with the given context (the registered schemes use the empty context).
macro_rules! ml_dsa_scheme {
    ($name:ident, $set:ty, $public_key:expr, $signature:expr) => {
        pub fn $name(public_key: &[u8], data: &[u8], context: &[u8], signature: &[u8]) -> bool {
            if public_key.len() != $public_key || signature.len() != $signature {
                return false;
            }
            let Ok(pk) = EncodedVerifyingKey::<$set>::try_from(public_key) else { return false };
            let Ok(sg) = EncodedSignature::<$set>::try_from(signature) else { return false };
            let Some(sig) = MlSignature::<$set>::decode(&sg) else { return false };
            MlKey::<$set>::decode(&pk).verify_with_context(data, context, &sig)
        }
    };
}

/// FIPS 205 pure SLH-DSA with the given context (the registered schemes use the empty context).
macro_rules! slh_dsa_scheme {
    ($name:ident, $set:ty, $public_key:expr, $signature:expr) => {
        pub fn $name(public_key: &[u8], data: &[u8], context: &[u8], signature: &[u8]) -> bool {
            if public_key.len() != $public_key || signature.len() != $signature {
                return false;
            }
            let Ok(pk) = SlhKey::<$set>::try_from(public_key) else { return false };
            let Ok(sig) = SlhSignature::<$set>::try_from(signature) else { return false };
            pk.try_verify_with_context(data, context, &sig).is_ok()
        }
    };
}

pub const ML_DSA_87_PUBLIC_KEY: usize = 2592;
pub const ML_DSA_87_SIGNATURE: usize = 4627;
pub const SLH_DSA_SHA2_128S_PUBLIC_KEY: usize = 32;
pub const SLH_DSA_SHA2_128S_SIGNATURE: usize = 7856;
pub const SLH_DSA_SHA2_256_PUBLIC_KEY: usize = 64;
pub const SLH_DSA_SHA2_256S_SIGNATURE: usize = 29792;
pub const SLH_DSA_SHA2_256F_SIGNATURE: usize = 49856;

ml_dsa_scheme!(ml_dsa_65_ctx, MlDsa65, ML_DSA_65_PUBLIC_KEY, ML_DSA_65_SIGNATURE);
ml_dsa_scheme!(ml_dsa_87_ctx, MlDsa87, ML_DSA_87_PUBLIC_KEY, ML_DSA_87_SIGNATURE);
slh_dsa_scheme!(slh_dsa_sha2_128s, Sha2_128s, SLH_DSA_SHA2_128S_PUBLIC_KEY, SLH_DSA_SHA2_128S_SIGNATURE);
slh_dsa_scheme!(slh_dsa_sha2_256s, Sha2_256s, SLH_DSA_SHA2_256_PUBLIC_KEY, SLH_DSA_SHA2_256S_SIGNATURE);
slh_dsa_scheme!(slh_dsa_sha2_256f, Sha2_256f, SLH_DSA_SHA2_256_PUBLIC_KEY, SLH_DSA_SHA2_256F_SIGNATURE);

/// A FIPS 204 or FIPS 205 scheme with an explicit context, or None when `scheme` is not one of them.
pub fn verify_fips_with_context(scheme: &str, public_key: &[u8], data: &[u8], context: &[u8], signature: &[u8]) -> Option<bool> {
    Some(match scheme {
        "ml-dsa-65" => ml_dsa_65_ctx(public_key, data, context, signature),
        "ml-dsa-87" => ml_dsa_87_ctx(public_key, data, context, signature),
        "slh-dsa-sha2-128s" => slh_dsa_sha2_128s(public_key, data, context, signature),
        "slh-dsa-sha2-256s" => slh_dsa_sha2_256s(public_key, data, context, signature),
        "slh-dsa-sha2-256f" => slh_dsa_sha2_256f(public_key, data, context, signature),
        _ => return None,
    })
}

/// Hybrids: the members are the parts of the identifier. Keys and signatures are JSON objects with one member
/// per scheme; every member must be present and must verify. Only the listed combinations are schemes.
const HYBRIDS: [&str; 6] = [
    "ed25519+ml-dsa-65",
    "ed25519+ml-dsa-87",
    "ed25519+ml-dsa-65+slh-dsa-sha2-128s",
    "ed25519+ml-dsa-87+slh-dsa-sha2-256s",
    "ed25519+ml-dsa-87+slh-dsa-sha2-256f",
    "ed25519+xmss-sha2-10-256",
];

fn es256(public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != 65 || public_key[0] != 4 || signature.len() != 64 {
        return false;
    }
    let Ok(key) = P256Key::from_sec1_bytes(public_key) else { return false };
    let Ok(sig) = P256Signature::from_slice(signature) else { return false };
    key.verify(data, &sig).is_ok()
}

/// True when `signature` is a valid signature of `data` under `public_key` for the scheme.
pub fn verify_signature(scheme: &str, public_key: Option<&Value>, data: &[u8], signature: Option<&Value>) -> bool {
    let (Some(Value::String(pk)), Some(Value::String(sg))) = (public_key, signature) else { return false };
    if HYBRIDS.contains(&scheme) {
        let (Ok(Value::Object(keys)), Ok(Value::Object(sigs))) = (serde_json::from_str::<Value>(pk), serde_json::from_str::<Value>(sg)) else { return false };
        return scheme.split('+').all(|member| verify_signature(member, keys.get(member), data, sigs.get(member)));
    }
    let (Some(pk), Some(sg)) = (decode_canonical_base64(pk), decode_canonical_base64(sg)) else { return false };
    match scheme {
        "ed25519" => ed25519(&pk, data, &sg),
        "es256" => es256(&pk, data, &sg),
        "xmss-sha2-10-256" => crate::xmss::verify(&pk, data, &sg),
        "wots-plus-sha2-256" => crate::xmss::verify_wots(&pk, data, &sg),
        _ => verify_fips_with_context(scheme, &pk, data, &[], &sg).unwrap_or(false),
    }
}

/// Base64 as a lenient decoder reads it: whitespace ignored, padding optional, either alphabet. For text that is only a carrier
/// (a time-stamp token whose own checks follow), never for keys or signatures.
pub fn decode_base64_lenient(s: &str) -> Vec<u8> {
    let mut clean: String = s.chars().filter(|c| !c.is_ascii_whitespace() && *c != '=').map(|c| match c { '-' => '+', '_' => '/', c => c }).collect();
    while clean.len() % 4 != 0 {
        clean.push('=');
    }
    Base64::decode_vec(&clean).unwrap_or_default()
}
