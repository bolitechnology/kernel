// SPDX-License-Identifier: MIT OR Apache-2.0
//! The program's own code against the shared conformance vectors: the WOTS+ vectors made from the XMSS reference
//! implementation (signature-pq.json) and the vault binding's vectors (solana-vault.json). Runs natively:
//! `cargo test` (SHA-256 comes from the same `hashv` call, which is a library off chain and a syscall on chain).

use base64::{engine::general_purpose::STANDARD, Engine};
use boli_pq_vault::{encode_record, key_id, registration_digest, spend_digest, wots};
use serde_json::Value;
use solana_program::{hash::hashv, pubkey::Pubkey};
use std::str::FromStr;

fn suite(name: &str) -> Vec<Value> {
    let path = format!("{}/../../test/vectors/conformance/{}.json", env!("CARGO_MANIFEST_DIR"), name);
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["vectors"].as_array().unwrap().clone()
}
fn b64(v: &Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

#[test]
fn reference_wots_vectors() {
    let mut ran = 0;
    for v in suite("signature-pq") {
        let i = &v["input"];
        if i["alg"] != "wots-plus-sha2-256" {
            continue;
        }
        let got = wots::verify(&b64(&i["public_key"]), &b64(&i["data"]), &b64(&i["signature"]));
        assert_eq!(got, v["expect"]["valid"].as_bool().unwrap(), "vector {}", v["id"]);
        ran += 1;
    }
    assert!(ran >= 9, "ran {ran}");
}

#[test]
fn vault_vectors() {
    let (mut ids, mut digests, mut verifies) = (0, 0, 0);
    for v in suite("solana-vault") {
        let (i, e) = (&v["input"], &v["expect"]);
        match i["op"].as_str().unwrap() {
            "key_id" if e.get("key_id").is_some() => {
                assert_eq!(hex(&key_id(&b64(&i["public_key"]))), e["key_id"].as_str().unwrap(), "vector {}", v["id"]);
                ids += 1;
            }
            "spend_message" if e.get("sha256").is_some() => {
                let d = digest(i).unwrap();
                assert_eq!(hex(&d), e["sha256"].as_str().unwrap(), "vector {}", v["id"]);
                // The digest is SHA-256 of exactly the message bytes the vector gives.
                assert_eq!(hashv(&[&b64(&e["message"])]).to_bytes(), d, "vector {}", v["id"]);
                digests += 1;
            }
            "verify_spend" => {
                let got = match digest(i) {
                    Some(d) => wots::verify_digest(&b64(&i["key"]), &d, &b64(&i["signature"])),
                    None => false,
                };
                assert_eq!(got, e["valid"].as_bool().unwrap(), "vector {}", v["id"]);
                verifies += 1;
            }
            _ => {}
        }
    }
    assert!(ids >= 1 && digests >= 3 && verifies >= 10, "ran {ids} {digests} {verifies}");
}

fn digest(i: &Value) -> Option<[u8; 32]> {
    let key = |k: &str| Pubkey::from_str(i[k].as_str()?).ok();
    let lamports: u64 = i["lamports"].as_str()?.parse().ok()?;
    let next = b64(&i["next_key"]);
    if next.len() != wots::PUBLIC_KEY_LEN {
        return None;
    }
    Some(spend_digest(&key("program_id")?, &key("vault")?, &key("recipient")?, lamports, &next))
}

#[test]
fn vault_address_vectors() {
    let mut ran = 0;
    for v in suite("solana-vault") {
        let (i, e) = (&v["input"], &v["expect"]);
        if i["op"] != "vault_address" || e.get("address").is_none() {
            continue;
        }
        let program = Pubkey::from_str(i["program_id"].as_str().unwrap()).unwrap();
        let id = key_id(&b64(&i["public_key"]));
        let (address, bump) = Pubkey::find_program_address(&[boli_pq_vault::VAULT_SEED, &id], &program);
        assert_eq!(address.to_string(), e["address"].as_str().unwrap(), "vector {}", v["id"]);
        assert_eq!(bump as u64, e["bump"].as_u64().unwrap(), "vector {}", v["id"]);
        ran += 1;
    }
    assert_eq!(ran, 3);
}

/// The scheme codes of the binding (the recovery module of the TypeScript binding, which is not in this repository). The program stores the code and does not read it.
fn scheme_code(name: &str) -> Option<u8> {
    Some(match name {
        "ml-dsa-65" => 1,
        "ml-dsa-87" => 2,
        "slh-dsa-sha2-128s" => 3,
        "slh-dsa-sha2-256s" => 4,
        "xmss-sha2-10-256" => 5,
        _ => return None,
    })
}

fn registration(i: &Value) -> Option<[u8; 32]> {
    let key = |k: &str| Pubkey::from_str(i[k].as_str()?).ok();
    let recovery = b64(&i["recovery_public_key"]);
    let next = b64(&i["next_key"]);
    if recovery.is_empty() || next.len() != wots::PUBLIC_KEY_LEN {
        return None;
    }
    let digest = hashv(&[&recovery]).to_bytes();
    Some(registration_digest(&key("program_id")?, &key("vault")?, scheme_code(i["scheme"].as_str()?)?, &digest, &next))
}

#[test]
fn recovery_vectors() {
    let (mut addresses, mut digests, mut verifies, mut records) = (0, 0, 0, 0);
    for v in suite("solana-vault") {
        let (i, e) = (&v["input"], &v["expect"]);
        match i["op"].as_str().unwrap() {
            "recovery_address" if e.get("address").is_some() => {
                let program = Pubkey::from_str(i["program_id"].as_str().unwrap()).unwrap();
                let vault = Pubkey::from_str(i["vault"].as_str().unwrap()).unwrap();
                let (address, bump) = Pubkey::find_program_address(&[boli_pq_vault::RECOVERY_SEED, vault.as_ref()], &program);
                assert_eq!(address.to_string(), e["address"].as_str().unwrap(), "vector {}", v["id"]);
                assert_eq!(bump as u64, e["bump"].as_u64().unwrap(), "vector {}", v["id"]);
                addresses += 1;
            }
            "registration_message" if e.get("sha256").is_some() => {
                let d = registration(i).unwrap();
                assert_eq!(hex(&d), e["sha256"].as_str().unwrap(), "vector {}", v["id"]);
                assert_eq!(hashv(&[&b64(&e["message"])]).to_bytes(), d, "vector {}", v["id"]);
                digests += 1;
            }
            "verify_registration" => {
                let got = match registration(i) {
                    Some(d) => wots::verify_digest(&b64(&i["key"]), &d, &b64(&i["signature"])),
                    None => false,
                };
                assert_eq!(got, e["valid"].as_bool().unwrap(), "vector {}", v["id"]);
                verifies += 1;
            }
            "recovery_record" if e.get("vault").is_some() => {
                let unhex = |s: &str| -> [u8; 32] { (0..32).map(|k| u8::from_str_radix(&s[2 * k..2 * k + 2], 16).unwrap()).collect::<Vec<u8>>().try_into().unwrap() };
                let made = encode_record(
                    e["bump"].as_u64().unwrap() as u8,
                    scheme_code(e["scheme"].as_str().unwrap()).unwrap(),
                    e["sequence"].as_u64().unwrap() as u32,
                    e["slot"].as_str().unwrap().parse().unwrap(),
                    &unhex(e["recovery_key_sha256"].as_str().unwrap()),
                    &unhex(e["signed_by"].as_str().unwrap()),
                    &Pubkey::from_str(e["vault"].as_str().unwrap()).unwrap(),
                );
                assert_eq!(made.to_vec(), b64(&i["data"]), "vector {}", v["id"]);
                records += 1;
            }
            _ => {}
        }
    }
    assert!(addresses == 3 && digests == 3 && verifies >= 8 && records == 2, "ran {addresses} {digests} {verifies} {records}");
}
