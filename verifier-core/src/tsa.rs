// SPDX-License-Identifier: MIT OR Apache-2.0
//! RFC 3161 time-stamp tokens (capability `rfc3161`). The ASN.1 is read by the RustCrypto parsers (cms, x509-tsp,
//! x509-cert, der); signatures are checked by `rsa` and `p256`. Revocation is not checked: the verifier is offline and
//! the caller supplies the trusted roots. Never panics; anything unreadable is `malformed`.

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use der::asn1::OctetString;
use der::oid::ObjectIdentifier;
use der::{Decode, Encode};
use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature as P256Signature, VerifyingKey as P256Key};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384Key};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use sha2_010::{Digest, Sha256, Sha384, Sha512};
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectKeyIdentifier};
use x509_cert::Certificate;
use x509_tsp::TstInfo;

const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256_CURVE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384_CURVE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    S256,
    S384,
    S512,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Rsa,
    Ecdsa,
}

fn hash_of_oid(o: &ObjectIdentifier) -> Option<Hash> {
    if *o == SHA256 { Some(Hash::S256) } else if *o == SHA384 { Some(Hash::S384) } else if *o == SHA512 { Some(Hash::S512) } else { None }
}

/// Signature algorithm OID to (kind, hash); a `None` hash means the signer's digest algorithm.
fn sig_alg(o: &ObjectIdentifier) -> Option<(Kind, Option<Hash>)> {
    Some(match o.to_string().as_str() {
        "1.2.840.10045.4.3.2" => (Kind::Ecdsa, Some(Hash::S256)),
        "1.2.840.10045.4.3.3" => (Kind::Ecdsa, Some(Hash::S384)),
        "1.2.840.10045.4.3.4" => (Kind::Ecdsa, Some(Hash::S512)),
        "1.2.840.113549.1.1.11" => (Kind::Rsa, Some(Hash::S256)),
        "1.2.840.113549.1.1.12" => (Kind::Rsa, Some(Hash::S384)),
        "1.2.840.113549.1.1.13" => (Kind::Rsa, Some(Hash::S512)),
        "1.2.840.113549.1.1.1" => (Kind::Rsa, None),
        "1.2.840.10045.2.1" => (Kind::Ecdsa, None),
        _ => return None,
    })
}

fn digest(h: Hash, data: &[u8]) -> Vec<u8> {
    match h {
        Hash::S256 => Sha256::digest(data).to_vec(),
        Hash::S384 => Sha384::digest(data).to_vec(),
        Hash::S512 => Sha512::digest(data).to_vec(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// An INTEGER's content without leading zero bytes, as lower-case hex.
fn int_hex(b: &[u8]) -> String {
    let mut s = b;
    while s.len() > 1 && s[0] == 0 {
        s = &s[1..];
    }
    hex(s)
}

#[derive(Debug, Default, Clone)]
pub struct Finding {
    pub valid: bool,
    pub trusted: bool,
    pub reasons: Vec<String>,
    pub gen_time: Option<String>,
    pub serial: Option<String>,
    pub policy: Option<String>,
    pub imprint_sha256: Option<String>,
    pub nonce: Option<String>,
    pub tsa: Option<String>,
    pub statement: Option<String>,
}

fn verify_with_key(cert: &Certificate, kind: Kind, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let Some(key_bytes) = spki.subject_public_key.as_bytes() else { return false };
    match kind {
        Kind::Rsa => {
            if spki.algorithm.oid != RSA_ENCRYPTION {
                return false;
            }
            let Ok(pk) = RsaPublicKey::from_pkcs1_der(key_bytes) else { return false };
            let h = digest(hash, message);
            let scheme = match hash {
                Hash::S256 => Pkcs1v15Sign::new::<Sha256>(),
                Hash::S384 => Pkcs1v15Sign::new::<Sha384>(),
                Hash::S512 => Pkcs1v15Sign::new::<Sha512>(),
            };
            pk.verify(scheme, &h, signature).is_ok()
        }
        Kind::Ecdsa => {
            // P-256 and P-384, with the digest the signature names (the digest is signed as a prehash).
            if spki.algorithm.oid != EC_PUBLIC_KEY {
                return false;
            }
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
            let h = digest(hash, message);
            if curve == Some(P256_CURVE) {
                let (Ok(vk), Ok(sig)) = (P256Key::from_sec1_bytes(key_bytes), P256Signature::from_der(signature)) else { return false };
                vk.verify_prehash(&h, &sig).is_ok()
            } else if curve == Some(P384_CURVE) {
                let (Ok(vk), Ok(sig)) = (P384Key::from_sec1_bytes(key_bytes), P384Signature::from_der(signature)) else { return false };
                vk.verify_prehash(&h, &sig).is_ok()
            } else {
                false
            }
        }
    }
}

/// Is `cert` signed by `issuer`? The names must match and the signature over the TBS part must verify.
fn issued_by(cert: &Certificate, issuer: &Certificate) -> bool {
    if cert.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return false;
    }
    let Some((kind, hash)) = sig_alg(&cert.signature_algorithm.oid) else { return false };
    let Some(hash) = hash else { return false };
    let (Ok(tbs), Some(sig)) = (cert.tbs_certificate.to_der(), cert.signature.as_bytes()) else { return false };
    verify_with_key(issuer, kind, hash, &tbs, sig)
}

fn unix_ms(t: &x509_cert::time::Time) -> i128 {
    t.to_unix_duration().as_millis() as i128
}

fn subject_pairs(cert: &Certificate) -> String {
    // Names are written in certificate order as `short=value` pairs separated by ", ".
    let mut parts = Vec::new();
    for rdn in cert.tbs_certificate.subject.0.iter() {
        for atv in rdn.0.iter() {
            let oid = atv.oid.to_string();
            let key = match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "1.2.840.113549.1.9.1" => "emailAddress",
                other => other,
            };
            let value = atv.value.decode_as::<der::asn1::Utf8StringRef>().map(|s| s.as_str().to_string())
                .or_else(|_| atv.value.decode_as::<der::asn1::PrintableStringRef>().map(|s| s.as_str().to_string()))
                .or_else(|_| atv.value.decode_as::<der::asn1::Ia5StringRef>().map(|s| s.as_str().to_string()))
                .unwrap_or_default();
            parts.push(format!("{key}={value}"));
        }
    }
    parts.join(", ")
}

fn tsa_name(subject: &str) -> String {
    subject.split(", ").find_map(|p| p.strip_prefix("CN=")).map(|s| s.trim().to_string()).unwrap_or_else(|| if subject.is_empty() { "unknown TSA".into() } else { subject.to_string() })
}

fn civil(t: &der::asn1::GeneralizedTime) -> String {
    let d = t.to_date_time();
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", d.year(), d.month(), d.day(), d.hour(), d.minutes(), d.seconds())
}

fn inner(token: &[u8], expected_sha256: &str, trusted_pems: &[String], f: &mut Finding) -> Option<()> {
    let ci = ContentInfo::from_der(token).ok()?;
    if ci.content_type != SIGNED_DATA {
        f.reasons.push("not_signed_data".into());
        return Some(());
    }
    let sd: SignedData = ci.content.decode_as().ok()?;
    if sd.encap_content_info.econtent_type != TST_INFO {
        f.reasons.push("not_tstinfo".into());
        return Some(());
    }
    let e_octets: OctetString = sd.encap_content_info.econtent.as_ref()?.decode_as().ok()?;
    let e_content = e_octets.as_bytes();
    let tst = TstInfo::from_der(e_content).ok()?;
    f.policy = Some(tst.policy.to_string());
    let mi_hash = hash_of_oid(&tst.message_imprint.hash_algorithm.oid);
    let mi_digest = hex(tst.message_imprint.hashed_message.as_bytes());
    f.imprint_sha256 = if mi_hash == Some(Hash::S256) { Some(mi_digest.clone()) } else { None };
    f.serial = Some(int_hex(tst.serial_number.as_bytes()));
    f.gen_time = Some(civil(&tst.gen_time));
    f.nonce = tst.nonce.as_ref().map(|n| int_hex(n.as_bytes()));
    let at_ms = tst.gen_time.to_unix_duration().as_millis() as i128;
    if mi_hash != Some(Hash::S256) {
        f.reasons.push("imprint_algorithm".into());
    } else if mi_digest != expected_sha256.to_ascii_lowercase() {
        f.reasons.push("imprint_mismatch".into());
    }

    let certs: Vec<Certificate> = sd
        .certificates
        .as_ref()
        .map(|set| set.0.iter().filter_map(|c| if let CertificateChoices::Certificate(c) = c { Some(c.clone()) } else { None }).collect())
        .unwrap_or_default();
    let infos: Vec<_> = sd.signer_infos.0.iter().collect();
    if infos.len() != 1 {
        f.reasons.push("signer_count".into());
        return Some(());
    }
    let si = infos[0];
    let digest_alg = hash_of_oid(&si.digest_alg.oid);
    let (Some(attrs), Some(digest_alg)) = (si.signed_attrs.as_ref(), digest_alg) else {
        f.reasons.push("signed_attributes".into());
        return Some(());
    };
    let Some((kind, sig_hash)) = sig_alg(&si.signature_algorithm.oid) else {
        f.reasons.push("signature_algorithm".into());
        return Some(());
    };
    let sig_hash = sig_hash.unwrap_or(digest_alg);

    let (mut attr_digest, mut attr_type): (Option<Vec<u8>>, Option<ObjectIdentifier>) = (None, None);
    for a in attrs.iter() {
        let Some(v) = a.values.iter().next() else { continue };
        if a.oid == MESSAGE_DIGEST {
            attr_digest = v.decode_as::<OctetString>().ok().map(|o| o.as_bytes().to_vec());
        } else if a.oid == CONTENT_TYPE {
            attr_type = v.decode_as::<ObjectIdentifier>().ok();
        }
    }
    if attr_type != Some(TST_INFO) {
        f.reasons.push("content_type_attribute".into());
    }
    if attr_digest.as_deref() != Some(digest(digest_alg, e_content).as_slice()) {
        f.reasons.push("message_digest".into());
    }

    let signer = match &si.sid {
        SignerIdentifier::IssuerAndSerialNumber(i) => certs.iter().find(|c| c.tbs_certificate.issuer == i.issuer && c.tbs_certificate.serial_number == i.serial_number),
        SignerIdentifier::SubjectKeyIdentifier(k) => certs.iter().find(|c| {
            c.tbs_certificate.extensions.as_ref().is_some_and(|exts| {
                exts.iter().any(|e| e.extn_id == SUBJECT_KEY_ID && SubjectKeyIdentifier::from_der(e.extn_value.as_bytes()).is_ok_and(|s| s.0.as_bytes() == k.0.as_bytes()))
            })
        }),
    };
    let Some(signer) = signer else {
        f.reasons.push("signer_certificate_missing".into());
        return Some(());
    };
    let subject = subject_pairs(signer);
    f.tsa = Some(subject.clone());

    // The signature is over the DER of the signed attributes written as a SET.
    let attr_bytes = attrs.to_der().ok()?;
    let sig_ok = match (kind, sig_hash) {
        _ => verify_with_key(signer, kind, sig_hash, &attr_bytes, si.signature.as_bytes()),
    };
    if !sig_ok {
        f.reasons.push("signature".into());
    }

    let eku_ok = signer.tbs_certificate.extensions.as_ref().is_some_and(|exts| {
        exts.iter().any(|e| e.extn_id == EXT_KEY_USAGE && ExtendedKeyUsage::from_der(e.extn_value.as_bytes()).is_ok_and(|u| u.0.contains(&TIME_STAMPING)))
    });
    if !eku_ok {
        f.reasons.push("tsa_key_usage".into());
    }
    let v = &signer.tbs_certificate.validity;
    if at_ms < unix_ms(&v.not_before) || at_ms > unix_ms(&v.not_after) {
        f.reasons.push("tsa_certificate_validity".into());
    }

    // Chain to a trusted root.
    let mut roots: Vec<Certificate> = Vec::new();
    for pem in trusted_pems {
        if let Ok(list) = Certificate::load_pem_chain(pem.as_bytes()) {
            roots.extend(list);
        }
    }
    let mut trusted = false;
    if !roots.is_empty() {
        let pool: Vec<&Certificate> = certs.iter().chain(roots.iter()).collect();
        let mut cur = signer;
        for _ in 0..6 {
            if let Some(root) = roots.iter().find(|r| issued_by(cur, r)) {
                let rv = &root.tbs_certificate.validity;
                trusted = at_ms >= unix_ms(&rv.not_before) && at_ms <= unix_ms(&rv.not_after);
                break;
            }
            let Some(up) = pool.iter().find(|p| **p != cur && issued_by(cur, p)) else { break };
            if **up == *cur {
                break;
            }
            cur = up;
        }
        if !trusted {
            f.reasons.push("untrusted_chain".into());
        }
    }
    f.trusted = trusted && f.reasons.is_empty();
    f.valid = f.reasons.iter().all(|r| r == "untrusted_chain");
    if f.valid {
        f.statement = Some(format!("existed no later than {} according to {}", f.gen_time.as_deref().unwrap_or(""), tsa_name(&subject)));
    }
    Some(())
}

/// Verifies a time-stamp token over `expected_sha256` (hex). Never panics.
pub fn verify_timestamp_token(token: &[u8], expected_sha256: &str, trusted_pems: &[String]) -> Finding {
    let mut f = Finding::default();
    if inner(token, expected_sha256, trusted_pems, &mut f).is_none() {
        f.reasons.push("malformed".into());
        f.valid = false;
        f.trusted = false;
    }
    f
}
