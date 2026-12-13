//! DNSSEC checks: key tags, DS digests and RRSIG signature verification
//! (RFC 4034, RFC 4035, RFC 5702, RFC 6605, RFC 8080).

use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::name::Name;
use crate::types::{self, rtype};
use crate::util::{from_hex, hex, readable_time};
use crate::wire::{RData, Record};
use crate::Error;

/// A DS-style trust anchor for the root zone.
#[derive(Clone, Debug)]
pub struct TrustAnchor {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest_hex: &'static str,
    pub label: &'static str,
}

/// The root zone's key-signing keys, as IANA publishes them in
/// <https://data.iana.org/root-anchors/root-anchors.xml>.
pub const ROOT_ANCHORS: &[TrustAnchor] = &[
    TrustAnchor {
        key_tag: 20326,
        algorithm: 8,
        digest_type: 2,
        digest_hex: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
        label: "KSK-2017",
    },
    TrustAnchor {
        key_tag: 38696,
        algorithm: 8,
        digest_type: 2,
        digest_hex: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
        label: "KSK-2024",
    },
];

impl TrustAnchor {
    pub fn as_ds(&self) -> RData {
        RData::Ds {
            key_tag: self.key_tag,
            algorithm: self.algorithm,
            digest_type: self.digest_type,
            digest: from_hex(self.digest_hex).expect("anchor digest is valid hex"),
        }
    }
}

/// DNSKEY flag bit 7: the key is a zone key.
pub const FLAG_ZONE: u16 = 0x0100;
/// DNSKEY flag bit 15: secure entry point (usually a key-signing key).
pub const FLAG_SEP: u16 = 0x0001;

/// The key tag of a DNSKEY (RFC 4034 appendix B).
pub fn key_tag(dnskey: &RData) -> u16 {
    let rd = dnskey.to_wire(false);
    if let RData::Dnskey { algorithm: 1, .. } = dnskey {
        // RSA/MD5 keys use a different, obsolete algorithm.
        let n = rd.len();
        return if n >= 4 {
            u16::from_be_bytes([rd[n - 3], rd[n - 2]])
        } else {
            0
        };
    }
    let mut ac: u32 = 0;
    for (i, b) in rd.iter().enumerate() {
        ac += if i & 1 == 1 {
            *b as u32
        } else {
            (*b as u32) << 8
        };
    }
    ac += (ac >> 16) & 0xffff;
    (ac & 0xffff) as u16
}

/// Computes the DS digest of a DNSKEY owned by `owner`. Returns `None` for
/// digest types this crate does not support.
pub fn ds_digest(owner: &Name, dnskey: &RData, digest_type: u8) -> Option<Vec<u8>> {
    let mut data = owner.to_canonical_wire();
    data.extend_from_slice(&dnskey.to_wire(true));
    Some(match digest_type {
        1 => Sha1::digest(&data).to_vec(),
        2 => Sha256::digest(&data).to_vec(),
        4 => Sha384::digest(&data).to_vec(),
        _ => return None,
    })
}

/// Whether a DS record refers to this DNSKEY: same key tag, same algorithm and
/// a matching digest.
pub fn ds_matches(owner: &Name, ds: &RData, dnskey: &RData) -> bool {
    match (ds, dnskey) {
        (
            RData::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            },
            RData::Dnskey { algorithm: ka, .. },
        ) => {
            *key_tag == self::key_tag(dnskey)
                && algorithm == ka
                && ds_digest(owner, dnskey, *digest_type).as_deref() == Some(digest.as_slice())
        }
        _ => false,
    }
}

/// The bytes an RRSIG's signature covers (RFC 4034 section 3.1.8.1):
/// the RRSIG RDATA without the signature, then every record of the RRset in
/// canonical form and canonical order, using the RRSIG's original TTL.
pub fn signed_data(rrsig: &RData, rrset: &[Record]) -> Result<Vec<u8>, Error> {
    let (labels, original_ttl) = match rrsig {
        RData::Rrsig {
            labels,
            original_ttl,
            ..
        } => (*labels as usize, *original_ttl),
        _ => return Err(Error::new("not an RRSIG")),
    };
    let first = rrset.first().ok_or_else(|| Error::new("empty RRset"))?;
    let owner = &first.name;
    // RFC 4035 section 5.3.2: if the RRSIG has fewer labels than the owner,
    // the record was synthesized from a wildcard.
    let signed_owner = if labels < owner.label_count() {
        owner.suffix(labels).prepend(b"*")
    } else if labels == owner.label_count() {
        owner.clone()
    } else {
        return Err(Error::new(
            "RRSIG label count is larger than the owner name's",
        ));
    };
    let mut rdatas: Vec<Vec<u8>> = rrset.iter().map(|r| r.rdata.to_wire(true)).collect();
    rdatas.sort();
    rdatas.dedup();
    let mut out = rrsig.rrsig_prefix(true);
    let owner_wire = signed_owner.to_canonical_wire();
    for rd in rdatas {
        out.extend_from_slice(&owner_wire);
        out.extend_from_slice(&first.rtype.to_be_bytes());
        out.extend_from_slice(&first.class.to_be_bytes());
        out.extend_from_slice(&original_ttl.to_be_bytes());
        out.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        out.extend_from_slice(&rd);
    }
    Ok(out)
}

/// Verifies a signature over `data` with a DNSKEY's public key.
pub fn verify_signature(
    algorithm: u8,
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match algorithm {
        5 | 7 => verify_rsa::<Sha1>(public_key, data, signature),
        8 => verify_rsa::<Sha256>(public_key, data, signature),
        10 => verify_rsa::<Sha512>(public_key, data, signature),
        13 => {
            use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
            let mut sec1 = vec![0x04];
            sec1.extend_from_slice(public_key);
            let vk = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "bad P-256 public key")?;
            let sig = Signature::from_slice(signature).map_err(|_| "bad P-256 signature")?;
            vk.verify(data, &sig)
                .map_err(|_| "ECDSA P-256 signature does not match".to_string())
        }
        14 => {
            use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
            let mut sec1 = vec![0x04];
            sec1.extend_from_slice(public_key);
            let vk = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "bad P-384 public key")?;
            let sig = Signature::from_slice(signature).map_err(|_| "bad P-384 signature")?;
            vk.verify(data, &sig)
                .map_err(|_| "ECDSA P-384 signature does not match".to_string())
        }
        15 => {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};
            let key: [u8; 32] = public_key
                .try_into()
                .map_err(|_| "bad Ed25519 key length")?;
            let sig: [u8; 64] = signature
                .try_into()
                .map_err(|_| "bad Ed25519 signature length")?;
            let vk = VerifyingKey::from_bytes(&key).map_err(|_| "bad Ed25519 public key")?;
            vk.verify(data, &Signature::from_bytes(&sig))
                .map_err(|_| "Ed25519 signature does not match".to_string())
        }
        other => Err(format!(
            "algorithm {} is not supported here",
            types::algorithm_name(other)
        )),
    }
}

fn verify_rsa<D>(public_key: &[u8], data: &[u8], signature: &[u8]) -> Result<(), String>
where
    D: Digest + sha2::digest::const_oid::AssociatedOid,
{
    use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
    // RFC 3110 section 2: exponent length, exponent, modulus.
    let (elen, rest) = match public_key.split_first() {
        Some((0, rest)) if rest.len() >= 2 => {
            (u16::from_be_bytes([rest[0], rest[1]]) as usize, &rest[2..])
        }
        Some((&l, rest)) => (l as usize, rest),
        None => return Err("empty RSA key".into()),
    };
    if rest.len() <= elen {
        return Err("RSA key too short".into());
    }
    let (e, n) = rest.split_at(elen);
    let key = RsaPublicKey::new(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e))
        .map_err(|e| format!("bad RSA key: {e}"))?;
    let hashed = D::digest(data);
    key.verify(Pkcs1v15Sign::new::<D>(), &hashed, signature)
        .map_err(|_| "RSA signature does not match".to_string())
}

/// What checking one RRset's signatures found.
#[derive(Clone, Debug, Serialize)]
pub struct SigCheck {
    pub ok: bool,
    /// The key that verified the RRset, if one did.
    pub key_tag: Option<u16>,
    pub algorithm: Option<String>,
    pub detail: String,
}

/// Checks that at least one RRSIG over `rrset` was made by one of `keys`
/// (which belong to `zone`) and is valid at time `now` (Unix seconds).
pub fn verify_rrset(
    rrset: &[Record],
    sigs: &[Record],
    keys: &[Record],
    zone: &Name,
    now: u32,
) -> SigCheck {
    let fail = |detail: String| SigCheck {
        ok: false,
        key_tag: None,
        algorithm: None,
        detail,
    };
    if rrset.is_empty() {
        return fail("no records to check".into());
    }
    let covered = rrset[0].rtype;
    let mut problems = Vec::new();
    let relevant: Vec<&Record> = sigs
        .iter()
        .filter(
            |s| matches!(&s.rdata, RData::Rrsig { type_covered, .. } if *type_covered == covered),
        )
        .collect();
    if relevant.is_empty() {
        return fail(format!(
            "no RRSIG covers the {} RRset",
            types::type_name(covered)
        ));
    }
    for sig in relevant {
        let RData::Rrsig {
            algorithm,
            key_tag,
            signer,
            expiration,
            inception,
            signature,
            ..
        } = &sig.rdata
        else {
            continue;
        };
        let alg_name = types::algorithm_name(*algorithm);
        if signer != zone {
            problems.push(format!(
                "RRSIG by key {key_tag} is signed by {signer}, not {zone}"
            ));
            continue;
        }
        if now < *inception {
            problems.push(format!(
                "RRSIG by key {key_tag} is not valid until {}",
                readable_time(*inception)
            ));
            continue;
        }
        if now > *expiration {
            problems.push(format!(
                "RRSIG by key {key_tag} expired at {}",
                readable_time(*expiration)
            ));
            continue;
        }
        let data = match signed_data(&sig.rdata, rrset) {
            Ok(d) => d,
            Err(e) => {
                problems.push(e.to_string());
                continue;
            }
        };
        let candidates: Vec<&Record> = keys
            .iter()
            .filter(|k| match &k.rdata {
                RData::Dnskey {
                    flags,
                    protocol: 3,
                    algorithm: ka,
                    ..
                } => {
                    ka == algorithm && flags & FLAG_ZONE != 0 && self::key_tag(&k.rdata) == *key_tag
                }
                _ => false,
            })
            .collect();
        if candidates.is_empty() {
            problems.push(format!(
                "no trusted {alg_name} key with tag {key_tag} for the RRSIG"
            ));
            continue;
        }
        for k in candidates {
            if let RData::Dnskey { public_key, .. } = &k.rdata {
                match verify_signature(*algorithm, public_key, &data, signature) {
                    Ok(()) => {
                        return SigCheck {
                            ok: true,
                            key_tag: Some(*key_tag),
                            algorithm: Some(alg_name.clone()),
                            detail: format!(
                            "{} RRset signed by {zone} key {key_tag} ({alg_name}), valid until {}",
                            types::type_name(covered),
                            readable_time(*expiration)
                        ),
                        }
                    }
                    Err(e) => problems.push(format!("key {key_tag}: {e}")),
                }
            }
        }
    }
    fail(problems.join("; "))
}

/// Picks the records of one RRset (owner and type) out of a section.
pub fn rrset_of(records: &[Record], owner: &Name, rt: u16) -> Vec<Record> {
    records
        .iter()
        .filter(|r| r.rtype == rt && r.name == *owner)
        .cloned()
        .collect()
}

/// Picks the RRSIGs over one RRset out of a section.
pub fn sigs_for(records: &[Record], owner: &Name, rt: u16) -> Vec<Record> {
    records
        .iter()
        .filter(|r| {
            r.rtype == rtype::RRSIG
                && r.name == *owner
                && matches!(&r.rdata, RData::Rrsig { type_covered, .. } if *type_covered == rt)
        })
        .cloned()
        .collect()
}

/// Short description of a DNSKEY for display.
pub fn describe_key(k: &RData) -> String {
    match k {
        RData::Dnskey {
            flags,
            algorithm,
            public_key,
            ..
        } => {
            let role = if flags & FLAG_SEP != 0 { "KSK" } else { "ZSK" };
            let bits = match algorithm {
                5 | 7 | 8 | 10 => rsa_bits(public_key).map(|b| format!(", {b}-bit")),
                _ => None,
            }
            .unwrap_or_default();
            format!(
                "{role} {} ({}{bits}){}",
                key_tag(k),
                types::algorithm_name(*algorithm),
                if flags & 0x0080 != 0 { " REVOKED" } else { "" }
            )
        }
        _ => String::new(),
    }
}

fn rsa_bits(key: &[u8]) -> Option<usize> {
    let (elen, rest) = match key.split_first()? {
        (0, rest) if rest.len() >= 2 => {
            (u16::from_be_bytes([rest[0], rest[1]]) as usize, &rest[2..])
        }
        (&l, rest) => (l as usize, rest),
    };
    let n = rest.get(elen..)?;
    let lead = n.iter().position(|&b| b != 0)?;
    let n = &n[lead..];
    Some((n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize))
}

/// Short description of a DS record for display.
pub fn describe_ds(ds: &RData) -> String {
    match ds {
        RData::Ds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        } => format!(
            "DS {key_tag} ({}, {} {}…)",
            types::algorithm_name(*algorithm),
            types::digest_name(*digest_type),
            &hex(digest)[..digest.len().min(8) * 2]
        ),
        _ => String::new(),
    }
}
