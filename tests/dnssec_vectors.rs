//! Known-answer tests for key tags and DS digests.

use wiredig::dnssec::{self, ROOT_ANCHORS};
use wiredig::util::{from_base64, from_hex, hex};
use wiredig::{Name, RData};

fn dnskey(flags: u16, algorithm: u8, key_b64: &str) -> RData {
    RData::Dnskey {
        flags,
        protocol: 3,
        algorithm,
        public_key: from_base64(key_b64).unwrap(),
    }
}

/// RFC 4034 section 5.4 and RFC 4509 section 2.3: dskey.example.com.
#[test]
fn rfc4034_ds_example() {
    let key = dnskey(
        256,
        5,
        "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==",
    );
    let owner = Name::parse("dskey.example.com.").unwrap();
    assert_eq!(dnssec::key_tag(&key), 60485);
    assert_eq!(
        hex(&dnssec::ds_digest(&owner, &key, 1).unwrap()).to_uppercase(),
        "2BB183AF5F22588179A53B0A98631FAD1A292118"
    );
    assert_eq!(
        hex(&dnssec::ds_digest(&owner, &key, 2).unwrap()).to_uppercase(),
        "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"
    );
}

/// The built-in root trust anchors match the root zone's published KSKs.
#[test]
fn root_anchors_match_root_ksks() {
    let ksk2017 = dnskey(
        257,
        8,
        "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
    );
    let ksk2024 = dnskey(
        257,
        8,
        "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
    );
    let root = Name::root();
    for (anchor, key) in ROOT_ANCHORS.iter().zip([&ksk2017, &ksk2024]) {
        assert_eq!(dnssec::key_tag(key), anchor.key_tag, "{}", anchor.label);
        assert!(
            dnssec::ds_matches(&root, &anchor.as_ds(), key),
            "{} digest {} != {}",
            anchor.label,
            hex(&dnssec::ds_digest(&root, key, 2).unwrap()),
            anchor.digest_hex
        );
    }
    assert!(from_hex(ROOT_ANCHORS[0].digest_hex).is_ok());
    assert_eq!(
        dnssec::describe_key(&ksk2024),
        "KSK 38696 (RSASHA256, 2048-bit)"
    );
}

/// Ed25519 (RFC 8080) has no external vector here, so sign with a fixed key
/// and check that verification accepts it and rejects a changed record.
#[test]
fn ed25519_sign_and_verify() {
    use ed25519_dalek::{Signer, SigningKey};
    use wiredig::Record;

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let zone = Name::parse("example.com.").unwrap();
    let key = Record {
        name: zone.clone(),
        rtype: 48,
        class: 1,
        ttl: 3600,
        rdata: RData::Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: 15,
            public_key: sk.verifying_key().to_bytes().to_vec(),
        },
    };
    let mx = |host: &str| Record {
        name: zone.clone(),
        rtype: 15,
        class: 1,
        ttl: 3600,
        rdata: RData::Mx {
            preference: 10,
            exchange: Name::parse(host).unwrap(),
        },
    };
    let rrset = vec![mx("Mail.Example.com."), mx("backup.example.com.")];
    let mut sig = RData::Rrsig {
        type_covered: 15,
        algorithm: 15,
        labels: 2,
        original_ttl: 3600,
        expiration: 2_000_000_000,
        inception: 1_000_000_000,
        key_tag: dnssec::key_tag(&key.rdata),
        signer: zone.clone(),
        signature: vec![],
    };
    let data = dnssec::signed_data(&sig, &rrset).unwrap();
    if let RData::Rrsig { signature, .. } = &mut sig {
        *signature = sk.sign(&data).to_bytes().to_vec();
    }
    let sig_rec = Record {
        name: zone.clone(),
        rtype: 46,
        class: 1,
        ttl: 3600,
        rdata: sig,
    };
    let keys = vec![key];
    // Order and case of the records do not matter (canonical form).
    let reordered = vec![mx("backup.example.com."), mx("mail.example.com.")];
    let ok = dnssec::verify_rrset(
        &reordered,
        std::slice::from_ref(&sig_rec),
        &keys,
        &zone,
        1_500_000_000,
    );
    assert!(ok.ok, "{}", ok.detail);
    let changed = vec![mx("mail.example.com."), mx("evil.example.com.")];
    assert!(
        !dnssec::verify_rrset(
            &changed,
            std::slice::from_ref(&sig_rec),
            &keys,
            &zone,
            1_500_000_000
        )
        .ok
    );
    assert!(!dnssec::verify_rrset(&rrset, &[sig_rec], &keys, &zone, 2_100_000_000).ok);
}
