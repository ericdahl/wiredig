//! The delegation walk and chain of trust, run against real signed data from
//! Unbound's test suite (see tests/data).

mod common;

use common::{parse_record, parse_zone, MockResolver};
use wiredig::resolver::{self, Security};
use wiredig::{Name, RData};

const ECDSA_NOW: u32 = 1442839270;
const RSA_NOW: u32 = 1491004800;

fn ecdsa_anchor() -> Vec<(String, RData)> {
    let r = parse_record(". 3600 IN DS 17272 13 4 B87AD8C76DC2244E7AA57285057BF533F2E248CC8D7E1A071D8A3837A711A5EA705C4707E6E8911DA653BE1AE019927B");
    vec![("test anchor".into(), r.rdata)]
}

fn rsa_anchor() -> Vec<(String, RData)> {
    let r = parse_record(
        ". IN DS 49060 8 2 E7B1EB56D7D5791B3D45630FEAA9C823DB84B385ACEEAC5F44DD08885C36700F",
    );
    vec![("test anchor".into(), r.rdata)]
}

fn ecdsa_zone() -> MockResolver {
    MockResolver {
        records: parse_zone(include_str!("data/ecdsa-chain.zone")),
    }
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    pollster::block_on(f)
}

#[test]
fn ecdsa_chain_is_secure_from_root_to_answer() {
    let z = ecdsa_zone();
    let r = run(resolver::trace_with_anchors(
        &z,
        &Name::parse("ns.nsec.example.").unwrap(),
        1,
        ECDSA_NOW,
        &ecdsa_anchor(),
    ))
    .unwrap();
    let zones: Vec<(&str, Security)> = r
        .zones
        .iter()
        .map(|s| (s.zone.as_str(), s.security))
        .collect();
    assert_eq!(
        zones,
        vec![
            (".", Security::Secure),
            ("example.", Security::Secure),
            ("nsec.example.", Security::Secure)
        ],
        "{:#?}",
        r.zones.iter().map(|s| &s.checks).collect::<Vec<_>>()
    );
    assert_eq!(
        r.answer.security,
        Security::Secure,
        "{:#?}",
        r.answer.checks
    );
    assert_eq!(r.answer.records.len(), 1);
    assert_eq!(r.answer.records[0].data, "127.0.0.3");
    assert_eq!(r.zones[1].nameservers, vec!["ns.example."]);
    assert!(r.zones[1]
        .checks
        .iter()
        .any(|c| c.ok == Some(true) && c.text.contains("DS 11225 matches")));
    // Every query and response is kept for the page.
    let exchanges: usize =
        r.zones.iter().map(|z| z.exchanges.len()).sum::<usize>() + r.answer.exchanges.len();
    assert!(exchanges >= 8);
}

#[test]
fn tampered_answer_is_bogus() {
    let mut z = ecdsa_zone();
    for r in &mut z.records {
        if r.name == Name::parse("ns.nsec.example.").unwrap() && r.rtype == 1 {
            r.rdata = RData::A("127.0.0.9".parse().unwrap());
        }
    }
    let r = run(resolver::trace_with_anchors(
        &z,
        &Name::parse("ns.nsec.example.").unwrap(),
        1,
        ECDSA_NOW,
        &ecdsa_anchor(),
    ))
    .unwrap();
    assert_eq!(r.zones[2].security, Security::Secure);
    assert_eq!(r.answer.security, Security::Bogus);
}

#[test]
fn tampered_ds_breaks_the_chain_below_it() {
    let mut z = ecdsa_zone();
    for r in &mut z.records {
        if let RData::Ds { digest, .. } = &mut r.rdata {
            if r.name == Name::parse("nsec.example.").unwrap() {
                digest[0] ^= 1;
            }
        }
    }
    let r = run(resolver::trace_with_anchors(
        &z,
        &Name::parse("ns.nsec.example.").unwrap(),
        1,
        ECDSA_NOW,
        &ecdsa_anchor(),
    ))
    .unwrap();
    assert_eq!(r.zones[1].security, Security::Secure);
    assert_eq!(r.zones[2].security, Security::Bogus);
}

#[test]
fn expired_signatures_are_bogus() {
    let z = ecdsa_zone();
    let r = run(resolver::trace_with_anchors(
        &z,
        &Name::parse("ns.nsec.example.").unwrap(),
        1,
        ECDSA_NOW + 60 * 86400,
        &ecdsa_anchor(),
    ))
    .unwrap();
    assert_eq!(r.zones[0].security, Security::Bogus);
    assert!(r.zones[0].checks.iter().any(|c| c.text.contains("expired")));
    // Nothing below a bogus zone can be secure.
    assert!(r.zones.iter().all(|z| z.security != Security::Secure));
}

#[test]
fn wrong_anchor_is_bogus() {
    let z = ecdsa_zone();
    let r = run(resolver::trace_with_anchors(
        &z,
        &Name::parse("ns.nsec.example.").unwrap(),
        1,
        ECDSA_NOW,
        &rsa_anchor(),
    ))
    .unwrap();
    assert_eq!(r.zones[0].security, Security::Bogus);
}

#[test]
fn rsa_root_zone_answer_is_secure() {
    let z = MockResolver {
        records: parse_zone(include_str!("data/rsa-root.zone")),
    };
    for qtype in [1, 28] {
        let r = run(resolver::trace_with_anchors(
            &z,
            &Name::parse("k.root-servers.net.").unwrap(),
            qtype,
            RSA_NOW,
            &rsa_anchor(),
        ))
        .unwrap();
        // net. and root-servers.net. are not zone cuts in this test data.
        assert_eq!(r.zones.len(), 1);
        assert_eq!(
            r.zones[0].security,
            Security::Secure,
            "{:#?}",
            r.zones[0].checks
        );
        assert_eq!(
            r.answer.security,
            Security::Secure,
            "{:#?}",
            r.answer.checks
        );
    }
}

#[test]
fn missing_name_stops_the_walk() {
    let z = ecdsa_zone();
    let r = run(resolver::trace_with_anchors(
        &z,
        &Name::parse("nope.nsec.example.").unwrap(),
        1,
        ECDSA_NOW,
        &ecdsa_anchor(),
    ))
    .unwrap();
    assert_eq!(r.answer.rcode, "NXDOMAIN");
    assert!(r
        .answer
        .checks
        .iter()
        .any(|c| c.text.contains("does not exist")));
}

#[test]
fn single_lookup_records_the_exchange() {
    let z = ecdsa_zone();
    let r = run(resolver::lookup(
        &z,
        &Name::parse("ns.example.").unwrap(),
        1,
        true,
    ))
    .unwrap();
    let resp = r.exchange.response.unwrap();
    let m = resp.message.unwrap();
    assert_eq!(m.rcode, "NOERROR");
    assert_eq!(m.answer.len(), 2);
    assert_eq!(m.answer[1].rtype, "RRSIG");
    assert!(r.exchange.url.contains("?dns="));
    assert!(r.exchange.query.message.unwrap().edns.unwrap().dnssec_ok);
}
