//! Test helpers: a tiny zone-file reader and an in-memory DoH stand-in.

#![allow(dead_code)]

use wiredig::doh::{Reply, Transport};
use wiredig::types::{self, rtype};
use wiredig::util::{base64url, from_base64, from_hex};
use wiredig::wire::{Header, Question};
use wiredig::{Error, Message, Name, RData, Record};

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parses a DNSSEC `YYYYMMDDHHMMSS` timestamp.
pub fn parse_time(s: &str) -> u32 {
    let n = |a: usize, b: usize| s[a..b].parse::<i64>().unwrap();
    let days = days_from_civil(n(0, 4), n(4, 6), n(6, 8));
    (days * 86400 + n(8, 10) * 3600 + n(10, 12) * 60 + n(12, 14)) as u32
}

/// Parses one zone-file line for the types the tests use.
pub fn parse_record(line: &str) -> Record {
    let mut f: Vec<&str> = line.split_whitespace().collect();
    let name = Name::parse(f.remove(0)).unwrap();
    let ttl = if f[0].chars().all(|c| c.is_ascii_digit()) {
        f.remove(0).parse().unwrap()
    } else {
        3600
    };
    if f[0] == "IN" {
        f.remove(0);
    }
    let rt = types::parse_type(f.remove(0)).unwrap();
    let rdata = match rt {
        rtype::NS => RData::Ns(Name::parse(f[0]).unwrap()),
        rtype::A => RData::A(f[0].parse().unwrap()),
        rtype::AAAA => RData::Aaaa(f[0].parse().unwrap()),
        rtype::DS => RData::Ds {
            key_tag: f[0].parse().unwrap(),
            algorithm: f[1].parse().unwrap(),
            digest_type: f[2].parse().unwrap(),
            digest: from_hex(&f[3..].concat()).unwrap(),
        },
        rtype::DNSKEY => RData::Dnskey {
            flags: f[0].parse().unwrap(),
            protocol: f[1].parse().unwrap(),
            algorithm: f[2].parse().unwrap(),
            public_key: from_base64(&f[3..].concat()).unwrap(),
        },
        rtype::RRSIG => RData::Rrsig {
            type_covered: types::parse_type(f[0]).unwrap(),
            algorithm: f[1].parse().unwrap(),
            labels: f[2].parse().unwrap(),
            original_ttl: f[3].parse().unwrap(),
            expiration: parse_time(f[4]),
            inception: parse_time(f[5]),
            key_tag: f[6].parse().unwrap(),
            signer: Name::parse(f[7]).unwrap(),
            signature: from_base64(&f[8..].concat()).unwrap(),
        },
        other => panic!(
            "test zone reader does not handle {}",
            types::type_name(other)
        ),
    };
    Record {
        name,
        rtype: rt,
        class: 1,
        ttl,
        rdata,
    }
}

pub fn parse_zone(text: &str) -> Vec<Record> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(';'))
        .map(parse_record)
        .collect()
}

/// Answers queries from a fixed set of records, like a DoH resolver that
/// already knows every zone.
pub struct MockResolver {
    pub records: Vec<Record>,
}

impl MockResolver {
    pub fn answer(&self, query: &[u8]) -> Vec<u8> {
        let q = Message::from_wire(query).unwrap();
        let question = &q.questions[0];
        let mut answers: Vec<Record> = self
            .records
            .iter()
            .filter(|r| r.name == question.name && r.rtype == question.qtype)
            .cloned()
            .collect();
        if !answers.is_empty() && q.edns().map(|e| e.dnssec_ok).unwrap_or(false) {
            answers.extend(
                self.records
                    .iter()
                    .filter(|r| {
                        r.name == question.name
                            && matches!(&r.rdata, RData::Rrsig { type_covered, .. } if *type_covered == question.qtype)
                    })
                    .cloned(),
            );
        }
        let exists = self
            .records
            .iter()
            .any(|r| r.name.is_subdomain_of(&question.name));
        Message {
            header: Header {
                id: q.header.id,
                qr: true,
                rd: q.header.rd,
                ra: true,
                cd: q.header.cd,
                rcode: if exists { 0 } else { 3 },
                ..Default::default()
            },
            questions: vec![Question {
                name: question.name.clone(),
                qtype: question.qtype,
                qclass: 1,
            }],
            answers,
            authorities: vec![],
            additionals: q.additionals.clone(),
        }
        .to_wire()
    }
}

impl Transport for MockResolver {
    fn url_for(&self, query: &[u8]) -> String {
        format!("https://mock.invalid/dns-query?dns={}", base64url(query))
    }

    async fn exchange(&self, query: &[u8]) -> Result<Reply, Error> {
        Ok(Reply {
            bytes: self.answer(query),
            elapsed_ms: None,
        })
    }
}
