//! Record types, classes, response codes and DNSSEC algorithm names.

use crate::Error;

const TYPES: &[(u16, &str)] = &[
    (1, "A"),
    (2, "NS"),
    (5, "CNAME"),
    (6, "SOA"),
    (12, "PTR"),
    (13, "HINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (24, "SIG"),
    (25, "KEY"),
    (28, "AAAA"),
    (29, "LOC"),
    (33, "SRV"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (39, "DNAME"),
    (41, "OPT"),
    (43, "DS"),
    (44, "SSHFP"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (99, "SPF"),
    (255, "ANY"),
    (256, "URI"),
    (257, "CAA"),
];

pub mod rtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const DNAME: u16 = 39;
    pub const OPT: u16 = 41;
    pub const DS: u16 = 43;
    pub const RRSIG: u16 = 46;
    pub const NSEC: u16 = 47;
    pub const DNSKEY: u16 = 48;
    pub const NSEC3: u16 = 50;
    pub const CAA: u16 = 257;
}

/// Mnemonic for a record type, or `TYPEnnn` (RFC 3597) for unknown ones.
pub fn type_name(t: u16) -> String {
    TYPES
        .iter()
        .find(|(n, _)| *n == t)
        .map(|(_, s)| s.to_string())
        .unwrap_or_else(|| format!("TYPE{t}"))
}

/// Parses a type mnemonic (case-insensitive), `TYPEnnn`, or a bare number.
pub fn parse_type(s: &str) -> Result<u16, Error> {
    let up = s.trim().to_ascii_uppercase();
    if let Some((n, _)) = TYPES.iter().find(|(_, name)| *name == up) {
        return Ok(*n);
    }
    let digits = up.strip_prefix("TYPE").unwrap_or(&up);
    digits
        .parse::<u16>()
        .map_err(|_| Error::new(format!("unknown record type {s:?}")))
}

pub fn class_name(c: u16) -> String {
    match c {
        1 => "IN".into(),
        3 => "CH".into(),
        4 => "HS".into(),
        254 => "NONE".into(),
        255 => "ANY".into(),
        _ => format!("CLASS{c}"),
    }
}

pub fn rcode_name(r: u16) -> String {
    match r {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        6 => "YXDOMAIN".into(),
        7 => "YXRRSET".into(),
        8 => "NXRRSET".into(),
        9 => "NOTAUTH".into(),
        10 => "NOTZONE".into(),
        16 => "BADVERS".into(),
        _ => format!("RCODE{r}"),
    }
}

pub fn opcode_name(o: u8) -> String {
    match o {
        0 => "QUERY".into(),
        1 => "IQUERY".into(),
        2 => "STATUS".into(),
        4 => "NOTIFY".into(),
        5 => "UPDATE".into(),
        _ => format!("OPCODE{o}"),
    }
}

pub fn algorithm_name(a: u8) -> String {
    match a {
        1 => "RSAMD5".into(),
        3 => "DSA".into(),
        5 => "RSASHA1".into(),
        6 => "DSA-NSEC3-SHA1".into(),
        7 => "RSASHA1-NSEC3-SHA1".into(),
        8 => "RSASHA256".into(),
        10 => "RSASHA512".into(),
        12 => "ECC-GOST".into(),
        13 => "ECDSAP256SHA256".into(),
        14 => "ECDSAP384SHA384".into(),
        15 => "ED25519".into(),
        16 => "ED448".into(),
        _ => format!("ALG{a}"),
    }
}

pub fn digest_name(d: u8) -> String {
    match d {
        1 => "SHA-1".into(),
        2 => "SHA-256".into(),
        3 => "GOST R 34.11-94".into(),
        4 => "SHA-384".into(),
        _ => format!("DIGEST{d}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_round_trip() {
        assert_eq!(parse_type("aaaa").unwrap(), 28);
        assert_eq!(parse_type("TYPE65").unwrap(), 65);
        assert_eq!(parse_type("99").unwrap(), 99);
        assert_eq!(type_name(28), "AAAA");
        assert_eq!(type_name(4242), "TYPE4242");
        assert!(parse_type("NOPE").is_err());
    }
}
