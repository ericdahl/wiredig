//! DNS message encoding and decoding (RFC 1035, RFC 6891, RFC 4034, RFC 5155).
//!
//! The decoder records a [`Span`] for every field it reads, so the page can show
//! which bytes on the wire hold which value.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::name::Name;
use crate::types::{self, rtype};
use crate::util::{base32hex, base64, hex, timestamp};
use crate::Error;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: bool,
    pub ad: bool,
    pub cd: bool,
    /// The low four bits of the response code. EDNS adds the upper bits.
    pub rcode: u8,
}

impl Header {
    pub fn flags_word(&self) -> u16 {
        let mut w = 0u16;
        if self.qr {
            w |= 0x8000;
        }
        w |= ((self.opcode as u16) & 0xf) << 11;
        if self.aa {
            w |= 0x0400;
        }
        if self.tc {
            w |= 0x0200;
        }
        if self.rd {
            w |= 0x0100;
        }
        if self.ra {
            w |= 0x0080;
        }
        if self.z {
            w |= 0x0040;
        }
        if self.ad {
            w |= 0x0020;
        }
        if self.cd {
            w |= 0x0010;
        }
        w | (self.rcode as u16 & 0xf)
    }

    pub fn from_flags_word(id: u16, w: u16) -> Header {
        Header {
            id,
            qr: w & 0x8000 != 0,
            opcode: ((w >> 11) & 0xf) as u8,
            aa: w & 0x0400 != 0,
            tc: w & 0x0200 != 0,
            rd: w & 0x0100 != 0,
            ra: w & 0x0080 != 0,
            z: w & 0x0040 != 0,
            ad: w & 0x0020 != 0,
            cd: w & 0x0010 != 0,
            rcode: (w & 0xf) as u8,
        }
    }

    /// The set flags in dig's style, such as `qr rd ra ad`.
    pub fn flag_names(&self) -> String {
        let mut v = Vec::new();
        for (on, n) in [
            (self.qr, "qr"),
            (self.aa, "aa"),
            (self.tc, "tc"),
            (self.rd, "rd"),
            (self.ra, "ra"),
            (self.z, "z"),
            (self.ad, "ad"),
            (self.cd, "cd"),
        ] {
            if on {
                v.push(n);
            }
        }
        v.join(" ")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Ptr(Name),
    Dname(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Txt(Vec<Vec<u8>>),
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Caa {
        flags: u8,
        tag: Vec<u8>,
        value: Vec<u8>,
    },
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: Vec<u8>,
    },
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
    },
    Rrsig {
        type_covered: u16,
        algorithm: u8,
        labels: u8,
        original_ttl: u32,
        expiration: u32,
        inception: u32,
        key_tag: u16,
        signer: Name,
        signature: Vec<u8>,
    },
    Nsec {
        next: Name,
        types: Vec<u16>,
        bitmap: Vec<u8>,
    },
    Nsec3 {
        hash_algorithm: u8,
        flags: u8,
        iterations: u16,
        salt: Vec<u8>,
        next_hashed: Vec<u8>,
        types: Vec<u16>,
        bitmap: Vec<u8>,
    },
    /// EDNS options as (code, data) pairs.
    Opt(Vec<(u16, Vec<u8>)>),
    Unknown(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: RData,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

/// EDNS(0) values carried in an OPT record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edns {
    pub udp_size: u16,
    pub extended_rcode: u8,
    pub version: u8,
    pub dnssec_ok: bool,
}

/// One field of a decoded message and the bytes it came from.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub len: usize,
    /// Which part of the message, such as `Header` or `Answer 2`.
    pub section: String,
    pub field: String,
    pub value: String,
}

impl Message {
    /// A recursive query for one name and type, with an EDNS OPT record.
    /// `dnssec_ok` sets the DO bit so the server returns RRSIGs, and
    /// `checking_disabled` sets CD so the resolver returns data even if its
    /// own validation fails.
    pub fn query(name: Name, qtype: u16, dnssec_ok: bool, checking_disabled: bool) -> Message {
        Message {
            header: Header {
                // RFC 8484 asks DoH clients to use ID 0 so responses cache well.
                id: 0,
                rd: true,
                cd: checking_disabled,
                ..Default::default()
            },
            questions: vec![Question {
                name,
                qtype,
                qclass: 1,
            }],
            answers: vec![],
            authorities: vec![],
            additionals: vec![Record {
                name: Name::root(),
                rtype: rtype::OPT,
                class: 1232,
                ttl: if dnssec_ok { 0x0000_8000 } else { 0 },
                rdata: RData::Opt(vec![]),
            }],
        }
    }

    pub fn edns(&self) -> Option<Edns> {
        self.additionals
            .iter()
            .find(|r| r.rtype == rtype::OPT)
            .map(|r| Edns {
                udp_size: r.class,
                extended_rcode: (r.ttl >> 24) as u8,
                version: (r.ttl >> 16) as u8,
                dnssec_ok: r.ttl & 0x8000 != 0,
            })
    }

    /// The full response code, including EDNS's extended bits.
    pub fn rcode(&self) -> u16 {
        let ext = self.edns().map(|e| e.extended_rcode as u16).unwrap_or(0);
        (ext << 4) | self.header.rcode as u16
    }

    /// Encodes the message without name compression.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.header.id.to_be_bytes());
        out.extend_from_slice(&self.header.flags_word().to_be_bytes());
        for n in [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ] {
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        for q in &self.questions {
            out.extend_from_slice(&q.name.to_wire());
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for r in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            out.extend_from_slice(&r.to_wire(false));
        }
        out
    }

    /// Decodes a message, also returning a span for every field.
    pub fn decode(buf: &[u8]) -> Result<(Message, Vec<Span>), Error> {
        let mut d = Decoder {
            buf,
            pos: 0,
            spans: Vec::new(),
        };
        let msg = d.message()?;
        Ok((msg, d.spans))
    }

    /// Decodes a message, discarding spans.
    pub fn from_wire(buf: &[u8]) -> Result<Message, Error> {
        Message::decode(buf).map(|(m, _)| m)
    }
}

impl Record {
    /// Wire form of this record with an uncompressed owner name. When
    /// `canonical` is set, names are lowercased as RFC 4034 section 6.2 asks.
    pub fn to_wire(&self, canonical: bool) -> Vec<u8> {
        let mut out = if canonical {
            self.name.to_canonical_wire()
        } else {
            self.name.to_wire()
        };
        out.extend_from_slice(&self.rtype.to_be_bytes());
        out.extend_from_slice(&self.class.to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        let rd = self.rdata.to_wire(canonical);
        out.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        out.extend_from_slice(&rd);
        out
    }

    /// The record in zone-file style: `name ttl class type data`.
    pub fn to_presentation(&self) -> String {
        format!(
            "{} {} {} {} {}",
            self.name,
            self.ttl,
            types::class_name(self.class),
            types::type_name(self.rtype),
            self.rdata.to_presentation()
        )
    }
}

fn put_name(out: &mut Vec<u8>, n: &Name, canonical: bool) {
    if canonical {
        out.extend_from_slice(&n.to_canonical_wire());
    } else {
        out.extend_from_slice(&n.to_wire());
    }
}

impl RData {
    /// Uncompressed wire form of the RDATA. With `canonical`, embedded names in
    /// the types listed by RFC 4034 section 6.2 (as amended by RFC 6840) are
    /// lowercased.
    pub fn to_wire(&self, canonical: bool) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            RData::A(a) => out.extend_from_slice(&a.octets()),
            RData::Aaaa(a) => out.extend_from_slice(&a.octets()),
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) | RData::Dname(n) => {
                put_name(&mut out, n, canonical)
            }
            RData::Mx {
                preference,
                exchange,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                put_name(&mut out, exchange, canonical);
            }
            RData::Txt(strings) => {
                for s in strings {
                    out.push(s.len() as u8);
                    out.extend_from_slice(s);
                }
            }
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                put_name(&mut out, mname, canonical);
                put_name(&mut out, rname, canonical);
                for v in [serial, refresh, retry, expire, minimum] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                for v in [priority, weight, port] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
                put_name(&mut out, target, canonical);
            }
            RData::Caa { flags, tag, value } => {
                out.push(*flags);
                out.push(tag.len() as u8);
                out.extend_from_slice(tag);
                out.extend_from_slice(value);
            }
            RData::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => {
                out.extend_from_slice(&key_tag.to_be_bytes());
                out.push(*algorithm);
                out.push(*digest_type);
                out.extend_from_slice(digest);
            }
            RData::Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => {
                out.extend_from_slice(&flags.to_be_bytes());
                out.push(*protocol);
                out.push(*algorithm);
                out.extend_from_slice(public_key);
            }
            RData::Rrsig { signature, .. } => {
                out.extend_from_slice(&self.rrsig_prefix(canonical));
                out.extend_from_slice(signature);
            }
            RData::Nsec { next, bitmap, .. } => {
                // RFC 6840 section 5.1: NSEC's next name is not lowercased.
                put_name(&mut out, next, false);
                out.extend_from_slice(bitmap);
            }
            RData::Nsec3 {
                hash_algorithm,
                flags,
                iterations,
                salt,
                next_hashed,
                bitmap,
                ..
            } => {
                out.push(*hash_algorithm);
                out.push(*flags);
                out.extend_from_slice(&iterations.to_be_bytes());
                out.push(salt.len() as u8);
                out.extend_from_slice(salt);
                out.push(next_hashed.len() as u8);
                out.extend_from_slice(next_hashed);
                out.extend_from_slice(bitmap);
            }
            RData::Opt(opts) => {
                for (code, data) in opts {
                    out.extend_from_slice(&code.to_be_bytes());
                    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    out.extend_from_slice(data);
                }
            }
            RData::Unknown(raw) => out.extend_from_slice(raw),
        }
        out
    }

    /// For an RRSIG, the RDATA up to but not including the signature, with the
    /// signer name uncompressed (and lowercased when `canonical`). This is the
    /// first part of the data that the signature covers (RFC 4034 section 3.1.8.1).
    pub fn rrsig_prefix(&self, canonical: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if let RData::Rrsig {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            expiration,
            inception,
            key_tag,
            signer,
            ..
        } = self
        {
            out.extend_from_slice(&type_covered.to_be_bytes());
            out.push(*algorithm);
            out.push(*labels);
            out.extend_from_slice(&original_ttl.to_be_bytes());
            out.extend_from_slice(&expiration.to_be_bytes());
            out.extend_from_slice(&inception.to_be_bytes());
            out.extend_from_slice(&key_tag.to_be_bytes());
            put_name(&mut out, signer, canonical);
        }
        out
    }

    /// The RDATA in zone-file presentation format.
    pub fn to_presentation(&self) -> String {
        match self {
            RData::A(a) => a.to_string(),
            RData::Aaaa(a) => a.to_string(),
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) | RData::Dname(n) => n.to_string(),
            RData::Mx {
                preference,
                exchange,
            } => format!("{preference} {exchange}"),
            RData::Txt(strings) => strings
                .iter()
                .map(|s| quote(s))
                .collect::<Vec<_>>()
                .join(" "),
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => format!("{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"),
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => format!("{priority} {weight} {port} {target}"),
            RData::Caa { flags, tag, value } => {
                format!("{flags} {} {}", String::from_utf8_lossy(tag), quote(value))
            }
            RData::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => format!(
                "{key_tag} {algorithm} {digest_type} {}",
                hex(digest).to_uppercase()
            ),
            RData::Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => format!("{flags} {protocol} {algorithm} {}", base64(public_key)),
            RData::Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                expiration,
                inception,
                key_tag,
                signer,
                signature,
            } => format!(
                "{} {algorithm} {labels} {original_ttl} {} {} {key_tag} {signer} {}",
                types::type_name(*type_covered),
                timestamp(*expiration),
                timestamp(*inception),
                base64(signature)
            ),
            RData::Nsec { next, types: t, .. } => {
                let mut s = next.to_string();
                for ty in t {
                    s.push(' ');
                    s.push_str(&types::type_name(*ty));
                }
                s
            }
            RData::Nsec3 {
                hash_algorithm,
                flags,
                iterations,
                salt,
                next_hashed,
                types: t,
                ..
            } => {
                let salt = if salt.is_empty() {
                    "-".to_string()
                } else {
                    hex(salt).to_uppercase()
                };
                let mut s = format!(
                    "{hash_algorithm} {flags} {iterations} {salt} {}",
                    base32hex(next_hashed)
                );
                for ty in t {
                    s.push(' ');
                    s.push_str(&types::type_name(*ty));
                }
                s
            }
            RData::Opt(opts) => opts
                .iter()
                .map(|(c, d)| format!("option {c}: {}", hex(d)))
                .collect::<Vec<_>>()
                .join("; "),
            RData::Unknown(raw) => format!("\\# {} {}", raw.len(), hex(raw)),
        }
    }
}

fn quote(s: &[u8]) -> String {
    let mut out = String::from("\"");
    for &b in s {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03}")),
        }
    }
    out.push('"');
    out
}

/// Decodes an NSEC/NSEC3 type bitmap (RFC 4034 section 4.1.2).
pub fn decode_type_bitmap(bm: &[u8]) -> Result<Vec<u16>, Error> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bm.len() {
        if i + 2 > bm.len() {
            return Err(Error::new("truncated type bitmap"));
        }
        let window = bm[i] as u16;
        let len = bm[i + 1] as usize;
        if len == 0 || len > 32 || i + 2 + len > bm.len() {
            return Err(Error::new("bad type bitmap window"));
        }
        for (j, &byte) in bm[i + 2..i + 2 + len].iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    out.push(window * 256 + (j as u16) * 8 + bit as u16);
                }
            }
        }
        i += 2 + len;
    }
    Ok(out)
}

/// Encodes a type bitmap from a list of types.
pub fn encode_type_bitmap(types: &[u16]) -> Vec<u8> {
    let mut t = types.to_vec();
    t.sort_unstable();
    t.dedup();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < t.len() {
        let window = t[idx] >> 8;
        let mut bits = [0u8; 32];
        let mut max = 0;
        while idx < t.len() && t[idx] >> 8 == window {
            let low = (t[idx] & 0xff) as usize;
            bits[low / 8] |= 0x80 >> (low % 8);
            max = max.max(low / 8);
            idx += 1;
        }
        out.push(window as u8);
        out.push((max + 1) as u8);
        out.extend_from_slice(&bits[..=max]);
    }
    out
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    spans: Vec<Span>,
}

impl<'a> Decoder<'a> {
    fn need(&self, n: usize) -> Result<(), Error> {
        if self.pos + n > self.buf.len() {
            Err(Error::new(format!(
                "message truncated at byte {} (needed {} more bytes)",
                self.pos, n
            )))
        } else {
            Ok(())
        }
    }

    fn span(&mut self, start: usize, section: &str, field: &str, value: String) {
        self.spans.push(Span {
            start,
            len: self.pos - start,
            section: section.to_string(),
            field: field.to_string(),
            value,
        });
    }

    fn u16(&mut self) -> Result<u16, Error> {
        self.need(2)?;
        let v = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        self.need(4)?;
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn name(&mut self) -> Result<Name, Error> {
        let (n, next) = read_name(self.buf, self.pos)?;
        self.pos = next;
        Ok(n)
    }

    fn message(&mut self) -> Result<Message, Error> {
        let s = self.pos;
        let id = self.u16()?;
        self.span(s, "Header", "ID", id.to_string());
        let s = self.pos;
        let w = self.u16()?;
        let header = Header::from_flags_word(id, w);
        self.span(
            s,
            "Header",
            "Flags",
            format!(
                "{} opcode={} rcode={} (0x{w:04x})",
                if header.flag_names().is_empty() {
                    "(none)".to_string()
                } else {
                    header.flag_names()
                },
                types::opcode_name(header.opcode),
                types::rcode_name(header.rcode as u16),
            ),
        );
        let mut counts = [0u16; 4];
        for (i, label) in ["QDCOUNT", "ANCOUNT", "NSCOUNT", "ARCOUNT"]
            .iter()
            .enumerate()
        {
            let s = self.pos;
            counts[i] = self.u16()?;
            self.span(s, "Header", label, counts[i].to_string());
        }
        let mut msg = Message {
            header,
            ..Default::default()
        };
        for i in 0..counts[0] {
            let sec = format!("Question {}", i + 1);
            let s = self.pos;
            let name = self.name()?;
            self.span(s, &sec, "QNAME", name.to_string());
            let s = self.pos;
            let qtype = self.u16()?;
            self.span(s, &sec, "QTYPE", types::type_name(qtype));
            let s = self.pos;
            let qclass = self.u16()?;
            self.span(s, &sec, "QCLASS", types::class_name(qclass));
            msg.questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        for (i, label) in ["Answer", "Authority", "Additional"].iter().enumerate() {
            for j in 0..counts[i + 1] {
                let rec = self.record(&format!("{label} {}", j + 1))?;
                match i {
                    0 => msg.answers.push(rec),
                    1 => msg.authorities.push(rec),
                    _ => msg.additionals.push(rec),
                }
            }
        }
        Ok(msg)
    }

    fn record(&mut self, sec: &str) -> Result<Record, Error> {
        let s = self.pos;
        let name = self.name()?;
        self.span(s, sec, "NAME", name.to_string());
        let s = self.pos;
        let rt = self.u16()?;
        self.span(s, sec, "TYPE", types::type_name(rt));
        let is_opt = rt == rtype::OPT;
        let s = self.pos;
        let class = self.u16()?;
        if is_opt {
            self.span(s, sec, "UDP payload size", class.to_string());
        } else {
            self.span(s, sec, "CLASS", types::class_name(class));
        }
        let s = self.pos;
        let ttl = self.u32()?;
        if is_opt {
            self.span(
                s,
                sec,
                "EDNS flags",
                format!(
                    "extended rcode={} version={} do={}",
                    ttl >> 24,
                    (ttl >> 16) & 0xff,
                    (ttl & 0x8000 != 0) as u8
                ),
            );
        } else {
            self.span(s, sec, "TTL", format!("{ttl} seconds"));
        }
        let s = self.pos;
        let rdlen = self.u16()? as usize;
        self.span(s, sec, "RDLENGTH", format!("{rdlen} bytes"));
        self.need(rdlen)?;
        let start = self.pos;
        let rdata = parse_rdata(self.buf, start, rdlen, rt)?;
        self.pos = start + rdlen;
        let label = if is_opt { "Options" } else { "RDATA" };
        let value = if is_opt && rdlen == 0 {
            "(none)".to_string()
        } else {
            rdata.to_presentation()
        };
        if rdlen > 0 || is_opt {
            self.span(start, sec, label, value);
        }
        Ok(Record {
            name,
            rtype: rt,
            class,
            ttl,
            rdata,
        })
    }
}

/// Reads a possibly compressed name at `pos`. Returns the name and the offset
/// just after the name's bytes at `pos` (after the first pointer, if any).
pub fn read_name(buf: &[u8], pos: usize) -> Result<(Name, usize), Error> {
    let mut labels = Vec::new();
    let mut p = pos;
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *buf
            .get(p)
            .ok_or_else(|| Error::new(format!("name runs past end of message at byte {p}")))?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    p += 1;
                    break;
                }
                let l = len as usize;
                let label = buf
                    .get(p + 1..p + 1 + l)
                    .ok_or_else(|| Error::new("label runs past end of message"))?;
                labels.push(label.to_vec());
                p += 1 + l;
            }
            0xc0 => {
                let b2 = *buf
                    .get(p + 1)
                    .ok_or_else(|| Error::new("compression pointer truncated"))?;
                let target = (((len & 0x3f) as usize) << 8) | b2 as usize;
                if end.is_none() {
                    end = Some(p + 2);
                }
                jumps += 1;
                if jumps > 64 || target >= buf.len() {
                    return Err(Error::new("bad compression pointer"));
                }
                p = target;
            }
            _ => return Err(Error::new(format!("unsupported label type at byte {p}"))),
        }
    }
    let name = Name::from_labels(labels)?;
    Ok((name, end.unwrap_or(p)))
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}

/// Parses RDATA of a given type. `start` and `len` locate it in the whole
/// message, because names inside it may point back into earlier bytes.
pub fn parse_rdata(buf: &[u8], start: usize, len: usize, rt: u16) -> Result<RData, Error> {
    let end = start + len;
    let rd = &buf[start..end];
    let short = || Error::new(format!("{} RDATA too short", types::type_name(rt)));
    let name_at = |p: usize| -> Result<(Name, usize), Error> {
        let (n, next) = read_name(buf, p)?;
        if next > end {
            return Err(Error::new("name runs past end of RDATA"));
        }
        Ok((n, next))
    };
    Ok(match rt {
        rtype::A => {
            let o: [u8; 4] = rd.try_into().map_err(|_| short())?;
            RData::A(Ipv4Addr::from(o))
        }
        rtype::AAAA => {
            let o: [u8; 16] = rd.try_into().map_err(|_| short())?;
            RData::Aaaa(Ipv6Addr::from(o))
        }
        rtype::NS | rtype::CNAME | rtype::PTR | rtype::DNAME => {
            let (n, _) = name_at(start)?;
            match rt {
                rtype::NS => RData::Ns(n),
                rtype::CNAME => RData::Cname(n),
                rtype::PTR => RData::Ptr(n),
                _ => RData::Dname(n),
            }
        }
        rtype::MX => {
            if len < 3 {
                return Err(short());
            }
            let (exchange, _) = name_at(start + 2)?;
            RData::Mx {
                preference: be16(buf, start),
                exchange,
            }
        }
        rtype::TXT => {
            let mut strings = Vec::new();
            let mut i = 0;
            while i < rd.len() {
                let l = rd[i] as usize;
                let s = rd.get(i + 1..i + 1 + l).ok_or_else(short)?;
                strings.push(s.to_vec());
                i += 1 + l;
            }
            RData::Txt(strings)
        }
        rtype::SOA => {
            let (mname, p) = name_at(start)?;
            let (rname, p) = name_at(p)?;
            if p + 20 > end {
                return Err(short());
            }
            RData::Soa {
                mname,
                rname,
                serial: be32(buf, p),
                refresh: be32(buf, p + 4),
                retry: be32(buf, p + 8),
                expire: be32(buf, p + 12),
                minimum: be32(buf, p + 16),
            }
        }
        rtype::SRV => {
            if len < 7 {
                return Err(short());
            }
            let (target, _) = name_at(start + 6)?;
            RData::Srv {
                priority: be16(buf, start),
                weight: be16(buf, start + 2),
                port: be16(buf, start + 4),
                target,
            }
        }
        rtype::CAA => {
            if len < 2 {
                return Err(short());
            }
            let tl = rd[1] as usize;
            if 2 + tl > len {
                return Err(short());
            }
            RData::Caa {
                flags: rd[0],
                tag: rd[2..2 + tl].to_vec(),
                value: rd[2 + tl..].to_vec(),
            }
        }
        rtype::DS | 59 /* CDS */ => {
            if len < 4 {
                return Err(short());
            }
            RData::Ds {
                key_tag: be16(rd, 0),
                algorithm: rd[2],
                digest_type: rd[3],
                digest: rd[4..].to_vec(),
            }
        }
        rtype::DNSKEY | 60 /* CDNSKEY */ => {
            if len < 4 {
                return Err(short());
            }
            RData::Dnskey {
                flags: be16(rd, 0),
                protocol: rd[2],
                algorithm: rd[3],
                public_key: rd[4..].to_vec(),
            }
        }
        rtype::RRSIG => {
            if len < 19 {
                return Err(short());
            }
            let (signer, p) = name_at(start + 18)?;
            RData::Rrsig {
                type_covered: be16(rd, 0),
                algorithm: rd[2],
                labels: rd[3],
                original_ttl: be32(rd, 4),
                expiration: be32(rd, 8),
                inception: be32(rd, 12),
                key_tag: be16(rd, 16),
                signer,
                signature: buf[p..end].to_vec(),
            }
        }
        rtype::NSEC => {
            let (next, p) = name_at(start)?;
            let bitmap = buf[p..end].to_vec();
            RData::Nsec {
                next,
                types: decode_type_bitmap(&bitmap)?,
                bitmap,
            }
        }
        rtype::NSEC3 => {
            if len < 5 {
                return Err(short());
            }
            let sl = rd[4] as usize;
            let hl = *rd.get(5 + sl).ok_or_else(short)? as usize;
            let bm_start = 6 + sl + hl;
            if bm_start > len {
                return Err(short());
            }
            let bitmap = rd[bm_start..].to_vec();
            RData::Nsec3 {
                hash_algorithm: rd[0],
                flags: rd[1],
                iterations: be16(rd, 2),
                salt: rd[5..5 + sl].to_vec(),
                next_hashed: rd[6 + sl..bm_start].to_vec(),
                types: decode_type_bitmap(&bitmap)?,
                bitmap,
            }
        }
        rtype::OPT => {
            let mut opts = Vec::new();
            let mut i = 0;
            while i < rd.len() {
                if i + 4 > rd.len() {
                    return Err(short());
                }
                let code = be16(rd, i);
                let l = be16(rd, i + 2) as usize;
                let data = rd.get(i + 4..i + 4 + l).ok_or_else(short)?;
                opts.push((code, data.to_vec()));
                i += 4 + l;
            }
            RData::Opt(opts)
        }
        _ => RData::Unknown(rd.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_encoding_matches_known_bytes() {
        let q = Message::query(Name::parse("example.com").unwrap(), rtype::A, false, false);
        let wire = q.to_wire();
        let expected: Vec<u8> = [
            &[
                0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            ][..],
            b"\x07example\x03com\x00",
            &[0x00, 0x01, 0x00, 0x01],
            // OPT: root name, type 41, class 1232, ttl 0, rdlen 0
            &[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0],
        ]
        .concat();
        assert_eq!(wire, expected);
        let (back, spans) = Message::decode(&wire).unwrap();
        assert_eq!(back, q);
        assert!(back.edns().is_some());
        // Every byte is covered by exactly one span.
        let mut covered = vec![0u8; wire.len()];
        for s in &spans {
            for c in &mut covered[s.start..s.start + s.len] {
                *c += 1;
            }
        }
        assert!(covered.iter().all(|&c| c == 1), "{covered:?}");
    }

    #[test]
    fn decodes_compressed_response() {
        // A response for example.com A with the answer name compressed to 0xc00c.
        let mut buf = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        buf.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        buf.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0x0e, 0x10, 0, 4]);
        buf.extend_from_slice(&[93, 184, 216, 34]);
        // CNAME-style record whose RDATA is "www" + pointer to example.com.
        buf.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, 6]);
        buf.extend_from_slice(&[3, b'w', b'w', b'w', 0xc0, 0x0c]);
        let (m, spans) = Message::decode(&buf).unwrap();
        assert_eq!(m.header.id, 0x1234);
        assert!(m.header.qr && m.header.rd && m.header.ra);
        assert_eq!(m.answers.len(), 2);
        assert_eq!(m.answers[0].name.to_string(), "example.com.");
        assert_eq!(
            m.answers[0].rdata,
            RData::A(Ipv4Addr::new(93, 184, 216, 34))
        );
        assert_eq!(m.answers[0].ttl, 3600);
        assert_eq!(
            m.answers[1].rdata,
            RData::Cname(Name::parse("www.example.com").unwrap())
        );
        assert!(spans
            .iter()
            .any(|s| s.section == "Answer 1" && s.field == "NAME" && s.len == 2));
        // Re-encoding without compression and decoding again gives the same message.
        assert_eq!(Message::from_wire(&m.to_wire()).unwrap(), m);
    }

    #[test]
    fn rejects_pointer_loops_and_truncation() {
        let mut buf = vec![0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        buf.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(Message::from_wire(&buf).is_err());
        assert!(Message::from_wire(&[0, 0, 0x81]).is_err());
        let mut q = Message::query(Name::parse("a.b").unwrap(), 1, false, false).to_wire();
        q.truncate(q.len() - 3);
        assert!(Message::from_wire(&q).is_err());
    }

    #[test]
    fn rdata_round_trips() {
        let records = [
            RData::Aaaa("2001:db8::1".parse().unwrap()),
            RData::Mx {
                preference: 10,
                exchange: Name::parse("Mail.Example.com").unwrap(),
            },
            RData::Txt(vec![b"v=spf1 -all".to_vec(), b"x\"y".to_vec()]),
            RData::Soa {
                mname: Name::parse("ns1.example.com").unwrap(),
                rname: Name::parse("hostmaster.example.com").unwrap(),
                serial: 2026121301,
                refresh: 7200,
                retry: 3600,
                expire: 1209600,
                minimum: 300,
            },
            RData::Caa {
                flags: 0,
                tag: b"issue".to_vec(),
                value: b"letsencrypt.org".to_vec(),
            },
            RData::Nsec {
                next: Name::parse("b.example.com").unwrap(),
                types: vec![1, 46, 47],
                bitmap: encode_type_bitmap(&[1, 46, 47]),
            },
            RData::Nsec3 {
                hash_algorithm: 1,
                flags: 0,
                iterations: 0,
                salt: vec![],
                next_hashed: vec![0xab; 20],
                types: vec![1, 28, 46, 257],
                bitmap: encode_type_bitmap(&[257, 1, 28, 46]),
            },
        ];
        let rts = [28, 15, 16, 6, 257, 47, 50];
        for (rd, rt) in records.iter().zip(rts) {
            let w = rd.to_wire(false);
            let back = parse_rdata(&w, 0, w.len(), rt).unwrap();
            assert_eq!(&back, rd, "{}", rd.to_presentation());
        }
        assert_eq!(records[2].to_presentation(), "\"v=spf1 -all\" \"x\\\"y\"");
        let nsec3 = records[6].to_presentation();
        assert!(nsec3.starts_with("1 0 0 - "), "{nsec3}");
        assert!(nsec3.ends_with(" A AAAA RRSIG CAA"), "{nsec3}");
        assert_eq!(
            records[1].to_wire(true),
            [&[0, 10][..], b"\x04mail\x07example\x03com\x00"].concat()
        );
    }

    #[test]
    fn type_bitmap_round_trip() {
        let t = vec![1, 2, 6, 46, 47, 48, 257, 65535];
        assert_eq!(decode_type_bitmap(&encode_type_bitmap(&t)).unwrap(), t);
    }
}
