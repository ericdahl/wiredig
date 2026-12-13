//! Serializable views of messages and exchanges for the web page.

use serde::Serialize;

use crate::types;
use crate::util::hex;
use crate::wire::{Message, Record, Span};

#[derive(Clone, Debug, Serialize)]
pub struct RecordView {
    pub name: String,
    pub ttl: u32,
    pub class: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub data: String,
}

impl From<&Record> for RecordView {
    fn from(r: &Record) -> Self {
        RecordView {
            name: r.name.to_string(),
            ttl: r.ttl,
            class: types::class_name(r.class),
            rtype: types::type_name(r.rtype),
            data: r.rdata.to_presentation(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct EdnsView {
    pub udp_size: u16,
    pub version: u8,
    pub dnssec_ok: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MessageView {
    pub id: u16,
    pub flags: String,
    pub opcode: String,
    pub rcode: String,
    pub edns: Option<EdnsView>,
    pub questions: Vec<String>,
    pub answer: Vec<RecordView>,
    pub authority: Vec<RecordView>,
    /// Additional records other than OPT.
    pub additional: Vec<RecordView>,
}

impl From<&Message> for MessageView {
    fn from(m: &Message) -> Self {
        MessageView {
            id: m.header.id,
            flags: m.header.flag_names(),
            opcode: types::opcode_name(m.header.opcode),
            rcode: types::rcode_name(m.rcode()),
            edns: m.edns().map(|e| EdnsView {
                udp_size: e.udp_size,
                version: e.version,
                dnssec_ok: e.dnssec_ok,
            }),
            questions: m
                .questions
                .iter()
                .map(|q| {
                    format!(
                        "{} {} {}",
                        q.name,
                        types::class_name(q.qclass),
                        types::type_name(q.qtype)
                    )
                })
                .collect(),
            answer: m.answers.iter().map(RecordView::from).collect(),
            authority: m.authorities.iter().map(RecordView::from).collect(),
            additional: m
                .additionals
                .iter()
                .filter(|r| r.rtype != types::rtype::OPT)
                .map(RecordView::from)
                .collect(),
        }
    }
}

/// A packet as raw bytes plus whatever could be decoded from it.
#[derive(Clone, Debug, Serialize)]
pub struct PacketView {
    pub hex: String,
    pub size: usize,
    pub spans: Vec<Span>,
    pub message: Option<MessageView>,
    pub error: Option<String>,
}

impl PacketView {
    pub fn from_bytes(bytes: &[u8]) -> PacketView {
        match Message::decode(bytes) {
            Ok((m, spans)) => PacketView {
                hex: hex(bytes),
                size: bytes.len(),
                spans,
                message: Some(MessageView::from(&m)),
                error: None,
            },
            Err(e) => PacketView {
                hex: hex(bytes),
                size: bytes.len(),
                spans: vec![],
                message: None,
                error: Some(e.to_string()),
            },
        }
    }
}

/// One query sent over DoH and what came back.
#[derive(Clone, Debug, Serialize)]
pub struct Exchange {
    /// Why this query was sent, such as `NS for com.`.
    pub purpose: String,
    pub url: String,
    pub query: PacketView,
    pub response: Option<PacketView>,
    pub error: Option<String>,
    pub elapsed_ms: Option<f64>,
}
