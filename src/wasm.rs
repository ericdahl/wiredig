//! JavaScript bindings. Every function returns JSON text that the page parses.

use js_sys::{Date, Promise, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, RequestInit, RequestMode, Response};

use crate::doh::{self, Reply, Transport};
use crate::name::Name;
use crate::types;
use crate::view::PacketView;
use crate::wire::Message;
use crate::{resolver, Error};

#[wasm_bindgen]
extern "C" {
    // The global fetch, so this works in windows, workers and Node alike.
    #[wasm_bindgen(js_name = fetch)]
    fn global_fetch(request: &Request) -> Promise;

    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn performance_now() -> f64;
}

struct FetchTransport {
    endpoint: String,
}

fn js_err(e: JsValue) -> Error {
    Error::new(
        e.as_string()
            .or_else(|| {
                js_sys::Reflect::get(&e, &"message".into())
                    .ok()
                    .and_then(|m| m.as_string())
            })
            .unwrap_or_else(|| format!("{e:?}")),
    )
}

impl Transport for FetchTransport {
    fn url_for(&self, query: &[u8]) -> String {
        doh::get_url(&self.endpoint, query)
    }

    async fn exchange(&self, query: &[u8]) -> Result<Reply, Error> {
        let url = self.url_for(query);
        let init = RequestInit::new();
        init.set_method("GET");
        init.set_mode(RequestMode::Cors);
        let req = Request::new_with_str_and_init(&url, &init).map_err(js_err)?;
        req.headers()
            .set("Accept", "application/dns-message")
            .map_err(js_err)?;
        let started = performance_now();
        let resp: Response = JsFuture::from(global_fetch(&req))
            .await
            .map_err(|e| {
                Error::new(format!(
                    "fetch failed ({}); the endpoint may be unreachable or may not allow browser requests",
                    js_err(e)
                ))
            })?
            .dyn_into()
            .map_err(js_err)?;
        if !resp.ok() {
            return Err(Error::new(format!(
                "HTTP {} {} from {}",
                resp.status(),
                resp.status_text(),
                self.endpoint
            )));
        }
        let buf = JsFuture::from(resp.array_buffer().map_err(js_err)?)
            .await
            .map_err(js_err)?;
        let elapsed = performance_now() - started;
        Ok(Reply {
            bytes: Uint8Array::new(&buf).to_vec(),
            elapsed_ms: Some(elapsed),
        })
    }
}

fn to_json<S: serde::Serialize>(v: &S) -> Result<String, JsValue> {
    serde_json::to_string(v).map_err(|e| JsValue::from_str(&e.to_string()))
}

fn parse_args(name: &str, qtype: &str) -> Result<(Name, u16), JsValue> {
    let n = Name::parse(name).map_err(|e| JsValue::from_str(&e.0))?;
    let t = types::parse_type(qtype).map_err(|e| JsValue::from_str(&e.0))?;
    Ok((n, t))
}

/// Sends one query to `endpoint` and returns the exchange as JSON.
#[wasm_bindgen]
pub async fn lookup(
    endpoint: String,
    name: String,
    qtype: String,
    dnssec_ok: bool,
) -> Result<String, JsValue> {
    let (n, t) = parse_args(&name, &qtype)?;
    let tr = FetchTransport { endpoint };
    let r = resolver::lookup(&tr, &n, t, dnssec_ok)
        .await
        .map_err(|e| JsValue::from_str(&e.0))?;
    to_json(&r)
}

/// Walks from the root to `name` and checks the DNSSEC chain. Returns JSON.
#[wasm_bindgen]
pub async fn trace(endpoint: String, name: String, qtype: String) -> Result<String, JsValue> {
    let (n, t) = parse_args(&name, &qtype)?;
    let tr = FetchTransport { endpoint };
    let now = (Date::now() / 1000.0) as u32;
    let r = resolver::trace(&tr, &n, t, now)
        .await
        .map_err(|e| JsValue::from_str(&e.0))?;
    to_json(&r)
}

/// Builds a query without sending it, returned as a decoded packet in JSON.
#[wasm_bindgen]
pub fn build_query(name: String, qtype: String, dnssec_ok: bool) -> Result<String, JsValue> {
    let (n, t) = parse_args(&name, &qtype)?;
    to_json(&PacketView::from_bytes(
        &Message::query(n, t, dnssec_ok, false).to_wire(),
    ))
}

/// Decodes a packet given as hex, returned as JSON.
#[wasm_bindgen]
pub fn decode_hex(hex: String) -> Result<String, JsValue> {
    let bytes = crate::util::from_hex(&hex).map_err(|e| JsValue::from_str(&e.0))?;
    to_json(&PacketView::from_bytes(&bytes))
}

/// The DoH endpoints the page offers, as JSON `[[label, url], ...]`.
#[wasm_bindgen]
pub fn endpoints() -> String {
    serde_json::to_string(doh::PUBLIC_ENDPOINTS).unwrap_or_default()
}

#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
