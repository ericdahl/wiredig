//! DNS-over-HTTPS (RFC 8484) request building and the transport abstraction.

use crate::util::base64url;
use crate::Error;

/// Public DoH endpoints that answer browser `fetch` requests (they send CORS headers).
pub const PUBLIC_ENDPOINTS: &[(&str, &str)] = &[
    ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("Google", "https://dns.google/dns-query"),
    ("Quad9", "https://dns.quad9.net/dns-query"),
];

/// The GET URL for a wire-format query: the endpoint with `dns=` set to the
/// query in unpadded base64url.
pub fn get_url(endpoint: &str, query: &[u8]) -> String {
    let sep = if endpoint.contains('?') { '&' } else { '?' };
    format!("{endpoint}{sep}dns={}", base64url(query))
}

/// The response from a transport: the wire bytes and how long the round trip took.
pub struct Reply {
    pub bytes: Vec<u8>,
    pub elapsed_ms: Option<f64>,
}

/// Something that can send a wire-format DNS query and return the response.
/// In the browser this is `fetch`; in tests it is an in-memory zone.
pub trait Transport {
    /// The URL a query goes to, for display.
    fn url_for(&self, query: &[u8]) -> String;
    async fn exchange(&self, query: &[u8]) -> Result<Reply, Error>;
}
