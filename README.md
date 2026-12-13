# wiredig

A DNS resolver written in Rust and compiled to WebAssembly, running entirely in the browser.

wiredig builds raw DNS query packets in the browser, sends them over DNS-over-HTTPS (for example to Cloudflare or Google), and shows what comes back, live:

- **Wire bytes:** the raw query and response packets as a hex dump, with every field decoded beside it. Hover a byte to see its field, or a field to see its bytes.
- **Delegation walk:** the path from the root through each zone cut to the answer, with each zone's name servers.
- **DNSSEC chain of trust:** each DS, DNSKEY and RRSIG link from IANA's root key down to the record, checked in the browser.

It ships as a static site with no backend. The live copy is at https://ericdahl.github.io/wiredig/.

## Status

First working version. Lookups, the wire view, the delegation walk and DNSSEC signature checks work. See [What's next](#whats-next) for the gaps.

## Run it locally

You need Rust (stable), the `wasm32-unknown-unknown` target, and the `wasm-bindgen` CLI at the same version as the `wasm-bindgen` crate in `Cargo.lock` (the build script checks this and prints the install command).

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
./scripts/build.sh
python3 -m http.server -d dist 8080
```

Then open http://localhost:8080. The page has to be served over HTTP (not opened as a file) because it loads a WebAssembly module.

Links are shareable: `http://localhost:8080/#name=example.com&type=AAAA&mode=trace` runs a trace on load.

## Tests

```sh
cargo test                      # codec, DNSSEC and walk tests (native)
./scripts/build.sh && node tests/e2e/smoke.mjs   # loads the wasm in Node against a stand-in DoH server
```

The DNSSEC tests use known answers rather than only round trips:

- Key tags and DS digests from RFC 4034 section 5.4 and RFC 4509.
- The built-in root trust anchors (KSK-2017 and KSK-2024) checked against the root zone's published keys.
- Full delegation walks over real signed data from Unbound's validator test suite: an ECDSA P-256 chain three zones deep with SHA-384 DS digests, and an RSA/SHA-256 root zone. Tampered records, tampered DS digests, expired signatures and a wrong trust anchor all come out bogus.

## How it works

The Rust crate does all the DNS work; the page only draws the JSON it returns.

| Module | What it does |
| --- | --- |
| `src/wire.rs` | Encodes and decodes DNS messages (RFC 1035, EDNS, DNSSEC types). The decoder records which bytes hold which field. |
| `src/name.rs` | Domain names, compression-free wire form, canonical form. |
| `src/dnssec.rs` | Key tags, DS digests (SHA-1, SHA-256, SHA-384) and RRSIG checks for RSA/SHA-1, RSA/SHA-256, RSA/SHA-512, ECDSA P-256, ECDSA P-384 and Ed25519. |
| `src/resolver.rs` | Single lookups, and the walk from the root with the chain of trust. |
| `src/doh.rs` | DoH GET requests (RFC 8484) and the transport trait. |
| `src/wasm.rs` | The JavaScript bindings, using the browser's `fetch`. |
| `web/` | The static page: `index.html`, `app.js`, `style.css`. |

Browsers can't send UDP to root or authoritative servers, so the walk goes through the DoH resolver. For each ancestor of the name (`com.`, `example.com.`, …) it asks for NS records; a name with its own NS RRset is a zone cut. At each cut it asks for the DS RRset (served by the parent) and the zone's DNSKEY RRset, then checks:

1. the DS RRset's signature with the parent's keys,
2. that a DS digest matches one of the zone's DNSKEYs,
3. the DNSKEY RRset's signature with that key,

and finally the answer's signature with the last zone's keys. Queries set the CD bit so the resolver returns data even when its own validation fails, which lets wiredig show exactly which link breaks.

Queries use DNS message ID 0 and GET requests, as RFC 8484 recommends; `Accept: application/dns-message` keeps them simple CORS requests with no preflight.

## Hosting

`./scripts/build.sh` writes the whole site to `dist/`: three files plus `pkg/` with the wasm module and its JS glue. Copy that folder to any static host. The GitHub Actions workflow builds and tests on every push and pull request and uploads `dist/` as the `wiredig-site` artifact. On pushes to master it also publishes `dist/` to GitHub Pages at https://ericdahl.github.io/wiredig/; pull requests never deploy. The repository's Pages source must be set to **GitHub Actions** (Settings, then Pages).

If you serve it from a subpath (such as `/wiredig/` on GitHub Pages or a CloudFront distribution), it works as is, because every path in the page is relative. Make sure `.wasm` files are served as `application/wasm`.

## What's next

- **Denial of existence:** NXDOMAIN, NODATA and unsigned delegations are shown, but the NSEC/NSEC3 records that prove them are not checked yet, so those come out as "insecure" or "indeterminate" with a note.
- **CNAME chains across zones:** an answer signed by a zone outside the walked chain is listed but not checked.
- **Name server addresses:** the walk shows each zone's name servers but not their addresses (glue), since DoH answers come from the resolver.
- **Paste a packet:** `decode_hex` is exported from the wasm module but the page has no box for it yet.
- **Timing and comparison:** run the same query against several resolvers side by side.
