# wiredig

A DNS resolver written in Rust and compiled to WebAssembly, running entirely in the browser.

wiredig builds raw DNS query packets in the browser, sends them over DNS-over-HTTPS (for example to Cloudflare or Google), and shows what comes back, live:

- **Wire bytes:** the raw query and response packets, decoded field by field.
- **Delegation walk:** the path from the root through each zone's name servers to the answer.
- **DNSSEC chain of trust:** each DS, DNSKEY and RRSIG link from the root down to the record.

It ships as a static site with no backend, so it can be deployed to GitHub Pages or any static host.

## Status

Early days. No code yet.
