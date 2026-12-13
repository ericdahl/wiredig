// Loads the built wasm module in Node and runs a lookup against a local
// stand-in DoH server, to check the fetch path end to end.
// Usage: node tests/e2e/smoke.mjs   (after scripts/build.sh)
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const pkg = new URL("../../dist/pkg/", import.meta.url);
const wd = await import(new URL("wiredig.js", pkg));
wd.initSync({ module: readFileSync(new URL("wiredig_bg.wasm", pkg)) });

let seen;
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  seen = { path: url.pathname, accept: req.headers.accept };
  const q = Buffer.from(url.searchParams.get("dns"), "base64url");
  // Drop the OPT record (the last 11 bytes) and answer with one A record.
  const head = Buffer.from(q.subarray(0, q.length - 11));
  head[2] |= 0x80; // QR
  head[3] = 0x80; // RA, NOERROR
  head.writeUInt16BE(1, 6); // ANCOUNT
  head.writeUInt16BE(0, 10); // ARCOUNT
  const answer = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 1]);
  res.writeHead(200, { "content-type": "application/dns-message", "access-control-allow-origin": "*" });
  res.end(Buffer.concat([head, answer]));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const endpoint = `http://127.0.0.1:${server.address().port}/dns-query`;

try {
  const r = JSON.parse(await wd.lookup(endpoint, "example.com", "A", true));
  assert.equal(seen.path, "/dns-query");
  assert.equal(seen.accept, "application/dns-message");
  assert.match(r.exchange.url, /\?dns=AAABAAABAAAAAAABB2V4YW1wbGUDY29tAAABAAE/);
  const m = r.exchange.response.message;
  assert.equal(m.rcode, "NOERROR");
  assert.deepEqual(m.answer.map((a) => [a.name, a.type, a.data, a.ttl]), [["example.com.", "A", "192.0.2.1", 300]]);
  assert.ok(r.exchange.response.spans.some((s) => s.section === "Answer 1" && s.field === "RDATA"));

  const q = JSON.parse(wd.build_query("example.com", "AAAA", false));
  assert.equal(q.message.questions[0], "example.com. IN AAAA");
  assert.ok(JSON.parse(wd.endpoints()).length >= 2);

  await assert.rejects(wd.lookup("http://127.0.0.1:1/dns-query", "example.com", "A", false).then(JSON.parse).then((x) => {
    if (x.exchange.error) throw new Error(x.exchange.error);
  }));
  console.log("wasm smoke test passed");
} finally {
  server.close();
}
