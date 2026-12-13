import init, * as wd from "./pkg/wiredig.js";

const $ = (id) => document.getElementById(id);
const el = (tag, attrs = {}, ...children) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c == null) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
};

// Colours cycle by message section so the bytes and the fields line up.
function sectionClass(section) {
  if (section === "Header") return "sec-header";
  if (section.startsWith("Question")) return "sec-question";
  if (section.startsWith("Answer")) return "sec-answer";
  if (section.startsWith("Authority")) return "sec-authority";
  return "sec-additional";
}

let packetCounter = 0;

/** Renders a packet: hex dump on the left, decoded fields on the right. */
function renderPacket(packet, title) {
  const id = `p${packetCounter++}`;
  const bytes = packet.hex.match(/../g) || [];
  const owner = new Array(bytes.length).fill(-1);
  packet.spans.forEach((s, i) => {
    for (let b = s.start; b < s.start + s.len; b++) owner[b] = i;
  });

  const highlight = (spanIdx, on) => {
    document
      .querySelectorAll(`[data-pkt="${id}"][data-span="${spanIdx}"]`)
      .forEach((n) => n.classList.toggle("hl", on));
  };
  const hover = (e) => {
    const i = e.target.closest("[data-span]")?.dataset.span;
    if (i !== undefined) highlight(i, e.type === "mouseover");
  };

  const hex = el("div", { class: "hex", onmouseover: hover, onmouseout: hover });
  for (let row = 0; row < bytes.length; row += 16) {
    const line = el("div", { class: "hexrow" }, el("span", { class: "off" }, row.toString(16).padStart(4, "0")));
    for (let b = row; b < Math.min(row + 16, bytes.length); b++) {
      const s = packet.spans[owner[b]];
      const attrs = { class: `byte ${s ? sectionClass(s.section) : ""}`, "data-pkt": id };
      if (s) {
        attrs["data-span"] = owner[b];
        attrs.title = `${s.section} · ${s.field}: ${s.value}`;
      }
      line.append(el("span", attrs, bytes[b]));
    }
    hex.append(line);
  }

  const fields = el("table", { class: "fields", onmouseover: hover, onmouseout: hover },
    el("thead", {}, el("tr", {}, el("th", {}, "Bytes"), el("th", {}, "Section"), el("th", {}, "Field"), el("th", {}, "Value"))));
  const tbody = el("tbody");
  packet.spans.forEach((s, i) => {
    tbody.append(el("tr", { "data-pkt": id, "data-span": i, class: sectionClass(s.section) },
      el("td", { class: "mono dim" }, `${s.start}–${s.start + s.len - 1}`),
      el("td", {}, s.section),
      el("td", {}, s.field),
      el("td", { class: "mono value" }, s.value)));
  });
  fields.append(tbody);

  const m = packet.message;
  const summary = m
    ? `${m.rcode}, flags: ${m.flags || "none"}${m.edns ? `, EDNS udp=${m.edns.udp_size} do=${m.edns.dnssec_ok ? 1 : 0}` : ""}`
    : "";
  return el("div", { class: "packet" },
    el("div", { class: "packet-head" },
      el("strong", {}, title),
      el("span", { class: "dim" }, ` ${packet.size} bytes${summary ? " · " + summary : ""}`)),
    packet.error ? el("p", { class: "error" }, `Could not decode: ${packet.error}`) : null,
    el("div", { class: "packet-body" }, hex, el("div", { class: "fields-wrap" }, fields)));
}

function recordsTable(records) {
  if (!records.length) return el("p", { class: "dim" }, "No records.");
  const t = el("table", { class: "records" });
  for (const r of records) {
    t.append(el("tr", {},
      el("td", { class: "mono" }, r.name),
      el("td", { class: "mono dim" }, r.ttl),
      el("td", { class: "mono" }, r.type),
      el("td", { class: "mono value" }, r.data)));
  }
  return t;
}

function renderExchange(x) {
  const parts = [
    el("p", { class: "url mono" }, "GET ", el("span", { class: "dim" }, x.url),
      x.elapsed_ms != null ? el("span", { class: "dim" }, ` · ${x.elapsed_ms.toFixed(0)} ms`) : null),
    renderPacket(x.query, "Query"),
  ];
  if (x.response) parts.push(renderPacket(x.response, "Response"));
  if (x.error && !x.response) parts.push(el("p", { class: "error" }, x.error));
  return parts;
}

function renderLookup(r) {
  const x = r.exchange;
  const m = x.response?.message;
  const answer = m
    ? el("div", { class: "panel" },
        el("h2", {}, `${r.qname} ${r.qtype}: ${m.rcode}`),
        el("h3", {}, "Answer"), recordsTable(m.answer),
        m.authority.length ? [el("h3", {}, "Authority"), recordsTable(m.authority)] : null,
        m.additional.length ? [el("h3", {}, "Additional"), recordsTable(m.additional)] : null)
    : null;
  return [answer, el("div", { class: "panel" }, el("h2", {}, "On the wire"), ...renderExchange(x))];
}

const badge = (s) => el("span", { class: `badge ${s}` }, s);

function renderChecks(checks) {
  if (!checks.length) return null;
  return el("ul", { class: "checks" }, checks.map((c) =>
    el("li", { class: c.ok === true ? "ok" : c.ok === false ? "bad" : "note" }, c.text)));
}

function renderExchanges(list) {
  if (!list.length) return null;
  return el("details", { class: "exchanges" },
    el("summary", {}, `${list.length} ${list.length === 1 ? "query" : "queries"} on the wire`),
    list.map((x) => el("div", { class: "exchange" }, el("h4", {}, x.purpose), ...renderExchange(x))));
}

function renderTrace(r) {
  const steps = r.zones.map((z, i) => el("li", { class: "zone" },
    el("div", { class: "zone-head" },
      el("span", { class: "step" }, i + 1),
      el("h3", { class: "mono" }, z.zone),
      badge(z.security)),
    z.nameservers.length ? el("p", {}, el("span", { class: "dim" }, "Name servers: "), el("span", { class: "mono" }, z.nameservers.join(", "))) : null,
    z.ds.length ? el("p", {}, el("span", { class: "dim" }, i === 0 ? "Trust anchors: " : "DS at parent: "), el("span", { class: "mono" }, z.ds.join("; "))) : null,
    z.keys.length ? el("p", {}, el("span", { class: "dim" }, "Keys: "), el("span", { class: "mono" }, z.keys.join("; "))) : null,
    renderChecks(z.checks),
    renderExchanges(z.exchanges)));
  const a = r.answer;
  steps.push(el("li", { class: "zone answer" },
    el("div", { class: "zone-head" },
      el("span", { class: "step" }, "✓"),
      el("h3", { class: "mono" }, `${r.qname} ${r.qtype}`),
      el("span", { class: "dim" }, a.rcode),
      badge(a.security)),
    recordsTable(a.records),
    renderChecks(a.checks),
    renderExchanges(a.exchanges)));
  return el("div", { class: "panel" },
    el("h2", {}, `Delegation walk and chain of trust for ${r.qname}`),
    el("ol", { class: "walk" }, steps));
}

// ---- form handling ----

function currentEndpoint() {
  const v = $("endpoint").value;
  return v === "custom" ? $("custom").value.trim() : v;
}

function saveToHash(mode) {
  const p = new URLSearchParams({ name: $("name").value, type: $("qtype").value, mode });
  const ep = $("endpoint").value;
  if (ep !== $("endpoint").options[0].value) p.set("doh", currentEndpoint());
  history.replaceState(null, "", `#${p}`);
}

function updatePreview() {
  const body = $("preview-body");
  body.replaceChildren();
  try {
    const packet = JSON.parse(wd.build_query($("name").value, $("qtype").value, $("dnssec").checked));
    body.append(renderPacket(packet, "Query"));
  } catch (e) {
    body.append(el("p", { class: "error" }, String(e)));
  }
}

async function run(mode) {
  const status = $("status");
  const results = $("results");
  const endpoint = currentEndpoint();
  if (!endpoint) {
    status.textContent = "Enter a DoH URL first.";
    return;
  }
  saveToHash(mode);
  results.replaceChildren();
  status.textContent = mode === "trace" ? "Walking down from the root…" : "Sending the query…";
  document.querySelectorAll("button").forEach((b) => (b.disabled = true));
  try {
    if (mode === "trace") {
      const r = JSON.parse(await wd.trace(endpoint, $("name").value, $("qtype").value));
      results.append(renderTrace(r));
    } else {
      const r = JSON.parse(await wd.lookup(endpoint, $("name").value, $("qtype").value, $("dnssec").checked));
      results.append(...renderLookup(r).filter(Boolean));
    }
    status.textContent = "";
  } catch (e) {
    status.textContent = `Error: ${e}`;
  } finally {
    document.querySelectorAll("button").forEach((b) => (b.disabled = false));
  }
}

async function main() {
  await init();
  $("version").textContent = `wiredig ${wd.version()}`;
  const sel = $("endpoint");
  for (const [label, url] of JSON.parse(wd.endpoints())) {
    sel.append(el("option", { value: url }, `${label} (${new URL(url).host})`));
  }
  sel.append(el("option", { value: "custom" }, "Custom…"));

  const p = new URLSearchParams(location.hash.slice(1));
  if (p.get("name")) $("name").value = p.get("name");
  if (p.get("type")) $("qtype").value = p.get("type").toUpperCase();
  if (p.get("doh")) {
    const known = [...sel.options].find((o) => o.value === p.get("doh"));
    if (known) sel.value = known.value;
    else { sel.value = "custom"; $("custom").value = p.get("doh"); }
  }
  const toggleCustom = () => $("custom-wrap").classList.toggle("hidden", sel.value !== "custom");
  sel.addEventListener("change", toggleCustom);
  toggleCustom();

  for (const id of ["name", "qtype", "dnssec"]) $(id).addEventListener("input", updatePreview);
  $("query-form").addEventListener("submit", (e) => { e.preventDefault(); run("lookup"); });
  $("trace-btn").addEventListener("click", () => run("trace"));
  updatePreview();
  if (p.get("name")) run(p.get("mode") === "trace" ? "trace" : "lookup");
}

main().catch((e) => {
  $("status").textContent = `Could not start: ${e}`;
});
