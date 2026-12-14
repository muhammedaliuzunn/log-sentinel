// log-sentinel console. Plain DOM + inline SVG; all data is written with textContent.
"use strict";

const REFRESH_MS = 30_000;
const SVG = "http://www.w3.org/2000/svg";
const token = new URLSearchParams(location.hash.slice(1)).get("token");
const state = { report: null, selected: null, lastOk: 0 };

// ---------- helpers ----------
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined) el.append(kid);
  return el;
}
function s(tag, attrs = {}) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "text") el.textContent = v; else el.setAttribute(k, v);
  }
  return el;
}
const fmt = (n) => Number(n).toLocaleString("en-US");
const fmtTime = (iso) => iso ? iso.replace("T", " ").slice(0, 16) : "–";
const PRI = { 1: "▲ P1", 2: "◆ P2", 3: "· P3" };
const STATE_TEXT = { high: "▲ Above range", low: "Below range", normal: "In range" };

// ---------- data ----------
async function load() {
  const link = document.getElementById("link-state");
  try {
    const url = "/api/report" + (token ? "?token=" + encodeURIComponent(token) : "");
    const res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error(res.status === 401 ? "token required" : "HTTP " + res.status);
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    state.report = data;
    state.lastOk = Date.now();
    link.dataset.state = "ok";
    link.textContent = "Live";
    render();
  } catch (err) {
    link.dataset.state = state.report ? "stale" : "down";
    link.textContent = state.report ? "Stale: " + err.message : "Down: " + err.message;
  }
}

// ---------- render ----------
function render() {
  const r = state.report;
  if (r.empty) {
    document.getElementById("exc-list").replaceChildren(h("li", { class: "exc-none", text: "No log data loaded." }));
    return;
  }
  document.getElementById("data-end").textContent = fmtTime(r.data_end);
  document.getElementById("baseline").textContent = r.baseline_days + " days";
  document.getElementById("refreshed").textContent = new Date().toLocaleTimeString("en-GB");
  renderExceptions(r);
  renderMetrics(r);
  renderTrend(r);
  renderThreats(r);
  renderBreakdowns(r);
  renderDetail();
  document.getElementById("foot").textContent =
    `${fmt(r.totals.auth_events)} auth events · ${fmt(r.totals.http_requests)} HTTP requests · ` +
    `${fmt(r.totals.ids_alerts)} threat-hunter records · geo: ${r.geo_source} · report built ${fmtTime(r.generated_at)}`;
}

function renderExceptions(r) {
  const list = document.getElementById("exc-list");
  document.getElementById("exc-count").textContent = r.exceptions.length
    ? `${r.exceptions.filter(e => e.priority === 1).length} P1 · ${r.exceptions.filter(e => e.priority === 2).length} P2`
    : "none";
  if (!r.exceptions.length) {
    list.replaceChildren(h("li", { class: "exc-none", text: "No exceptions. All values are inside their reference range." }));
    return;
  }
  list.replaceChildren(...r.exceptions.map(e => h("li", { class: "exc", "data-p": e.priority },
    h("span", { class: "pri", "data-p": e.priority, text: PRI[e.priority] }),
    h("div", {},
      h("div", {}, h("span", { class: "exc-title", text: e.title }), h("span", { class: "exc-subject", text: e.subject })),
      h("div", { class: "exc-detail", text: e.detail })),
    h("button", { type: "button", text: "Inspect", "aria-label": `Inspect ${e.title} ${e.subject}`,
                  onclick: () => select(e.ref, true) }),
  )));
}

function meter(m) {
  // HTML meter: track, reference band, current-value tick. Out of range = triangle marker + label.
  const max = Math.max(m.range[1], m.value, 1) * 1.15;
  const pct = v => (v / max * 100).toFixed(2) + "%";
  const band = h("span", { class: "m-band" });
  band.style.left = pct(m.range[0]);
  band.style.width = `max(2px, ${(m.range[1] - m.range[0]) / max * 100}%)`;
  const out = m.status === "high";
  const tick = h("span", { class: out ? "m-tick m-out" : "m-tick" });
  tick.style.left = pct(m.value);
  const lo = h("span", { class: "m-lab", text: fmt(m.range[0]) });
  lo.style.left = pct(m.range[0]);
  const hi = h("span", { class: "m-lab m-lab-end", text: fmt(m.range[1]) });
  hi.style.left = pct(m.range[1]);
  const close = (m.range[1] - m.range[0]) / max < 0.12;  // labels would overlap: show one "lo–hi" label
  if (close) hi.textContent = `${fmt(m.range[0])}–${fmt(m.range[1])}`;
  return h("div", { class: "meter", role: "img",
                    "aria-label": `${m.label}: ${m.value}, expected ${m.range[0]} to ${m.range[1]}` },
    h("span", { class: "m-track" }, band, tick), close ? null : lo, hi);
}

function spark(m) {
  const W = 110, H = 30, max = Math.max(...m.history, 1), n = m.history.length, bw = W / n;
  const svg = s("svg", { class: "spark", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
  m.history.forEach((v, i) => {
    const bh = Math.max(1, (v / max) * (H - 2));
    svg.append(s("rect", { class: i === n - 1 ? "now" : "", x: i * bw + 1, y: H - bh, width: bw - 2, height: bh }));
  });
  return svg;
}

function renderMetrics(r) {
  const box = document.getElementById("metrics");
  box.replaceChildren(...r.metrics.map(m => h("div", {
      class: "metric" + (state.selected === "metric:" + m.key ? " is-selected" : ""),
      role: "listitem", id: "metric-" + m.key, tabindex: "-1" },
    h("div", { class: "metric-name" }, h("span", { text: m.label }), h("span", { class: "metric-source", text: m.source })),
    h("div", { class: "metric-value", text: fmt(m.value) }, h("span", { class: "metric-unit", text: m.unit })),
    h("div", { class: "meter-cell" }, meter(m)),
    h("div", { class: "spark-cell", title: `daily values, last ${m.history.length} days` }, spark(m)),
    h("div", { class: "metric-state", "data-s": m.status, text: STATE_TEXT[m.status] }),
  )));
}

const SERIES_COLORS = { ssh: "var(--series-ssh)", web: "var(--series-web)", ids: "var(--series-ids)" };

function renderTrend(r) {
  const t = r.trend, box = document.getElementById("trend");
  const W = Math.max(320, box.clientWidth), H = 180, PAD = { l: 40, r: 8, t: 8, b: 22 };
  const n = t.series[0].values.length;
  const max = Math.max(1, ...t.series.flatMap(x => x.values));
  const x = i => PAD.l + (i / Math.max(1, n - 1)) * (W - PAD.l - PAD.r);
  const y = v => PAD.t + (1 - v / max) * (H - PAD.t - PAD.b);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img",
                         "aria-label": "Hourly hostile events per source" });
  for (const f of [0, 0.5, 1]) {
    svg.append(s("line", { class: "grid", x1: PAD.l, x2: W - PAD.r, y1: y(max * f), y2: y(max * f) }));
    svg.append(s("text", { class: "axis", x: PAD.l - 6, y: y(max * f) + 4, "text-anchor": "end", text: fmt(Math.round(max * f)) }));
  }
  const start = new Date(t.start);
  for (let i = 0; i < n; i += 24) {
    const d = new Date(start.getTime() + i * 3600_000);
    svg.append(s("line", { class: "grid", x1: x(i), x2: x(i), y1: PAD.t, y2: H - PAD.b }));
    svg.append(s("text", { class: "axis", x: x(i) + 3, y: H - 6, text: d.toISOString().slice(5, 10) }));
  }
  for (const ser of t.series) {
    const d = ser.values.map((v, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(v).toFixed(1)).join("");
    const p = s("path", { d });
    p.style.stroke = SERIES_COLORS[ser.key];
    svg.append(p);
  }
  box.replaceChildren(svg);
  document.getElementById("trend-legend").replaceChildren(...t.series.map(ser => {
    const li = h("li", { text: ser.label });
    li.style.setProperty("--c", SERIES_COLORS[ser.key]);
    return li;
  }));
}

function renderThreats(r) {
  const body = document.getElementById("threat-rows");
  body.replaceChildren(...r.threats.map(t => {
    const ref = "ip:" + t.ip;
    const bar = h("span");
    bar.style.width = t.score + "%";
    return h("tr", {
        tabindex: "0", "aria-selected": state.selected === ref ? "true" : "false",
        onclick: () => select(ref), onkeydown: e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(ref, true); } } },
      h("td", {}, h("span", { class: "pri", "data-p": t.priority, text: PRI[t.priority] })),
      h("td", { class: "mono", text: t.ip }),
      h("td", { text: t.country }),
      h("td", {}, ["SSH", "Web", "IDS"].map(src => h("span", { class: "chip" + (t.sources.includes(src) ? "" : " off"), text: src }))),
      h("td", { class: "num" }, h("span", { class: "score" }, h("span", { text: t.score }), h("span", { class: "score-bar" }, bar))),
      h("td", { class: "mono", text: fmtTime(t.last_seen) }),
    );
  }));
}

function bars(id, items) {
  const max = Math.max(1, ...items.map(i => i.value));
  document.getElementById(id).replaceChildren(...items.map(i => {
    const fill = h("span", { class: "bar-fill" });
    fill.style.width = (i.value / max * 100) + "%";
    return h("li", {}, h("span", { class: "bar-label" }, fill, h("span", { class: "bar-text", text: i.label })),
                       h("span", { class: "bar-value", text: fmt(i.value) }));
  }));
  if (!items.length) document.getElementById(id).replaceChildren(h("li", { class: "muted", text: "No data" }));
}

function renderBreakdowns(r) {
  bars("bd-ids", r.breakdowns.ids_types);
  bars("bd-ssh", r.breakdowns.ssh_users);
  bars("bd-web", r.breakdowns.web_categories);
  bars("bd-geo", r.breakdowns.countries);
}

// ---------- selection & detail ----------
function select(ref, moveFocus = false) {
  state.selected = ref;
  render();
  if (ref.startsWith("metric:")) {
    const row = document.getElementById("metric-" + ref.slice(7));
    if (row) { row.scrollIntoView({ block: "center" }); if (moveFocus) row.focus(); }
  } else if (moveFocus) {
    document.getElementById("detail-title").focus();
  }
}

function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.flatMap(([k, v]) => [h("dt", { text: k }), h("dd", { text: v })]));
}

function renderDetail() {
  const body = document.getElementById("detail-body");
  const title = document.getElementById("detail-title");
  const r = state.report, ref = state.selected;
  if (!ref) return;

  if (ref.startsWith("metric:")) {
    const m = r.metrics.find(x => x.key === ref.slice(7));
    if (!m) return;
    title.textContent = "Detail · " + m.label;
    body.replaceChildren(
      h("div", { class: "detail-head" }, h("span", { class: "detail-ip", text: fmt(m.value) }), h("span", { class: "muted", text: m.unit })),
      h("div", { class: "metric-state", "data-s": m.status, text: STATE_TEXT[m.status] }),
      meter(m),
      kv([["Source", m.source], ["Reference range", `${fmt(m.range[0])} – ${fmt(m.range[1])}`],
          ["Daily history", m.history.map(fmt).join(" · ")]]),
    );
    return;
  }

  const ip = ref.slice(3);
  const t = r.threats.find(x => x.ip === ip);
  const exc = r.exceptions.find(e => e.ref === ref);
  title.textContent = "Detail · " + ip;
  if (!t) {
    body.replaceChildren(h("p", { class: "muted", text: exc ? exc.detail : "No events for this source in the current data." }));
    return;
  }
  const sections = [
    h("div", { class: "detail-head" },
      h("span", { class: "pri", "data-p": t.priority, text: PRI[t.priority] }),
      h("span", { class: "detail-ip", text: t.ip }),
      h("span", { class: "muted", text: t.country })),
  ];
  if (exc) sections.push(h("div", { class: "detail-note", "data-p": exc.priority }, h("strong", { text: exc.title + ". " }), exc.detail));
  sections.push(kv([
    ["Threat score", `${t.score} / 100`],
    ["Seen in", t.sources.join(", ") + (t.multi_source ? " (multi-source)" : "")],
    ["Blocked by IPS", t.blocked ? "Yes" : "No"],
    ["First seen", fmtTime(t.first_seen)],
    ["Last seen", fmtTime(t.last_seen)],
    ["SSH failed logins", fmt(t.counts.ssh_failed)],
    ["Web attack requests", fmt(t.counts.web_attacks)],
    ["IDS alerts", fmt(t.counts.ids_alerts)],
  ]));
  const groups = [["IDS alert types", t.ids_types], ["Usernames tried", t.ssh_users], ["Web attack categories", t.web_categories]];
  for (const [label, obj] of groups) {
    const items = Object.entries(obj).map(([k, v]) => ({ label: k.replace(/_/g, " "), value: v }));
    if (!items.length) continue;
    const ol = h("ol", { class: "bars", id: "d-" + label.replace(/\W/g, "") });
    sections.push(h("div", {}, h("h3", { text: label }), ol));
    queueMicrotask(() => bars(ol.id, items));
  }
  sections.push(h("p", { class: "muted", text: "Why: " + t.reasons }));
  body.replaceChildren(...sections);
}

// ---------- start ----------
load();
setInterval(load, REFRESH_MS);
let resizeTimer;
addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => state.report && !state.report.empty && renderTrend(state.report), 150); });
setInterval(() => {
  if (state.lastOk && Date.now() - state.lastOk > REFRESH_MS * 3) {
    const link = document.getElementById("link-state");
    link.dataset.state = "stale";
  }
}, 5_000);
