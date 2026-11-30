// PQC Notary — the "Inside the algorithm" view: ML-DSA lab, SLH-DSA lab and PDF anatomy.
// Every number and shape drawn here comes from the API response of the run just made.
// Plain script; shared helpers are in common.js. Labs have their own busy state, so they
// never block the demo story (and the story never blocks them).
"use strict";

const MLDSA_PARTS = { c_tilde: "c̃ (commitment hash)", z: "z (response)", h: "h (hint)" };
const GATE_REJECT = { z: "z too large", r0: "r0 too large", ct0: "c·t0 too large", hint: "too many hints" };
const ANATOMY_ROLES = ["original", "signed", "tampered", "forged", "shadowed"];

const lab = {
  layers: new Map(), // SLH-DSA algorithm -> number of hypertree layers d, served by /api/algorithms
  slhRuns: new Map(), // algorithm -> last liboqs run this session (for the s-vs-f comparison)
  treeObserver: null, // ResizeObserver of the tree on screen, replaced on every redraw
  mapKeys: new WeakMap(), // container -> key of the byte map it currently shows
  runTokens: new WeakMap(), // panel -> number of its latest request (latest request wins)
};

// ------------------------------------------------------------------ busy + errors

// Buttons are disabled while a request is in flight; inputs and selects stay usable, and a new
// request simply supersedes the one in flight. `data-empty` locks a panel with nothing to show.
function setLabBusy(panel, busy) {
  panel.setAttribute("aria-busy", String(busy));
  const empty = panel.dataset.empty === "true";
  for (const b of $$(".lab-bar button", panel)) b.disabled = busy || empty;
  for (const c of $$(".lab-bar select, .lab-bar input", panel)) c.disabled = empty;
}

// Run one lab request. `fn(current)` must check `current()` before rendering: only the latest
// request of a panel may render, show an error or end the busy state, so a slow, stale response
// never overwrites a newer one. Focus returns to the control that started the run (a disabled
// button loses it).
async function labRun(panel, fn) {
  const token = (lab.runTokens.get(panel) || 0) + 1;
  lab.runTokens.set(panel, token);
  const current = () => lab.runTokens.get(panel) === token;
  const trigger = panel.contains(document.activeElement) ? document.activeElement : null;
  const error = $(":scope > .error", panel);
  error.textContent = "";
  setLabBusy(panel, true);
  try {
    await fn(current);
  } catch (err) {
    if (current()) error.textContent = err.message;
  } finally {
    if (current()) {
      setLabBusy(panel, false);
      const lost = !document.activeElement || document.activeElement === document.body;
      if (trigger && lost && trigger.isConnected && !trigger.disabled) trigger.focus();
    }
  }
}

// One short, polite summary per lab for screen readers (the result area itself is not live).
function announce(panel, text) {
  $(":scope > .lab-status", panel).textContent = text;
}

// ------------------------------------------------------------------ tabs (roving tabindex)

function selectLabTab(tab, focus = false) {
  for (const t of $$(".lab-tabs [role=tab]")) {
    const on = t === tab;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
    $(`#${t.getAttribute("aria-controls")}`).hidden = !on;
  }
  if (focus) tab.focus();
  if (tab.id === "tab-anatomy") refreshAnatomyDocs();
}

function onLabTabKey(e) {
  const tabs = $$(".lab-tabs [role=tab]");
  const i = tabs.indexOf(e.currentTarget);
  const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
  if (next === undefined) return;
  e.preventDefault();
  selectLabTab(tabs[(next + tabs.length) % tabs.length], true);
}

// ------------------------------------------------------------------ shared pieces

function stat(key, value, note, cls = "") {
  return el("div", { class: `stat ${cls}`.trim() },
    el("span", { class: "stat-k", text: key }),
    el("span", { class: "stat-v", text: value }),
    note ? el("span", { class: "stat-n", text: note }) : "");
}

function legend(parts) {
  const list = el("ul", { class: "bar-legend" });
  for (const p of parts) {
    list.append(el("li", { class: p.cls || "" },
      el("span", { class: "swatch", "aria-hidden": "true" }),
      el("span", { class: "lg-label", text: p.label }),
      el("span", { class: "lg-size", text: fmtBytes(p.end - p.start) })));
  }
  return list;
}

function figure(caption, ...content) {
  return el("figure", { class: "lab-figure" }, el("figcaption", { text: caption }), ...content);
}

// ------------------------------------------------------------------ ML-DSA lab

async function runMldsa() {
  const panel = $("#panel-mldsa");
  await labRun(panel, async (current) => {
    const res = await api("POST", "/api/lab/mldsa", {
      algorithm: $("#mldsa-alg").value,
      message: $("#mldsa-msg").value,
    });
    if (!current()) return;
    renderMldsa(res);
    const n = res.attempt_count;
    announce(panel, `${res.algorithm}: accepted after ${n} attempt${n === 1 ? "" : "s"}; ` +
      `liboqs ${res.liboqs_verified ? "verifies" : "rejects"} the ${fmtBytes(res.signature_bytes)} signature.`);
  });
}

function gateCell(gate, state) {
  const icon = { pass: "✓", fail: "✗", skip: "–" }[state];
  const word = { pass: "pass", fail: "fail", skip: "not checked" }[state];
  return el("td", { class: `gate ${state}`, "data-gate": gate.name },
    el("span", { class: "gate-name", text: gate.label }),
    el("span", { class: "light", "aria-hidden": "true", text: icon }),
    el("span", { class: "gate-num" },
      el("span", { class: "gate-value", text: fmtInt(gate.value) }),
      el("span", { class: "gate-bound", text: ` / ${fmtInt(gate.bound)}` })),
    el("span", { class: "gate-state", text: word }));
}

function renderMldsa(res) {
  const box = $("#mldsa-result");
  box.textContent = "";
  const p = res.params;
  const expected = res.expected_iterations;

  const summary = el("div", { class: "lab-summary" },
    stat("Attempts", fmtInt(res.attempt_count), `expected (FIPS 204): ${expected}`, "count"),
    stat("Signature", fmtBytes(res.signature_bytes), `${res.algorithm} · message ${fmtBytes(res.message_bytes)}`),
    stat("liboqs check", res.liboqs_verified ? "✓ verifies" : "✗ rejects",
      "an independent implementation verifies the reference signature", res.liboqs_verified ? "ok" : "bad"),
    stat("Hedged signing", res.hedged.differ ? "✓ differ" : "✗ identical",
      res.hedged.differ
        ? `two liboqs signatures of the same message differ (${fmtBytes(res.hedged.signature_bytes)} each)`
        : "two liboqs signatures of the same message are identical",
      res.hedged.differ ? "ok" : "bad"));
  summary.querySelector(".count .stat-v").id = "mldsa-count";

  const parts = res.layout.map((l) => ({ ...l, label: MLDSA_PARTS[l.part] || l.part, cls: `p-${l.part}` }));
  const bar = figure("Signature bytes: c̃ | z | h", byteBar(parts, { caption: "ML-DSA signature layout" }), legend(parts));

  const params = el("p", { class: "lab-params" },
    `${res.algorithm}: γ1 = ${fmtInt(p.gamma1)} · γ2 = ${fmtInt(p.gamma2)} · β = ${p.beta} · ω = ${p.omega} · τ = ${p.tau} · (k, l) = (${p.k}, ${p.l})`);

  const labels = res.attempts[0].gates.map((g) => g.label);
  const head = el("tr", {}, el("th", { scope: "col", text: "Attempt" }),
    ...labels.map((l) => el("th", { scope: "col", text: l })), el("th", { scope: "col", text: "Outcome" }));
  const body = el("tbody");
  for (const a of res.attempts) {
    const failAt = a.gates.findIndex((g) => g.name === a.failed_gate);
    const accepted = a.failed_gate === null;
    const row = el("tr", { class: `attempt ${accepted ? "accepted" : "rejected"}`, "data-index": String(a.index) });
    row.style.setProperty("--i", String(Math.min(a.index - 1, 12)));
    row.append(el("th", { scope: "row", class: "att-index", text: `#${a.index}` }));
    a.gates.forEach((g, i) => {
      const state = failAt >= 0 && i > failAt ? "skip" : g.ok ? "pass" : "fail";
      row.append(gateCell(g, state));
    });
    const failed = a.gates.find((g) => g.name === a.failed_gate);
    row.append(el("td", { class: "outcome" }, accepted
      ? el("span", { class: "verdict-chip ok", text: "✓ Accepted" })
      : el("span", { class: "verdict-chip bad", title: failed ? failed.label : "",
        text: `✗ Rejected: ${GATE_REJECT[a.failed_gate] || a.failed_gate}` })));
    body.append(row);
  }
  const table = el("table", { class: "attempts", "aria-label": `Signing attempts of ${res.algorithm}` },
    el("thead", {}, head), body);
  const note = el("p", { class: "lab-note",
    text: "“Not checked”: the signer restarts at the first failing check; the later values are computed here only to show them." });

  // The table scrolls when there are many attempts: the scroll box takes focus so keys can scroll it.
  const scroll = el("div", { class: "table-scroll", tabindex: "0", role: "region", "aria-label": `Signing attempts of ${res.algorithm}` }, table);
  box.append(summary, el("div", { class: "lab-cols" }, bar, params), scroll, note);
}

// ------------------------------------------------------------------ SLH-DSA lab

function fillFlipOptions(layers) {
  const select = $("#slhdsa-flip");
  const d = layers || lab.layers.get($("#slhdsa-alg").value) || 0;
  const keep = select.value;
  select.textContent = "";
  select.append(el("option", { value: "", text: "No fault" }), el("option", { value: "fors", text: "Flip one bit in FORS" }));
  for (let i = 0; i < d; i++) select.append(el("option", { value: `layer:${i}`, text: `Flip one bit in layer ${i}` }));
  select.value = $$("option", select).some((o) => o.value === keep) ? keep : "";
}

async function runSlhdsa() {
  const panel = $("#panel-slhdsa");
  await labRun(panel, async (current) => {
    const flip = $("#slhdsa-flip").value || null;
    const res = await api("POST", "/api/lab/slhdsa", {
      algorithm: $("#slhdsa-alg").value,
      message: $("#slhdsa-msg").value,
      flip,
    });
    lab.slhRuns.set(res.algorithm, res); // a real measurement even if a newer run supersedes it
    if (!current()) return;
    if ($("#slhdsa-alg").value === res.algorithm) fillFlipOptions(res.params.d);
    renderSlhdsa(res);
    const faulty = [
      ...(res.fors_ok ? [] : ["FORS"]),
      ...res.layers.filter((l) => !l.ok).map((l) => `layer ${l.index}`),
    ];
    const where = faulty.length ? `, fault located in ${faulty.join(", ")}` : "";
    announce(panel, `${res.algorithm}: ${res.valid ? "valid" : "invalid"} signature${where}; ` +
      `signed in ${fmtMs(res.sign_ms)}.`);
  });
}

function partLabel(part) {
  if (part === "R") return "R (randomizer)";
  if (part === "fors") return "FORS signature";
  const m = /^layer(\d+)$/.exec(part);
  return m ? `Layer ${m[1]} (WOTS+ and auth path)` : part;
}

function slhPartClass(part, res) {
  if (part === "R") return "p-r";
  if (part === "fors") return res.fors_ok ? "p-fors" : "p-fault";
  const m = /^layer(\d+)$/.exec(part);
  if (!m) return "";
  const layer = res.layers[Number(m[1])];
  if (layer && !layer.ok) return "p-fault";
  return Number(m[1]) % 2 ? "p-layer-b" : "p-layer-a";
}

// Geometry of the hypertree drawing, in SVG user units.
// Hypertree drawing: 1 unit = 1 CSS pixel. Wide layout: one text line per row, labels right of the
// glyphs, scaled down a little in a narrower box. Below WIDE_MIN the container cannot hold a row on
// one line, so labels stack on the left and the glyphs move to a column on the right.
const WIDE_MIN = 736;
const LINE_H = 18;

function hypertreeLayout(avail) {
  if (avail >= WIDE_MIN) {
    return { W: 940, gx0: 100, gx1: 440, treeX: 462, leafX: 722, endX: 932, stacked: false };
  }
  const gw = Math.min(110, Math.round(avail * 0.32));
  return { W: avail, gx0: avail - 8 - gw, gx1: avail - 8, stacked: true };
}

const SUPERSCRIPT = "⁰¹²³⁴⁵⁶⁷⁸⁹";
const pow2 = (e) => `2${String(e).replace(/\d/g, (c) => SUPERSCRIPT[c])}`;

function nodeX(leaf, level, hp, L) {
  const width = L.gx1 - L.gx0;
  const span = 2 ** (hp - level);
  return L.gx0 + ((Math.floor(leaf / 2 ** level) + 0.5) * width) / span;
}

function treeGlyph(g, layer, hp, top, height, pathPts, L) {
  const base = top + height;
  const levelY = (lvl) => base - (lvl * height) / hp;
  if (hp <= 4) {
    for (let lvl = 0; lvl < hp; lvl++) {
      for (let i = 0; i < 2 ** (hp - lvl); i++) {
        const x = nodeX(i * 2 ** lvl, lvl, hp, L);
        const px = nodeX(i * 2 ** lvl, lvl + 1, hp, L);
        g.append(svgEl("line", { class: "edge", x1: x, y1: levelY(lvl), x2: px, y2: levelY(lvl + 1) }));
      }
    }
    for (let i = 0; i < 2 ** hp; i++) g.append(svgEl("circle", { class: "leaf", cx: nodeX(i, 0, hp, L), cy: base, r: 2 }));
  } else {
    const mid = (L.gx0 + L.gx1) / 2;
    g.append(svgEl("polygon", { class: "tri", points: `${mid},${top} ${L.gx0},${base} ${L.gx1},${base}` }));
  }
  for (let lvl = 0; lvl <= hp; lvl++) pathPts.push([nodeX(layer.leaf, lvl, hp, L), levelY(lvl)]);
}

// Texts of one row: a label, value parts and an optional fault flag. Wide: one line, parts in
// columns ("tree"/"leaf"), flag at the right edge. Stacked: one line each under the label, short
// flag beside it. A part's text may be an array: joined by spaces when wide, one line each when stacked.
function rowTexts(L, top, rowH, { label, parts, fault }) {
  const out = [];
  if (!L.stacked) {
    const y = top + rowH / 2 + 4;
    out.push(svgEl("text", { x: 8, y, class: "row-label", text: label }));
    for (const part of parts) {
      const text = [].concat(part.text).join(" ");
      out.push(svgEl("text", { x: part.col === "leaf" ? L.leafX : L.treeX, y, class: part.cls || "row-mono", text }));
    }
    if (fault) out.push(svgEl("text", { x: L.endX, y, class: "fault-label", "text-anchor": "end", text: "✗ fault located here" }));
    return out;
  }
  const lines = [{ text: label, cls: "row-label" }];
  for (const part of parts) {
    for (const text of [].concat(part.text)) lines.push({ text, cls: part.cls || "row-mono" });
  }
  lines.forEach((line, i) => {
    const y = top + rowH / 2 + (i - (lines.length - 1) / 2) * LINE_H + 4;
    out.push(svgEl("text", { x: 8, y, class: line.cls, text: line.text }));
    if (i === 0 && fault) out.push(svgEl("text", { x: 84, y, class: "fault-label", text: "✗ fault" }));
  });
  return out;
}

function renderHypertree(res, avail) {
  const { d, hp, k, a } = res.params;
  const L = hypertreeLayout(avail);
  const compact = d > 12;
  const rowH = L.stacked ? 3 * LINE_H + 6 : compact ? 24 : 56;
  const pad = compact ? 4 : 8;
  const rootH = L.stacked ? 3 * LINE_H + 10 : 40;
  const forsH = L.stacked ? 3 * LINE_H + 24 : 56;
  const msgH = L.stacked ? 3 * LINE_H + 10 : 34;
  const H = rootH + d * rowH + forsH + msgH;
  const glyphMid = (L.gx0 + L.gx1) / 2;
  const svg = svgEl("svg", {
    class: `hypertree${compact ? " compact" : ""}${L.stacked ? " stacked" : ""}`, viewBox: `0 0 ${L.W} ${H}`,
    width: L.W, height: H, "aria-hidden": "true", focusable: "false",
  });
  svg.style.setProperty("--d", String(d));
  const pts = [];
  const overlay = []; // drawn above the path

  // message and FORS at the bottom
  const msgTop = H - msgH;
  const msgY = msgTop + msgH / 2;
  const mg = svgEl("g", { class: "msg" });
  mg.append(...rowTexts(L, msgTop, msgH, { label: "Message", parts: [
    { col: "tree", text: `tree ${groupDigits(res.idx_tree)}` }, { col: "leaf", text: `leaf ${res.idx_leaf}` }] }));
  svg.append(mg);
  overlay.push(svgEl("circle", { cx: glyphMid, cy: msgY, r: 5, class: "msg-dot" }));
  pts.push([glyphMid, msgY]);

  const forsTop = H - msgH - forsH + 10;
  const forsBase = H - msgH - 8;
  const fg = svgEl("g", { class: `fors${res.fors_ok ? "" : " fault"}`, "data-part": "fors" });
  if (!res.fors_ok) fg.append(svgEl("rect", { class: "fault-band", x: 0, y: forsTop - 8, width: L.W, height: forsH - 2 }));
  const w = (L.gx1 - L.gx0) / k;
  for (let i = 0; i < k; i++) {
    const x0 = L.gx0 + i * w + 0.6;
    const x1 = L.gx0 + (i + 1) * w - 0.6;
    fg.append(svgEl("polygon", { class: "tri", points: `${(x0 + x1) / 2},${forsTop} ${x0},${forsBase} ${x1},${forsBase}` }));
  }
  fg.append(...rowTexts(L, forsTop - 8, forsH - 2, { label: "FORS", fault: !res.fors_ok,
    parts: [{ col: "tree", text: `${k} trees × ${pow2(a)} leaves` }] }));
  svg.append(fg);
  pts.push([glyphMid, forsTop]);

  // layers, layer 0 just above FORS, the top layer under the root
  for (const layer of res.layers) {
    const top = rootH + (d - 1 - layer.index) * rowH;
    const g = svgEl("g", { class: `layer${layer.ok ? "" : " fault"}`, "data-layer": String(layer.index) });
    if (!layer.ok) g.append(svgEl("rect", { class: "fault-band", x: 0, y: top, width: L.W, height: rowH }));
    g.append(...rowTexts(L, top, rowH, { label: `Layer ${layer.index}`, fault: !layer.ok, parts: [
      { col: "tree", text: `tree ${groupDigits(layer.tree)}` }, { col: "leaf", text: `leaf ${layer.leaf}` }] }));
    treeGlyph(g, layer, hp, top + pad, rowH - 2 * pad, pts, L);
    const leafPt = [nodeX(layer.leaf, 0, hp, L), top + rowH - pad];
    const dot = svgEl("circle", { class: "active-leaf", cx: leafPt[0], cy: leafPt[1], r: compact ? 3 : 4 });
    dot.style.setProperty("--j", String(layer.index));
    overlay.push(dot);
    svg.append(g);
  }

  // the root
  const rootY = rootH / 2;
  const rg = svgEl("g", { class: `root ${res.valid ? "ok" : "bad"}` });
  rg.append(...rowTexts(L, 0, rootH, { label: "PK.root", parts: [{ col: "tree", cls: "root-label",
    text: res.valid ? ["✓ recomputed root", "= PK.root"] : ["✗ recomputed root", "≠ PK.root"] }] }));
  svg.append(rg);
  overlay.push(svgEl("circle", { cx: glyphMid, cy: rootY, r: 7, class: `root-dot ${res.valid ? "ok" : "bad"}` }));
  pts.push([glyphMid, rootY]);

  const path = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  svg.append(svgEl("path", { class: "hpath", d: path, pathLength: 1 }), ...overlay);
  return svg;
}

// Draw into the holder at its current width and redraw (without replaying the animation) when the
// width changes, so labels always fit the box they are in.
function drawHypertree(holder, res) {
  let width = 0;
  const draw = (animate) => {
    width = Math.round(holder.clientWidth);
    const svg = renderHypertree(res, width);
    holder.replaceChildren(svg);
    if (!animate) return svg.classList.add("drawn");
    // draw the path once, bottom to top (instant under prefers-reduced-motion)
    void svg.getBoundingClientRect();
    requestAnimationFrame(() => requestAnimationFrame(() => svg.classList.add("drawn")));
  };
  draw(true);
  lab.treeObserver?.disconnect(); // only the latest tree stays observed
  const observer = new ResizeObserver(() => {
    if (Math.round(holder.clientWidth) !== width && holder.clientWidth > 0) draw(false);
  });
  observer.observe(holder);
  lab.treeObserver = observer;
}

function renderSlhdsa(res) {
  const box = $("#slhdsa-result");
  box.textContent = "";
  const p = res.params;
  const faulty = res.layers.filter((l) => !l.ok).map((l) => `layer ${l.index}`);
  if (!res.fors_ok) faulty.unshift("FORS");

  const verdict = el("div", { class: `slh-verdict ${res.valid ? "ok" : "bad"}`, id: "slh-verdict" },
    el("p", { class: "verdict-big", text: res.valid ? "✓ Valid signature" : "✗ Invalid signature" }),
    el("p", { text: res.valid
      ? "Every layer recomputes the next root, up to the public key."
      : faulty.length
        ? `Fault located in ${faulty.join(", ")}: from there the recomputed roots no longer reach PK.root.`
        : "The recomputed root does not match PK.root." }));
  if (res.flip) {
    verdict.append(el("p", { class: "flip-note",
      text: `Flipped one bit of signature byte ${fmtInt(res.flip.offset)} (${res.flip.target === "fors" ? "FORS" : res.flip.target.replace(":", " ")}).` }));
  }

  const facts = el("dl", { class: "facts" });
  const add = (t, v) => facts.append(el("dt", { text: t }), el("dd", { text: v }));
  add("Sign time (liboqs)", fmtMs(res.sign_ms));
  add("Signature", fmtBytes(res.signature_bytes));
  add("idx_tree", groupDigits(res.idx_tree));
  add("idx_leaf", String(res.idx_leaf));
  add("Leaves per tree", `${pow2(p.hp)} = ${fmtInt(2 ** p.hp)}`);

  const params = el("dl", { class: "params", "aria-label": "Parameters" });
  for (const [t, v] of [["n", p.n], ["h", p.h], ["d", p.d], ["h′", p.hp], ["a", p.a], ["k", p.k]]) {
    params.append(el("div", {}, el("dt", { text: t }), el("dd", { text: String(v) })));
  }

  const runs = el("table", { class: "runs" },
    el("caption", { text: "Measured in this session (liboqs)" }),
    el("thead", {}, el("tr", {}, ...["Set", "d", "h′", "Sign", "Size"].map((h) => el("th", { scope: "col", text: h })))));
  const rb = el("tbody");
  for (const opt of $$("#slhdsa-alg option")) {
    const r = lab.slhRuns.get(opt.value);
    if (!r) continue;
    rb.append(el("tr", r.algorithm === res.algorithm ? { class: "current" } : {},
      el("th", { scope: "row", text: r.algorithm.replace("SLH-DSA-", "") }),
      el("td", { text: String(r.params.d) }), el("td", { text: String(r.params.hp) }),
      el("td", { text: fmtMs(r.sign_ms) }), el("td", { text: fmtBytes(r.signature_bytes) })));
  }
  runs.append(rb);

  const parts = res.layout.map((l) => ({ ...l, label: partLabel(l.part), cls: slhPartClass(l.part, res) }));
  const layerParts = parts.filter((x) => x.part.startsWith("layer"));
  const groups = [
    ...parts.filter((x) => !x.part.startsWith("layer")),
    ...(layerParts.length
      ? [{ start: layerParts[0].start, end: layerParts[layerParts.length - 1].end,
        label: `${layerParts.length} hypertree layers`, cls: "p-layer-a" }]
      : []),
  ];
  const bar = figure(`Signature bytes: R | FORS | ${layerParts.length} layers`,
    byteBar(parts, { focusable: false, caption: "SLH-DSA signature layout" }), legend(groups));

  const srList = el("ol", { class: "sr-only", "aria-label": "Hypertree path, bottom to top" },
    el("li", { text: `FORS: ${res.fors_ok ? "consistent" : "fault located here"}` }),
    ...res.layers.map((l) => el("li", { text: `Layer ${l.index}: tree ${groupDigits(l.tree)}, leaf ${l.leaf}${l.ok ? "" : ", fault located here"}` })),
    el("li", { text: res.valid ? "Recomputed root equals PK.root" : "Recomputed root differs from PK.root" }));
  const holder = el("div", { class: "tree-holder" });
  const treeBox = el("div", { class: "tree-box", tabindex: "0", role: "group",
    "aria-label": `Hypertree of ${res.algorithm}: ${p.d} layers of trees with 2^${p.hp} leaves` },
  el("p", { class: "tree-cap", "aria-hidden": "true", text: "Path from the message (bottom) to the public key (top)" }), holder, srList);

  const side = el("div", { class: "slh-side" }, verdict, facts,
    el("p", { class: "side-h", text: "Parameters (FIPS 205)" }), params, runs);
  box.append(bar, el("div", { class: "slh-grid" }, treeBox, side));
  drawHypertree(holder, res);
}

// ------------------------------------------------------------------ PDF anatomy

const KIND_CLASS = { original: "k-original", update: "k-update", signature: "k-signature", appended: "k-appended" };

function anatomyParts(data) {
  return data.segments.map((s) => ({ ...s, cls: KIND_CLASS[s.kind] || "" }));
}

function renderAnatomy(box, data, { compact = false } = {}) {
  box.textContent = "";
  box.dataset.role = data.role;
  const parts = anatomyParts(data);
  const marks = data.marks || [];
  const bar = byteBar(parts, { caption: `Byte map of ${DOC_NAMES[data.role] || data.role}`, marks });
  const list = el("ol", { class: "segments" });
  for (const p of parts) {
    list.append(el("li", { class: p.cls, "data-kind": p.kind },
      el("span", { class: "swatch", "aria-hidden": "true" }),
      el("span", { class: "lg-label", text: p.label }),
      el("span", { class: "lg-size", text: `bytes ${fmtInt(p.start)}–${fmtInt(p.end - 1)}` })));
    for (const m of marks) {
      if (m.offset < p.start || m.offset >= p.end) continue;
      list.append(el("li", { class: "mark" },
        el("span", { class: "swatch", "aria-hidden": "true" }),
        el("span", { class: "lg-label", text: m.label }),
        el("span", { class: "lg-size", text: `byte ${fmtInt(m.offset)}` })));
    }
  }
  if (compact) {
    box.append(el("p", { class: "map-h", text: `File layout · ${fmtBytes(data.size)}` }), bar, list);
    return;
  }
  const appended = parts.some((p) => p.kind === "appended");
  const note = appended
    ? el("p", { class: "anatomy-note bad", text: "Bytes after the signature update are not explained by the signature. The verifier rejects them: MODIFIED AFTER SIGNING." })
    : el("p", { class: "anatomy-note", text: parts.length > 1
      ? "Nothing follows the signature update."
      : "No signature update: this file is not signed." });
  box.append(figure(`${DOC_NAMES[data.role] || data.role} · ${fmtBytes(data.size)}`, bar, list), note);
}

// Fetch and draw the selected document; always called inside labRun, which passes `current`.
async function drawAnatomy(current) {
  const role = $("#anatomy-doc").value;
  if (!role) return;
  const data = await api("GET", `/api/anatomy/${role}`);
  if (!current()) return;
  renderAnatomy($("#anatomy-result"), data);
  const n = data.segments.length;
  const appended = data.segments.filter((x) => x.kind === "appended").map((x) => `; ${x.label}`);
  announce($("#panel-anatomy"),
    `${DOC_NAMES[data.role] || data.role}: ${n} segment${n === 1 ? "" : "s"}, ${fmtBytes(data.size)}${appended.join("")}${(data.marks || []).map((m) => `; ${m.label}`).join("")}.`);
}

function showAnatomy() {
  return labRun($("#panel-anatomy"), drawAnatomy);
}

let preferredDoc = null;

// Rebuild the document list from the server state, then draw the selected document.
function refreshAnatomyDocs() {
  const panel = $("#panel-anatomy");
  return labRun(panel, async (current) => {
    const docs = (await api("GET", "/api/state")).documents;
    if (!current()) return;
    const select = $("#anatomy-doc");
    const roles = ANATOMY_ROLES.filter((r) => docs[r]);
    const keep = select.value;
    select.textContent = "";
    for (const r of roles) select.append(el("option", { value: r, text: DOC_NAMES[r] }));
    const fallback = roles[roles.length > 1 ? 1 : 0] || "";
    select.value = roles.includes(preferredDoc) ? preferredDoc : roles.includes(keep) ? keep : fallback;
    preferredDoc = null;
    panel.dataset.empty = String(!roles.length);
    if (!roles.length) {
      const box = $("#anatomy-result");
      box.textContent = "";
      box.append(el("p", { class: "lab-empty", text: "Create the sample contract in the live demo first." }));
      announce(panel, "No document yet: create the sample contract in the live demo first.");
      return;
    }
    await drawAnatomy(current);
  });
}

// Compact byte map in the live demo's verification report; refetched only when the file changes.
async function showFileMap(box, role, version) {
  const key = `${role}:${version}`;
  if (lab.mapKeys.get(box) === key) return;
  lab.mapKeys.set(box, key);
  try {
    const data = await api("GET", `/api/anatomy/${role}`);
    if (lab.mapKeys.get(box) === key) renderAnatomy(box, data, { compact: true });
  } catch (_) {
    if (lab.mapKeys.get(box) === key) box.textContent = "";
  }
}

// Called by app.js when the Inside view is opened; `doc` is the document shown in the demo.
function insideShown(doc) {
  preferredDoc = doc || null;
  const selected = $(".lab-tabs [aria-selected=true]");
  if (selected && selected.id === "tab-anatomy") refreshAnatomyDocs();
}

// ------------------------------------------------------------------ wiring

(function initLab() {
  for (const tab of $$(".lab-tabs [role=tab]")) {
    tab.addEventListener("click", () => selectLabTab(tab));
    tab.addEventListener("keydown", onLabTabKey);
  }
  const submit = (id, fn) => $(id).addEventListener("submit", (e) => { e.preventDefault(); fn(); });
  submit("#mldsa-form", runMldsa);
  submit("#slhdsa-form", runSlhdsa);
  submit("#anatomy-form", showAnatomy);
  $("#slhdsa-alg").addEventListener("change", () => fillFlipOptions());
  $("#anatomy-doc").addEventListener("change", showAnatomy);
  fillFlipOptions();
  api("GET", "/api/algorithms").then((r) => {
    for (const a of r.algorithms) if (a.hypertree_layers) lab.layers.set(a.name, a.hypertree_layers);
    fillFlipOptions();
  }).catch(() => {});
})();
