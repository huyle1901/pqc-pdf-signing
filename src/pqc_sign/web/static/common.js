// PQC Notary — helpers shared by app.js (story) and lab.js (Inside view). Plain script.
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const SVG_NS = "http://www.w3.org/2000/svg";

const DOC_NAMES = {
  original: "Original",
  signed: "Signed by Alice",
  tampered: "Edited by Mallory",
  forged: "Forged by Mallory",
  shadowed: "Shadow update by Mallory",
};

// ------------------------------------------------------------------ formatting

// Exact bytes below 1 MB (matches the FIPS tables, e.g. 17,088 B); decimal MB above.
function fmtBytes(n) {
  if (n == null) return "–";
  if (n < 1e6) return `${n.toLocaleString("en-US")} B`;
  return `${(n / 1e6).toLocaleString("en-US", { maximumFractionDigits: 1 })} MB`;
}

// Signature size of a registry row; "≤" marks a DER upper bound (ECDSA signature lengths vary).
function fmtSigSize(a) {
  return `${a.sig_is_upper_bound ? "≤ " : ""}${fmtBytes(a.sig_bytes)}`;
}

// Compact axis and tick numbers (1.5K, 2M); the one formatter of charts.js and results.js.
const compactNumbers = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 2 });

function fmtCompact(v) {
  return compactNumbers.format(v);
}

// Code that must react to a change of view registers here; app.js calls the hooks.
const viewChangeHooks = [];

function onViewChange(hook) {
  viewChangeHooks.push(hook);
}

function fmtMs(ms) {
  if (ms == null) return "–";
  if (ms < 1) return `${ms.toFixed(3)} ms`;
  if (ms < 100) return `${ms.toFixed(2)} ms`;
  return `${Math.round(ms).toLocaleString("en-US")} ms`;
}

function fmtInt(n) {
  return Number(n).toLocaleString("en-US");
}

// Digit grouping for decimal strings that exceed 2^53 (SLH-DSA tree indices).
function groupDigits(s) {
  return String(s).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c);
  return node;
}

function svgEl(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c);
  return node;
}

function prefersReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

// ------------------------------------------------------------------ API

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body instanceof FormData) opts.body = body;
  else if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

// ------------------------------------------------------------------ byte bar

// "bytes a–b, size" of a part: the one place a byte range is worded (aria-label, tooltip, lists).
function byteSpan(p) {
  return `bytes ${fmtInt(p.start)}–${fmtInt(Math.max(p.end - 1, p.start))}, ${fmtBytes(p.end - p.start)}`;
}

// A bar of contiguous byte ranges, each part's width proportional to its size.
// parts: [{start, end, label, cls, title?}]. Every part is focusable when `focusable` is set,
// and its label shows on hover and focus; a text list for screen readers sits beside it.
// marks: [{offset, label}] draw a labelled marker at that byte, inside the part that holds it.
function byteBar(parts, { focusable = true, caption = "Byte layout", marks = [] } = {}) {
  const total = parts.reduce((s, p) => s + (p.end - p.start), 0) || 1;
  const bar = el("div", { class: "bytebar", role: "list", "aria-label": caption });
  let at = 0;
  for (const p of parts) {
    const size = p.end - p.start;
    const desc = `${p.label}: ${byteSpan(p)}`;
    const seg = el("span", { class: `seg ${p.cls || ""}`.trim(), role: "listitem", "aria-label": desc });
    seg.style.flexGrow = String(size);
    seg.style.flexBasis = "0";
    if (focusable) seg.tabIndex = 0;
    const tip = el("span", { class: "seg-tip", "aria-hidden": "true" },
      el("strong", { text: p.label }), el("span", { text: byteSpan(p) }));
    const centre = (at + size / 2) / total;
    tip.classList.add(centre < 0.3 ? "left" : centre > 0.7 ? "right" : "mid");
    seg.append(tip);
    for (const m of marks) {
      if (m.offset < p.start || m.offset >= p.end) continue;
      const mark = el("span", { class: "bar-mark", role: "img", "aria-label": m.label });
      mark.style.left = `${((m.offset - p.start + 0.5) / size) * 100}%`;
      seg.append(mark);
      bar.classList.add("has-marks");
    }
    bar.append(seg);
    at += size;
  }
  return bar;
}
