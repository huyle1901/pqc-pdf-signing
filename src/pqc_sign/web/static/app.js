// PQC Notary — front-end for the live demo. No dependencies, no external requests.
// Shared helpers ($, el, api, fmtBytes, DOC_NAMES, byteBar …) live in common.js.
"use strict";

const STATUS_SUB = {
  VALID: "Signed by a trusted key",
  INVALID_SIGNATURE: "Content changed after signing",
  UNTRUSTED_SIGNER: "Valid math, unknown signer",
  MODIFIED_AFTER_SIGNING: "Data added after signing",
  NOT_SIGNED: "No signature found",
};
// Classical baseline of the size-comparison card; its size comes from /api/algorithms.
const COMPARE_REFERENCE = "ECDSA-P256";

const FAMILY_NAMES = {
  classical: "Classical",
  "ml-dsa": "FIPS 204 · lattice",
  "slh-dsa": "FIPS 205 · hash-based",
  hybrid: "Hybrid",
};

const ALGORITHM_NOTES = {
  "Hybrid-ECDSA-P256+ML-DSA-44": "simplified, non-RFC encoding",
  "Composite-ML-DSA-65-ECDSA-P256": "RFC 10073",
};

const ui = {
  state: null,
  algorithms: [],
  samples: [],
  currentDoc: "original",
  docMode: "text",
  textCache: new Map(),
  compareRows: [],
  sort: { key: null, dir: 1 },
  busy: false,
};

// ------------------------------------------------------------------ busy state

function setBusy(busy) {
  ui.busy = busy;
  document.body.setAttribute("aria-busy", String(busy));
  render();
}

async function run(stepName, fn) {
  if (ui.busy) return;
  clearErrors();
  setBusy(true);
  try {
    await fn();
  } catch (err) {
    showError(stepName, err.message);
  } finally {
    try {
      ui.state = await api("GET", "/api/state");
    } catch (_) { /* keep previous state */ }
    setBusy(false);
    revealCurrentStep();
  }
}

// On short screens the step list scrolls: keep the next step's button in view.
function revealCurrentStep() {
  const step = $(".step.current") || $(".step:not(.done)");
  if (!step) return;
  step.scrollIntoView({ block: "nearest", behavior: prefersReducedMotion() ? "auto" : "smooth" });
}

// The stage error belongs to the view and mode it appeared in: leaving either clears it.
function clearStageError() {
  $("#stage-error").textContent = "";
}

function clearErrors() {
  $$(".step .error").forEach((e) => (e.textContent = ""));
  $("#compare-error").textContent = "";
  clearStageError();
}

// Step errors show inline under their step. Stage mode hides the steps that are not current, so
// it shows them on one surface instead (#stage-error); styles.css picks which of the two is visible.
function showError(stepName, message) {
  if (stepName === "compare") {
    $("#compare-error").textContent = message;
    return;
  }
  const target = $(`.step[data-step="${stepName}"] .error`);
  if (target) target.textContent = message;
  $("#stage-error").textContent = message;
}

// ------------------------------------------------------------------ actions

const actions = {
  async contract() {
    await api("POST", "/api/contract");
    ui.currentDoc = "original";
  },
  async keygen() {
    const algorithm = $("#algorithm").value;
    const res = await api("POST", "/api/keygen", { algorithm });
    const how = res.key_source === "stored" ? "Stored key (recording mode)." : `Generated in ${fmtMs(res.keygen_ms)}.`;
    $("#last-action").textContent = `${res.detail} ${how}`;
    ui.currentDoc = "original";
  },
  async sign() {
    const res = await api("POST", "/api/sign", { encoding: $("#encoding").value });
    $("#last-action").textContent = `${res.detail} Signed in ${fmtMs(res.sign_ms)}.`;
    ui.currentDoc = "signed";
  },
  async verify() {
    const res = await api("POST", "/api/verify", { document: ui.currentDoc });
    $("#last-action").textContent = `Bob verified “${DOC_NAMES[res.document]}” in ${fmtMs(res.verify_ms)}.`;
    stampSeal();
  },
  async tamper() {
    const res = await api("POST", "/api/tamper");
    $("#last-action").textContent = res.detail;
    ui.currentDoc = "tampered";
  },
  async forge() {
    const res = await api("POST", "/api/forge");
    $("#last-action").textContent = res.detail;
    ui.currentDoc = "forged";
  },
  async shadow() {
    const res = await api("POST", "/api/shadow");
    $("#last-action").textContent = `${res.detail} Now verify it as Bob (step 4).`;
    ui.currentDoc = "shadowed";
  },
  async fault() {
    renderFaultResult(await api("POST", "/api/fault"));
  },
};

// Which step owns each story action (errors are shown under that step).
const ACTION_STEP = {
  contract: "contract",
  keygen: "key",
  sign: "sign",
  verify: "verify",
  tamper: "tamper",
  forge: "forge",
  shadow: "scenes",
  fault: "scenes",
};

// Story steps in order, each with its actions in order; the keyboard runs the first one available.
const STEP_ORDER = [...new Set(Object.values(ACTION_STEP))].map((step) => [
  step,
  Object.keys(ACTION_STEP).filter((action) => ACTION_STEP[action] === step),
]);

// The one entry point for story actions: buttons and keyboard shortcuts both call it.
function runAction(name) {
  return run(ACTION_STEP[name], actions[name]);
}

// The action of the first enabled, unfinished step (the step marked current), or null.
function nextStoryAction() {
  const st = ui.state;
  if (ui.busy || !st) return null;
  for (const [step, names] of STEP_ORDER) {
    const s = stepState(step, st);
    if (!s.enabled || s.done) continue;
    const available = names.find((name) => sceneAvailable($(`[data-action="${name}"]`), st));
    return available ?? null;
  }
  return null;
}

// Document roles in tab order; the shortcuts 1-5 and the arrow keys walk this list.
const DOC_ORDER = ["original", "signed", "tampered", "forged", "shadowed"];

function docAvailable(role) {
  return !ui.busy && Boolean(ui.state && ui.state.documents[role]);
}

function showDocument(role) {
  ui.currentDoc = role;
  render();
}

async function upload(file) {
  await run("contract", async () => {
    const form = new FormData();
    form.append("file", file);
    const res = await api("POST", "/api/upload", form);
    $("#last-action").textContent = res.detail;
    ui.currentDoc = "original";
  });
  $("#upload").value = "";
}

async function loadSample(id) {
  await run("contract", async () => {
    const res = await api("POST", `/api/sample/${encodeURIComponent(id)}`);
    $("#last-action").textContent = res.detail;
    ui.currentDoc = "original";
  });
}

function fillSamples() {
  const select = $("#sample");
  select.append(el("option", { value: "", text: "Choose a sample document…" }));
  for (const s of ui.samples) select.append(el("option", { value: s.id, text: s.title, title: s.description }));
}

async function reset() {
  await run("contract", async () => {
    await api("POST", "/api/reset");
    ui.currentDoc = "original";
    $("#last-action").textContent = "";
  });
}

// ------------------------------------------------------------------ rendering

function stepState(name, st) {
  const docs = st ? st.documents : {};
  const done = st ? st.steps_done : [];
  const has = (r) => Boolean(docs[r]);
  const enabled = {
    contract: true,
    key: has("original"),
    sign: has("original") && Boolean(st && st.alice),
    verify: has(ui.currentDoc),
    tamper: has("signed"),
    forge: has("signed"),
    scenes: has("signed"),
  }[name];
  const doneMap = {
    contract: done.includes("contract"),
    key: done.includes("key"),
    sign: done.includes("sign"),
    verify: done.includes("verify"),
    tamper: done.includes("tamper"),
    forge: done.includes("forge"),
    scenes: done.includes("shadow"),
  };
  return { enabled, done: doneMap[name] };
}

function render() {
  const st = ui.state;
  renderSteps(st);
  renderTrust(st);
  renderDocument(st);
  renderReport(st);
  $("#reset").disabled = ui.busy;
  $("#run-compare").disabled = ui.busy || !(st && st.documents.original);
}

// A button may name a scene it needs (data-scene); the server reports which scenes the
// current document supports (the shadow scene rewrites the demo amount of the sample contract).
function sceneAvailable(button, st) {
  const scene = button.dataset.scene;
  return !scene || Boolean(st && st.scenes && st.scenes[scene]);
}

function renderSteps(st) {
  let currentAssigned = false;
  for (const li of $$(".step")) {
    const name = li.dataset.step;
    const { enabled, done } = stepState(name, st);
    li.classList.toggle("done", done);
    li.classList.toggle("locked", !enabled);
    const isCurrent = enabled && !done && !currentAssigned;
    li.classList.toggle("current", isCurrent);
    if (isCurrent) currentAssigned = true;
    for (const b of $$("button", li)) b.disabled = ui.busy || !enabled || !sceneAvailable(b, st);
  }
  // Story wording follows the document: only the sample contract has the demo amount to edit.
  const amount = !st || !st.documents.original || st.document.has_demo_amount;
  for (const node of $$("[data-label-amount]")) {
    node.textContent = amount ? node.dataset.labelAmount : node.dataset.labelPlain;
  }
  const signed = Boolean(st && st.documents.signed);
  $("#shadow-hint").hidden = !signed || sceneAvailable($("[data-action=shadow]"), st);
  if (!signed) renderFaultResult(null); // a new contract starts the attack scenes afresh

  const fileLabel = $("label.file-button");
  fileLabel.classList.toggle("disabled", ui.busy);
  $("#upload").disabled = ui.busy;
  $("#sample").disabled = ui.busy;
  $("#load-sample").disabled = ui.busy || !$("#sample").value;
  $("#recording-badge").hidden = !(st && st.recording);
  const badgeText = st && st.recording_notice ? `Recording keys: ${st.recording_notice}` : "Recording keys";
  $("#recording-badge").textContent = badgeText;
  $("#recording-badge").title = badgeText; // the badge is cut short with an ellipsis: the title has it all
  $("#algorithm").disabled = ui.busy || !(st && st.documents.original);
  $("#encoding").disabled = ui.busy || !(st && st.alice);

  const hint = $("#key-hint");
  hint.textContent = "";
  if (st && st.alice) {
    hint.append(
      "Alice's key ",
      el("span", { class: "fp", text: st.alice.short }),
      ` · public key ${fmtBytes(st.alice.pk_bytes)}`
    );
  }
}

function renderTrust(st) {
  const list = $("#trust-list");
  list.textContent = "";
  if (!st) return;
  list.append(
    el("li", { title: "Bob trusts every key this CA has certified" },
      el("span", { text: `${st.ca.name} · ${st.ca.algorithm}` }), el("span", { class: "fp", text: st.ca.short }))
  );
  if (st.alice) {
    const label = st.alice.certified_by ? `Alice · certified by the CA` : "Alice · not certified";
    list.append(el("li", {}, el("span", { text: label }), el("span", { class: "fp", text: st.alice.short })));
  }
  if (st.mallory) {
    list.append(
      el("li", { class: "not-trusted", title: "Not in Bob's trust store" },
        el("span", { text: "Mallory (no certificate)" }), el("span", { class: "fp", text: st.mallory.short }))
    );
  }
}

let shownUrl = null;

function renderDocument(st) {
  const docs = st ? st.documents : {};
  if (!docs[ui.currentDoc]) ui.currentDoc = "original";
  for (const tab of $$(".doc-tabs [role=tab]")) {
    const role = tab.dataset.doc;
    tab.disabled = ui.busy || !docs[role];
    tab.setAttribute("aria-selected", String(role === ui.currentDoc && Boolean(docs[role])));
  }
  const doc = docs[ui.currentDoc];
  const iframe = $("#pdf");
  const pageText = $("#page-text");
  for (const b of $$(".doc-mode button")) {
    b.setAttribute("aria-pressed", String(b.dataset.mode === ui.docMode));
    b.disabled = ui.busy || !doc;
  }
  if (!doc) {
    iframe.hidden = true;
    pageText.hidden = true;
    $("#empty-doc").hidden = false;
    $("#doc-meta").textContent = "";
    iframe.removeAttribute("src");
    shownUrl = null;
  } else {
    $("#empty-doc").hidden = true;
    const version = `${doc.bytes}-${ui.currentDoc}-${st.steps_done.join(".")}`;
    iframe.hidden = ui.docMode !== "pdf";
    pageText.hidden = ui.docMode !== "text";
    if (ui.docMode === "pdf") {
      const url = `${doc.url}?v=${version}#toolbar=0&navpanes=0&view=FitH`;
      if (url !== shownUrl) {
        iframe.src = url;
        shownUrl = url;
      }
    } else {
      showPageText(ui.currentDoc, version);
    }
    const sample = ui.samples.find((s) => s.id === st.source_sample);
    const name =
      ui.currentDoc === "original" && sample
        ? `Sample: ${sample.title}`
        : ui.currentDoc === "original" && st.source_name
          ? st.source_name
          : DOC_NAMES[ui.currentDoc];
    $("#doc-meta").textContent = `${name} · ${fmtBytes(doc.bytes)}`;
  }
  renderSeal(st);
}

async function showPageText(role, version) {
  const key = `${role}:${version}`;
  const box = $("#page-text");
  if (box.dataset.key === key) return;
  box.dataset.key = key;
  let data = ui.textCache.get(key);
  if (!data) {
    try {
      data = await api("GET", `/api/text/${role}`);
      ui.textCache.set(key, data);
    } catch (err) {
      data = { pages: [] };
    }
  }
  if (box.dataset.key !== key) return; // a newer document was selected meanwhile
  box.textContent = "";
  const hasText = data.pages.some((p) => p.some((t) => t.t.trim()));
  if (!hasText) {
    box.append(el("p", { class: "no-text", text: "This PDF has no extractable text. Switch to “PDF file” to see it." }));
    return;
  }
  for (const page of data.pages) {
    const div = el("div", { class: "page" });
    for (const tok of page) div.append(tok.changed ? el("mark", { class: "changed", text: tok.t }) : tok.t);
    box.append(div);
  }
}

function renderSeal(st) {
  const seal = $("#seal");
  const v = st && st.last_verify;
  if (!v || v.document !== ui.currentDoc || !st.documents[ui.currentDoc]) {
    seal.hidden = true;
    return;
  }
  seal.hidden = false;
  seal.dataset.status = v.status;
  $("#seal-label").textContent = v.label;
  $("#seal-sub").textContent = v.algorithm ? `${STATUS_SUB[v.status]} · ${v.algorithm}` : STATUS_SUB[v.status];
}

// Longest verdict motion in styles.css (seal stamp, then the checks one by one), with margin.
const STAMP_MS = 1400;
let stampTimer = null;

function stampSeal() {
  // Re-render first so the seal exists, then play the verdict motion once: the class on the demo
  // view stamps the seal and reveals the checks. It is removed afterwards, so a later re-render
  // (which rebuilds the checklist) does not replay it.
  requestAnimationFrame(() => {
    const view = $("#view-demo");
    view.classList.remove("stamp");
    void view.offsetWidth;
    view.classList.add("stamp");
    clearTimeout(stampTimer);
    stampTimer = setTimeout(() => view.classList.remove("stamp"), STAMP_MS);
  });
}

function fact(dl, term, value, cls) {
  dl.append(el("dt", { text: term }), el("dd", cls ? { class: cls } : {}, value));
}

function renderReport(st) {
  const v = st && st.last_verify;
  const s = st && st.last_sign;
  $("#report-empty").hidden = Boolean(v || s);

  const vb = $("#report-verify");
  vb.hidden = !v;
  if (v) {
    const verdict = $("#verdict");
    verdict.dataset.status = v.status;
    verdict.textContent = v.label;
    $("#verdict-detail").textContent = v.detail.charAt(0).toUpperCase() + v.detail.slice(1) + ".";
    renderChecks(v);
    const doc = st.documents[v.document];
    $("#verify-map").hidden = !doc;
    if (doc) showFileMap($("#verify-map"), v.document, `${doc.bytes}-${st.steps_done.join(".")}`);
    const dl = $("#verify-facts");
    dl.textContent = "";
    fact(dl, "Document", DOC_NAMES[v.document]);
    if (v.algorithm) {
      fact(dl, "Algorithm", `${v.algorithm}${v.nist_level ? ` · level ${v.nist_level}` : ""}`);
      fact(dl, "Digest", v.digest_alg.toUpperCase().replace("SHA", "SHA-"));
      fact(dl, "Signature", fmtBytes(v.signature_bytes));
      fact(dl, "Verify time", fmtMs(v.verify_ms));
      fact(dl, "Signer key", el("span", { class: "fp", text: v.signer_short }));
      fact(dl, "Signer", v.signer_name ? `${v.signer_name} (certified)` : "unknown — no valid certificate");
      fact(dl, "Signed at", v.signed_at.replace("T", " ").replace("Z", " UTC"));
    } else {
      fact(dl, "Verify time", fmtMs(v.verify_ms));
    }
  }

  const sb = $("#report-sign");
  sb.hidden = !s;
  if (s) {
    const dl = $("#sign-facts");
    dl.textContent = "";
    fact(dl, "Algorithm", s.algorithm);
    fact(dl, "Sign time", fmtMs(s.sign_ms));
    fact(dl, "Signature", `${fmtBytes(s.signature_bytes)} (${s.encoding})`);
    fact(dl, "Public key", fmtBytes(s.public_key_bytes));
    fact(dl, "File size", `${fmtBytes(s.original_bytes)} → ${fmtBytes(s.signed_bytes)}`);
    fact(dl, "Growth", `+${fmtBytes(s.added_bytes)} (+${s.bloat_pct.toLocaleString("en-US")}%)`);
    if (s.certificate_bytes) fact(dl, "Incl. certificate", fmtBytes(s.certificate_bytes));
    renderSizeCompare(s);
  }
}

const CHECKS = [
  ["content_intact", "Content unchanged", "the signature matches the signed bytes"],
  ["no_extra_data", "Nothing added after signing", "only the signature data follows the signed bytes"],
  ["signer_trusted", "Signer trusted", "pinned key or a certificate from a trusted CA"],
];

function renderChecks(v) {
  const list = $("#verify-checks");
  list.textContent = "";
  for (const [key, label, why] of CHECKS) {
    const value = v.checks ? v.checks[key] : null;
    const state = value === true ? "pass" : value === false ? "fail" : "unknown";
    const mark = value === true ? "✓" : value === false ? "✗" : "?";
    list.append(
      el("li", { class: state },
        el("span", { class: "mark", "aria-hidden": "true", text: mark }),
        el("span", {}, `${label}${value === null ? " (not checked)" : value ? "" : " — no"}`,
          el("span", { class: "why", text: why })))
    );
  }
}

function renderSizeCompare(s) {
  const box = $("#size-compare");
  box.textContent = "";
  const refAlg = ui.algorithms.find((a) => a.name === COMPARE_REFERENCE);
  const ref = refAlg.sig_bytes;
  const max = Math.max(s.signature_bytes, ref);
  const row = (name, bytes, isRef, alg) => {
    const pct = Math.max((bytes / max) * 100, 0.6);
    const fill = el("span", { class: isRef ? "fill ref" : "fill" });
    fill.style.width = `${pct}%`;
    const value = el("span", { class: pct < 35 ? "value outside" : "value", text: alg ? fmtSigSize(alg) : fmtBytes(bytes) });
    if (pct < 35) value.style.left = `calc(${pct}% + 0.4rem)`;
    return el("div", { class: "size-row" }, el("span", { class: "name", text: name }), el("div", { class: "size-bar" }, fill, value));
  };
  box.append(row(s.algorithm, s.signature_bytes, false), row(COMPARE_REFERENCE, ref, true, refAlg));
  if (s.algorithm !== COMPARE_REFERENCE) {
    const ratio = s.signature_bytes / ref;
    box.append(el("p", { class: "size-ratio", text: `${ratio >= 10 ? Math.round(ratio) : ratio.toFixed(1)}× the size of an ${COMPARE_REFERENCE} signature` }));
  }
}

function renderFaultResult(res) {
  const box = $("#fault-result");
  box.textContent = "";
  box.hidden = !res;
  if (!res) return;
  const layer = res.target.startsWith("layer:") ? `hypertree layer ${res.target.slice(6)}` : res.target;
  box.append(
    el("p", { class: "fault-title" },
      el("span", { class: "mark", "aria-hidden": "true", text: "✓" }),
      "Caught by verify-after-sign"),
    el("p", { class: "fault-line", text: `${res.algorithm}: simulated fault, one bit flipped in ${layer}, signature byte ${fmtInt(res.offset)}.` }),
    el("p", { class: "fault-out ok", text: "No file written: the faulty signature never left the signer." })
  );
}

// ------------------------------------------------------------------ compare view

function renderCompare() {
  const table = $("#compare-table");
  const rows = [...ui.compareRows];
  table.hidden = rows.length === 0;
  if (!rows.length) return;
  const { key, dir } = ui.sort;
  if (key) {
    rows.sort((a, b) => {
      const x = a[key], y = b[key];
      if (typeof x === "string") return x.localeCompare(y) * dir;
      return ((x ?? -1) - (y ?? -1)) * dir;
    });
  }
  for (const th of $$("th", table)) {
    th.setAttribute("aria-sort", th.dataset.sort === key ? (dir === 1 ? "ascending" : "descending") : "none");
  }
  const maxLog = Math.log10(Math.max(...rows.map((r) => r.sig_bytes)));
  const minLog = Math.log10(Math.min(...rows.map((r) => r.sig_bytes))) - 0.3;
  const tbody = $("tbody", table);
  tbody.textContent = "";
  for (const r of rows) {
    const pct = ((Math.log10(r.sig_bytes) - minLog) / (maxLog - minLog)) * 100;
    const fill = el("div", { class: "fill" });
    fill.style.width = `${Math.max(pct, 2)}%`;
    tbody.append(
      el("tr", { class: `family-${r.family}` },
        el("td", { class: "alg" }, r.algorithm, el("span", { class: "family", text: FAMILY_NAMES[r.family] })),
        el("td", { class: "num", text: r.nist_level ?? "–" }),
        el("td", {}, el("div", { class: "cell-bar" }, el("div", { class: "track" }, fill), el("span", { class: "bytes", text: fmtBytes(r.sig_bytes) }))),
        el("td", { class: "num", text: fmtBytes(r.pk_bytes) }),
        el("td", { class: "num", text: `+${r.bloat_pct.toLocaleString("en-US")}%` }),
        el("td", { class: "num", text: fmtMs(r.keygen_ms) }),
        el("td", { class: "num", text: fmtMs(r.sign_ms) }),
        el("td", { class: "num", text: fmtMs(r.verify_ms) }),
      )
    );
  }
}

// ------------------------------------------------------------------ wiring

// One mapping table: view name <-> URL hash <-> main element.
const VIEWS = ["whynow", "demo", "compare", "inside", "results"];

function viewFromHash() {
  const name = location.hash.slice(1);
  return VIEWS.includes(name) ? name : "whynow";
}

let currentView = null;

function switchView(view, focus = false) {
  const changed = view !== currentView;
  currentView = view;
  // A pending "press R again" confirm belongs to the view it was asked in. Only a real view
  // change cancels it: the hashchange that follows goToView finds the view unchanged.
  if (changed) for (const hook of viewChangeHooks) hook(view);
  clearStageError();
  for (const b of $$(".view-tab")) b.setAttribute("aria-pressed", String(b.dataset.view === view));
  for (const v of VIEWS) $(`#view-${v}`).hidden = v !== view;
  if (view === "inside") insideShown(ui.currentDoc);
  if (view === "results") resultsShown();
  document.body.classList.toggle("demo-mode", view === "demo");
  if (focus) {
    // Each view names its title with aria-labelledby; that heading is always rendered (the live
    // demo has a visually hidden one, because stage mode hides its first step heading).
    const heading = document.getElementById($(`#view-${view}`).getAttribute("aria-labelledby"));
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
  }
}

// Controls switch at once and record the view in the hash; hashchange (back/forward) switches too.
function goToView(view) {
  switchView(view, true);
  location.hash = view;
}

window.addEventListener("hashchange", () => {
  if (viewFromHash() !== currentView) switchView(viewFromHash(), true);
});

function fillAlgorithms() {
  const select = $("#algorithm");
  const groups = {};
  for (const a of ui.algorithms) {
    if (!groups[a.family]) {
      groups[a.family] = el("optgroup", { label: FAMILY_NAMES[a.family] });
      select.append(groups[a.family]);
    }
    const notes = [ALGORITHM_NOTES[a.name], a.core ? null : "SHA-256 pre-hash"].filter(Boolean);
    const note = notes.map((n) => ` · ${n}`).join("");
    const label = `${a.name} (${fmtSigSize(a)})${note}`;
    groups[a.family].append(el("option", { value: a.name, text: label }));
  }
  select.value = "ML-DSA-65";
}

async function init() {
  switchView(viewFromHash());
  for (const b of $$("[data-action]")) {
    b.addEventListener("click", () => runAction(b.dataset.action));
  }
  $("#upload").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (file) upload(file);
  });
  $("#sample").addEventListener("change", render);
  $("#load-sample").addEventListener("click", () => loadSample($("#sample").value));
  $("#reset").addEventListener("click", reset);
  for (const tab of $$(".doc-tabs [role=tab]")) {
    tab.addEventListener("click", () => showDocument(tab.dataset.doc));
  }
  for (const b of $$(".view-tab")) b.addEventListener("click", () => goToView(b.dataset.view));
  for (const b of $$(".doc-mode button")) {
    b.addEventListener("click", () => {
      ui.docMode = b.dataset.mode;
      render();
    });
  }
  $("#run-compare").addEventListener("click", () =>
    run("compare", async () => {
      ui.compareRows = (await api("POST", "/api/compare")).rows;
      renderCompare();
    })
  );
  for (const th of $$("#compare-table th")) {
    th.addEventListener("click", () => {
      const key = th.dataset.sort;
      ui.sort = { key, dir: ui.sort.key === key ? -ui.sort.dir : 1 };
      renderCompare();
    });
  }

  const [state, algs, samples] = await Promise.all([
    api("GET", "/api/state"),
    api("GET", "/api/algorithms"),
    api("GET", "/api/samples"),
  ]);
  ui.state = state;
  ui.algorithms = algs.algorithms;
  ui.samples = samples.samples;
  fillAlgorithms();
  fillSamples();
  if (state.algorithm) $("#algorithm").value = state.algorithm;
  render();
}

init().catch((err) => showError("contract", `Could not reach the demo server: ${err.message}`));
