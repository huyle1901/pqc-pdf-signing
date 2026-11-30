// PQC Notary — the Results view: measured benchmark runs and the standards position of each
// algorithm. Every number comes from GET /api/results (the run's CSV files) or from
// /static/standards.json; nothing is computed here except formatting. Charts are drawn by
// charts.js. Plain script; shared helpers are in common.js.
"use strict";

const RESULT_FILES = {
  "size-speed": "exp1_summary.csv",
  bloat: "exp3_pdf_bloat.csv",
  rejections: "exp1_mldsa_rejections.csv",
  filesize: "exp2_filesize_impact.csv",
};
const RESULT_FAMILIES = {
  classical: "Classical",
  "ml-dsa": "ML-DSA · FIPS 204",
  "slh-dsa": "SLH-DSA · FIPS 205",
  hybrid: "Hybrid",
};
const FAMILY_SHAPES = { classical: "square", "ml-dsa": "circle", "slh-dsa": "triangle", hybrid: "diamond" };
const OPERATIONS = { sign: "Sign", verify: "Verify", keygen: "Key generation" };
const OPERATION_NOUNS = { sign: "signing", verify: "verification", keygen: "key generation" };
const ETSI_CLASSES = { recommended: "ok", legacy: "warn", excluded: "bad", "not listed": "none", "not stated": "none" };

const results = {
  wired: false, // controls and listeners are set up once
  loading: false, // the first load (algorithms, runs, default run) is under way
  standardsLoading: false,
  ready: false, // that load succeeded; until then every visit of the view retries it
  token: 0, // number of the latest run request (latest request wins)
  runs: [],
  payload: null,
  algorithms: [],
  palette: {}, // family -> colour, from /api/algorithms (the palette of the figures)
  standards: null,
  op: "sign",
  fileOp: "sign",
  bloatFile: null,
  family: "all",
  controls: {},
};

// ------------------------------------------------------------------ formatting

function fmtUtc(iso) {
  if (!iso) return "not recorded";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

function fmtGiB(bytes) {
  return bytes == null ? "not recorded" : `${(bytes / 2 ** 30).toLocaleString("en-US", { maximumFractionDigits: 1 })} GiB`;
}

function fmtNum(v, digits) {
  return v == null ? "–" : v.toLocaleString("en-US", { maximumFractionDigits: digits });
}

function fmtPct(share) {
  return `${(share * 100).toFixed(1)}%`;
}

// Signed growth; a missing value is a dash, never "+–".
function plusBytes(v) {
  return v == null ? "–" : `+${fmtBytes(v)}`;
}

function plusPct(v) {
  return v == null ? "–" : `+${fmtNum(v, 1)}%`;
}

// Signature size of a point: the mean over the run's signatures, with the observed range when
// the size varies (ECDSA DER and hybrids), e.g. "70.6 B (range 70–72 B)".
function fmtMeanSig(pt, short) {
  const varies = pt.sig_bytes_min != null && pt.sig_bytes_max != null && pt.sig_bytes_min !== pt.sig_bytes_max;
  if (!varies) return fmtBytes(pt.sig_bytes);
  const range = `${fmtInt(pt.sig_bytes_min)}–${fmtInt(pt.sig_bytes_max)}`;
  return short ? `${fmtBytes(pt.sig_bytes)} (${range})` : `mean ${fmtBytes(pt.sig_bytes)} (range ${range} B)`;
}

function fmtAxisMs(v) {
  return v.toLocaleString("en-US", { maximumFractionDigits: 4 });
}

function runOptionLabel(r) {
  const parts = [r.run_id];
  if (r.sample) parts.push("SAMPLE DATA, not measurements");
  else {
    if (r.created) parts.push(fmtUtc(r.created));
    if (r.profile) parts.push(`${r.profile} profile`);
  }
  if (!r.complete) parts.push(`incomplete: ${r.incomplete_reasons.join("; ")}`);
  return parts.join(" · ");
}

// ------------------------------------------------------------------ toggle groups

// A row of buttons of which exactly one is pressed (aria-pressed), e.g. Sign / Verify.
function toggleGroup(label, attr, options, current, onPick) {
  const group = el("div", { class: "seg-toggle", role: "group", "aria-label": label },
    el("span", { class: "seg-label", "aria-hidden": "true", text: label }));
  for (const [value, text] of Object.entries(options)) {
    const b = el("button", { type: "button", [`data-${attr}`]: value, "aria-pressed": String(value === current), text });
    b.addEventListener("click", () => {
      for (const o of $$("button", group)) o.setAttribute("aria-pressed", String(o === b));
      onPick(value);
    });
    group.append(b);
  }
  return group;
}

function setupControls() {
  results.controls.op = toggleGroup("Time shown", "op", OPERATIONS, results.op, (v) => {
    results.op = v;
    renderSizeSpeed();
  });
  results.controls.fileOp = toggleGroup("Operation", "fsop", { sign: "Sign", verify: "Verify" }, results.fileOp, (v) => {
    results.fileOp = v;
    renderFilesize();
  });
  const select = el("select", { id: "bloat-file" });
  select.addEventListener("change", () => {
    results.bloatFile = select.value;
    renderBloat();
  });
  results.controls.bloat = el("div", { class: "ctl" }, el("label", { for: "bloat-file", text: "Input file" }), select);
}

// ------------------------------------------------------------------ loading

function wireResults() {
  setupControls();
  $("#results-run").addEventListener("change", (e) => loadRun(e.target.value));
  for (const b of $$("#standards .family-filter button")) {
    b.addEventListener("click", () => {
      results.family = b.dataset.family;
      for (const o of $$("#standards .family-filter button")) o.setAttribute("aria-pressed", String(o === b));
      filterStandards();
    });
  }
}

// First visit (and every later visit until it has succeeded): the algorithm list with the
// palette, then the runs, then the default run, which the server picks (newest complete real
// run, else the newest real run, else the sample).
async function resultsShown() {
  if (!results.standards && !results.standardsLoading) loadStandards(); // retried on every visit
  if (results.loading || results.ready) return;
  if (!results.wired) {
    results.wired = true;
    wireResults();
  }
  results.loading = true;
  const token = ++results.token;
  setResultsBusy(true);
  showResultsError("");
  try {
    const catalogue = await api("GET", "/api/algorithms");
    results.algorithms = catalogue.algorithms;
    results.palette = catalogue.families;
    renderStandards();
  } catch (err) {
    return abandonLoad(token, `Could not load the algorithm list: ${err.message}`);
  }
  try {
    results.runs = (await api("GET", "/api/results/runs")).runs;
  } catch (err) {
    return abandonLoad(token, `Could not list the benchmark runs: ${err.message}`);
  }
  fillRuns();
  if (!results.runs.length) {
    results.loading = false;
    if (token === results.token) {
      showResultsError("No benchmark results found. Run `pqc-pdf bench` to create a run.");
      setResultsBusy(false);
    }
    return;
  }
  results.ready = true;
  results.loading = false;
  if (token === results.token) loadRun(null);
}

function abandonLoad(token, message) {
  results.loading = false; // the next visit of the view tries again
  if (token === results.token) showResultsError(message);
  setResultsBusy(false);
}

function setResultsBusy(busy) {
  $("#view-results").setAttribute("aria-busy", String(busy));
}

function showResultsError(text) {
  $("#results-error").textContent = text;
}

function fillRuns() {
  const select = $("#results-run");
  select.replaceChildren(...results.runs.map((r) => el("option", { value: r.run_id, text: runOptionLabel(r) })));
  select.disabled = results.runs.length === 0;
}

async function loadRun(runId) {
  const token = ++results.token;
  const view = $("#view-results");
  setResultsBusy(true);
  showResultsError("");
  try {
    const data = await api("GET", runId ? `/api/results?run=${encodeURIComponent(runId)}` : "/api/results");
    if (token !== results.token) return;
    results.payload = data;
    view.dataset.run = data.run.run_id;
    $("#results-run").value = data.run.run_id;
    renderResults();
  } catch (err) {
    if (token !== results.token) return;
    results.payload = null;
    delete view.dataset.run;
    renderResults();
    showResultsError(`Could not load ${runId ? `run ${runId}` : "the default run"}: ${err.message}`);
  } finally {
    if (token === results.token) setResultsBusy(false);
  }
}

async function loadStandards() {
  results.standardsLoading = true;
  $("#standards-error").textContent = "";
  try {
    results.standards = await api("GET", "/static/standards.json");
    renderStandards();
  } catch (err) {
    $("#standards-error").textContent = `Could not load the standards table: ${err.message}`;
  } finally {
    results.standardsLoading = false;
  }
}

// ------------------------------------------------------------------ run header

function renderRunHeader() {
  const p = results.payload;
  const meta = $("#run-meta");
  const missing = $("#run-missing");
  $("#results-sample").hidden = !(p && p.run.sample);
  if (!p) {
    meta.replaceChildren();
    missing.replaceChildren();
    missing.hidden = true;
    return;
  }
  const r = p.run;
  const machine = [r.machine_model, r.cpu].filter(Boolean).join(" · ") || "not recorded";
  const rows = [
    ["Run", r.run_id],
    ["Date", r.sample ? "none (generated sample)" : fmtUtc(r.created)],
    ["Profile", r.profile || "not recorded"],
    ["Machine", machine],
    ["Cores · memory", `${r.cores ?? "–"} cores · ${fmtGiB(r.memory_bytes)}`],
    ["OS", r.os || "not recorded"],
  ];
  if (r.sample) rows.splice(3, 3, ["Machine", "none: FAKE values from the sample generator"]);
  meta.replaceChildren(...rows.map(([k, v]) => el("div", {}, el("dt", { text: k }), el("dd", { text: v }))));
  const lines = [];
  if (p.missing_algorithms.length) {
    lines.push(el("p", {}, el("strong", { text: "Not in this run: " }), p.missing_algorithms.join(", ")));
  }
  if (p.incomplete_reasons.length) {
    const why = p.incomplete_reasons.join("; ");
    lines.push(el("p", {}, el("strong", { text: "Incomplete run: " }),
      p.missing_files.length ? `${why}. The charts that need the missing files show no data.` : `${why}.`));
  }
  missing.replaceChildren(...lines);
  missing.hidden = lines.length === 0;
}

// ------------------------------------------------------------------ charts

function chartHost(id) {
  return $(`#results-charts [data-chart="${id}"]`);
}

// Why a chart is empty: its CSV is missing from the run, or no run is loaded.
function emptyReason(id) {
  const p = results.payload;
  if (!p) return "No run loaded.";
  if (p.missing_files.includes(RESULT_FILES[id])) return `No data: ${RESULT_FILES[id]} is not in this run.`;
  return "";
}

function familyLegend(families) {
  const palette = results.palette;
  return families.map((f) => ({ kind: "point", shape: FAMILY_SHAPES[f], color: palette[f], label: RESULT_FAMILIES[f] || f }));
}

function renderSizeSpeed() {
  const p = results.payload;
  const op = results.op;
  const points = p ? p.size_speed : [];
  const noun = OPERATION_NOUNS[op];
  const families = [...new Set(points.map((pt) => pt.family))];
  const marks = points.map((pt) => {
    const t = pt[op] || {};
    return {
      label: pt.algorithm,
      key: pt.algorithm,
      text: pt.algorithm,
      data: { label: pt.algorithm, x: pt.sig_bytes, y: t.median_ms },
      readout: `${pt.algorithm} (${RESULT_FAMILIES[pt.family] || pt.family}): signature ${fmtMeanSig(pt)}; ` +
        `median ${noun} ${fmtMs(t.median_ms)} (p5 ${fmtMs(t.p5_ms)}, p95 ${fmtMs(t.p95_ms)}, n = ${fmtNum(t.n, 0)}).`,
      row: [pt.algorithm, RESULT_FAMILIES[pt.family] || pt.family, fmtMeanSig(pt, true), fmtMs(t.median_ms), fmtMs(t.p5_ms), fmtMs(t.p95_ms), fmtNum(t.n, 0)],
      shapes: [{ type: "point", x: pt.sig_bytes, y: t.median_ms, shape: FAMILY_SHAPES[pt.family], color: results.palette[pt.family] }],
    };
  });
  Charts.render(chartHost("size-speed"), {
    id: "size-speed",
    scope: p ? p.run.run_id : null,
    title: "Signature size against time",
    summary: `One point per algorithm: further right is a larger signature, higher is a slower ${noun}. ` +
      "Both axes are logarithmic; each time is the median of n runs (exp1_summary.csv).",
    sample: p && p.run.sample,
    controls: [results.controls.op],
    legend: familyLegend(families),
    empty: emptyReason("size-speed"),
    columns: [
      { label: "Algorithm" }, { label: "Family" }, { label: "Signature (mean, range)", num: true },
      { label: `Median ${noun}`, num: true }, { label: "p5", num: true }, { label: "p95", num: true }, { label: "n", num: true },
    ],
    panels: [{
      key: "all",
      plot: {
        caption: `Signature size against median ${noun} time, one point per algorithm`,
        x: { type: "log", label: "Mean signature size (bytes, log scale)" },
        y: { type: "log", label: `Median ${noun} time (ms, log scale)`, tickFmt: fmtAxisMs },
        marks, aspect: (w) => (w < 640 ? 0.95 : 0.5), minRows: 18, maxRows: 34,
      },
    }],
  });
}

function renderBloat() {
  const p = results.payload;
  const rows = p ? p.bloat : [];
  const files = [...new Set(rows.map((b) => b.input_file))];
  const select = $("#bloat-file", results.controls.bloat);
  if (!files.includes(results.bloatFile)) results.bloatFile = files[0] || null;
  select.replaceChildren(...files.map((f) => el("option", { value: f, text: f })));
  if (results.bloatFile) select.value = results.bloatFile;
  const shown = rows.filter((b) => b.input_file === results.bloatFile);
  const algs = [...new Set(shown.map((b) => b.algorithm))];
  const encodings = ["base64", "binary"];
  const original = shown.length ? shown[0].original_bytes : null;
  const marks = shown.map((b) => ({
    label: b.algorithm,
    key: `${b.algorithm}|${b.encoding}`,
    data: { label: b.algorithm, encoding: b.encoding, added: b.added_bytes },
    noteLabel: `${b.algorithm} (${b.encoding})`,
    valueText: plusBytes(b.added_bytes),
    readout: `${b.algorithm}, ${b.encoding}: ${plusBytes(b.added_bytes)} added to the ${fmtBytes(b.original_bytes)} file ` +
      `(${plusPct(b.bloat_pct)}); the signed file verifies as ${b.verify_status}.`,
    row: [b.algorithm, b.encoding, plusBytes(b.added_bytes), plusPct(b.bloat_pct), b.verify_status],
    shapes: [{ type: "bar", cat: b.algorithm, slot: Math.max(encodings.indexOf(b.encoding), 0), to: b.added_bytes, cls: `enc-${b.encoding}`, value: true }],
  }));
  Charts.render(chartHost("bloat"), {
    id: "bloat",
    scope: p ? p.run.run_id : null,
    title: "PDF growth after signing",
    summary: `Bytes the signature update adds to ${results.bloatFile || "the input file"}` +
      `${original == null ? "" : ` (${fmtBytes(original)} before signing)`}, with the signature stored as Base64 text or as a binary stream (exp3_pdf_bloat.csv).`,
    sample: p && p.run.sample,
    controls: files.length ? [results.controls.bloat] : [],
    legend: [
      { kind: "bar", cls: "enc-base64", label: "Base64 text in /Info" },
      { kind: "bar", cls: "enc-binary", label: "Binary stream object" },
    ],
    empty: emptyReason("bloat"),
    columns: [{ label: "Algorithm" }, { label: "Encoding" }, { label: "Added", num: true }, { label: "Growth", num: true }, { label: "Verify" }],
    panels: [{
      key: results.bloatFile || "none",
      plot: {
        caption: `Bytes added by signing ${results.bloatFile || ""}, Base64 against binary, per algorithm`,
        x: { type: "linear", label: "Bytes added by signing", tickFmt: fmtCompact },
        y: { type: "band", categories: algs, slots: encodings.length },
        marks,
      },
    }],
  });
}

function renderRejections() {
  const p = results.payload;
  const sets = p ? Object.entries(p.rejections) : [];
  const colour = results.palette["ml-dsa"] || null;
  const top = Math.max(0, ...sets.flatMap(([, s]) => s.rows.map((r) => Math.max(r.count, r.model_expected_count))));
  const model = sets.length ? sets[0][1].model : "geometric";
  const panels = sets.map(([alg, s]) => ({
    key: alg,
    title: alg,
    stat: `mean ${s.mean.toFixed(2)} vs FIPS 204 expected ${fmtNum(s.expected, 4)}`,
    note: `${fmtInt(s.samples)} signatures measured. The model expects ${fmtNum(s.model_tail_count, 2)} signatures beyond k = ${s.rows.length}.`,
    plot: {
      caption: `${alg}: signatures per number of signing attempts, measured bars and model line`,
      x: { type: "band", label: "Attempts per signature (k)", categories: s.rows.map((r) => r.k), tickFmt: String },
      y: { type: "linear", label: "Signatures", max: top },
      aspect: 0.62, minRows: 12, maxRows: 20,
      marks: s.rows.map((r) => ({
        label: alg,
        key: `${alg}|${r.k}`,
        data: { label: alg, k: r.k, count: r.count, model: r.model_expected_count },
        readout: `${alg}, k = ${r.k}: ${fmtInt(r.count)} of ${fmtInt(s.samples)} signatures measured; the model expects ${fmtNum(r.model_expected_count, 1)}.`,
        row: [alg, r.k, fmtInt(r.count), fmtNum(r.model_expected_count, 1)],
        shapes: [{ type: "bar", cat: r.k, to: r.count, color: colour }],
      })),
      overlays: [{ cls: "model", dots: true, points: s.rows.map((r) => [r.k, r.model_expected_count]) }],
    },
  }));
  Charts.render(chartHost("rejections"), {
    id: "rejections",
    scope: p ? p.run.run_id : null,
    title: "ML-DSA signing attempts",
    summary: "How many attempts the ML-DSA signing loop needed per signature (FIPS 204, Algorithm 7). " +
      "Bars are measured counts; the line is a model, not a measurement (exp1_mldsa_rejections.csv).",
    sample: p && p.run.sample,
    legend: [
      { kind: "bar", color: colour, label: "Measured signatures" },
      { kind: "line", cls: "model", label: `Model: ${model}` },
    ],
    empty: emptyReason("rejections"),
    columns: [{ label: "Parameter set" }, { label: "k", num: true }, { label: "Measured", num: true }, { label: "Model", num: true }],
    panels,
  });
}

// "the 100KB, 5MB and 50MB documents" from the file labels of the panels present in the run.
function sizesText(labels) {
  if (!labels.length) return "the documents of the run";
  const list = labels.length > 1 ? `${labels.slice(0, -1).join(", ")} and ${labels.at(-1)}` : labels[0];
  return `the ${list} ${labels.length > 1 ? "documents" : "document"}`;
}

function renderFilesize() {
  const p = results.payload;
  const op = results.fileOp;
  const rows = (p ? p.filesize : []).filter((f) => f.operation === op);
  const files = [...new Map(rows.map((f) => [f.file_label, f.file_bytes])).entries()].sort((a, b) => (a[1] ?? 0) - (b[1] ?? 0));
  const noun = OPERATION_NOUNS[op];
  const panels = files.map(([label, bytes]) => {
    const inFile = rows.filter((f) => f.file_label === label);
    return {
      key: label,
      title: `${label} file`,
      stat: bytes == null ? "" : `${fmtBytes(bytes)}`,
      plot: {
        caption: `Median ${noun} time of a ${label} file per algorithm and mode, split into hashing and the library call`,
        x: { type: "linear", label: `Median ${noun} time (ms)`, tickFmt: fmtAxisMs },
        y: { type: "band", categories: inFile.map((f) => `${f.algorithm} · ${f.mode}`), slots: 2 },
        marks: inFile.map((f) => {
          const name = `${f.algorithm} · ${f.mode}`;
          const total = f.t_total_ms;
          const share = f.hash_share;
          // The bar is the median total, split by the median share of hashing in each run.
          const shapes = share == null
            ? [{ type: "bar", cat: name, to: total, cls: "part-unknown", value: true }]
            : [
              { type: "bar", cat: name, from: 0, to: total * share, cls: "part-hash" },
              { type: "bar", cat: name, from: total * share, to: total, cls: "part-crypto", value: true },
            ].filter((b, i) => i === 1 || share > 0);
          if (f.t_read_ms != null) shapes.push({ type: "bar", cat: name, slot: 1, size: 0.55, from: 0, to: f.t_read_ms, cls: "part-read" });
          // pure and hash-slh-dsa hash the document inside the library call: no separate share
          const split = share != null
            ? `application hashing is a median ${fmtPct(share)} of each ${noun}`
            : f.mode === "app-prehash"
              ? "the application hashing share is not recorded"
              : "no separate application hashing (the library hashes the document inside the call)";
          return {
            label: name,
            key: `${label}|${name}`,
            data: { label: name, file: label, total, share, read: f.t_read_ms },
            valueText: fmtMs(total),
            readout: `${name}, ${label} file: median total ${fmtMs(total)}; ${split}. ` +
              `Medians of the parts: application hashing ${fmtMs(f.t_hash_ms)}, library call ${fmtMs(f.t_crypto_ms)}, ` +
              `reading the file ${fmtMs(f.t_read_ms)} (not in the total); n = ${fmtNum(f.n, 0)}.`,
            row: [name, label, fmtMs(total), share == null ? "–" : fmtPct(share), fmtMs(f.t_hash_ms), fmtMs(f.t_crypto_ms), fmtMs(f.t_read_ms), fmtNum(f.n, 0)],
            shapes,
          };
        }),
      },
    };
  });
  Charts.render(chartHost("filesize"), {
    id: "filesize",
    scope: p ? p.run.run_id : null,
    title: "Document size and signing time",
    summary: `Median total ${noun} time for ${sizesText(files.map(([label]) => label))} (exp2_filesize_impact.csv). Each bar is ` +
      `the median total, split by the median share of application hashing in each ${noun}. Each panel has its own time axis.`,
    sample: p && p.run.sample,
    controls: [results.controls.fileOp],
    legend: [
      { kind: "bar", cls: "part-hash", label: "Application hashing (app-prehash)" },
      { kind: "bar", cls: "part-crypto", label: "Library sign or verify call" },
      { kind: "bar", cls: "part-read", thin: true, label: "Reading the file (median, not in the total)" },
    ],
    notes: [
      "In pure and hash-slh-dsa modes the library hashes the document itself, so that time is inside the library call.",
      "The table lists the median total, the median hashing share and, separately, the median of each part; medians of the parts need not add up to the median total.",
    ],
    empty: emptyReason("filesize"),
    columns: [
      { label: "Algorithm · mode" }, { label: "File" }, { label: "Median total", num: true },
      { label: "Median application-hashing share", num: true }, { label: "Median application hashing", num: true },
      { label: "Median library call", num: true }, { label: "Median read", num: true }, { label: "n", num: true },
    ],
    panels,
  });
}

function renderResults() {
  renderRunHeader();
  renderSizeSpeed();
  renderBloat();
  renderRejections();
  renderFilesize();
}

// ------------------------------------------------------------------ standards

function sourceRef(id) {
  const i = results.standards.sources.findIndex((s) => s.id === id);
  return i < 0 ? id : `[${i + 1}]`;
}

function citation(part) {
  return el("span", { class: "cite", text: `Source ${sourceRef(part.source)} · ${part.confidence}` });
}

function standardsRow(a) {
  const fact = results.standards.algorithms[a.name];
  const etsi = fact.etsi_ades;
  const cnsa = fact.cnsa2;
  const etsiCell = el("td", { class: "etsi" },
    el("span", { class: `chip ${ETSI_CLASSES[etsi.status] || "none"}`, text: etsi.status }),
    el("span", { class: "fact-note", text: etsi.note }));
  if (etsi.qualifier) etsiCell.append(el("span", { class: "fact-note qualifier" }, el("strong", { text: "Qualifier: " }), etsi.qualifier));
  etsiCell.append(citation(etsi));
  const rfcCell = el("td", { class: "rfcs" });
  if (!fact.rfcs.length) rfcCell.append(el("span", { class: "fact-note", text: "None listed" }));
  for (const rfc of fact.rfcs) {
    rfcCell.append(el("span", { class: "rfc" }, el("strong", { text: `RFC ${rfc.number}` }), ` ${rfc.title}`,
      el("span", { class: "fact-note", text: rfc.note })));
  }
  const cnsaCell = el("td", { class: "cnsa" }, el("span", { class: `fit fit-${cnsa.fit.replace(/\s+/g, "-")}`, text: cnsa.fit }));
  if (cnsa.derived) cnsaCell.append(el("span", { class: "tag", text: "derived" }));
  cnsaCell.append(el("span", { class: "fact-note", text: cnsa.note }), citation(cnsa));
  const noteCell = el("td", { class: "note" }, el("span", { text: fact.note }));
  if (fact.project_fact) {
    noteCell.append(el("span", { class: "fact-note project" }, el("strong", { text: "Project fact: " }), fact.project_fact.text),
      citation(fact.project_fact));
  }
  const level = a.nist_level == null ? "no NIST category" : `NIST category ${a.nist_level}`;
  return el("tr", { "data-alg": a.name, "data-family": a.family, class: `family-${a.family}` },
    el("th", { scope: "row", class: "alg" }, a.name,
      el("span", { class: "family" }, el("span", { class: "fam-dot", "aria-hidden": "true" }), `${RESULT_FAMILIES[a.family] || a.family} · ${level}`)),
    etsiCell, rfcCell, cnsaCell, noteCell);
}

function renderStandards() {
  if (!results.standards || !results.algorithms.length) return; // drawn once both have arrived
  const body = $("#standards-table tbody");
  body.replaceChildren(...results.algorithms.filter((a) => results.standards.algorithms[a.name]).map(standardsRow));
  $("#standards-sources").replaceChildren(...results.standards.sources.map((s) =>
    el("li", {}, el("span", { class: "src-name", text: s.name }), el("cite", { text: s.url_text }))));
  paintFamilyDots();
  filterStandards();
}

// Family markers use the palette of /api/algorithms, the same colours as the charts.
function paintFamilyDots() {
  const palette = results.palette;
  for (const dot of document.querySelectorAll("#standards-table tbody .fam-dot")) {
    const colour = palette[dot.closest("tr").dataset.family];
    dot.style.background = colour || "";
    dot.hidden = !colour;
  }
}

function filterStandards() {
  for (const tr of $$("#standards-table tbody tr")) {
    tr.hidden = results.family !== "all" && tr.dataset.family !== results.family;
  }
}
