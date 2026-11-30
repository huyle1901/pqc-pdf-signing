# S10 — Results and standards dashboard Implementation Plan

**Goal:** Show the measured benchmark results and the standards position of each algorithm inside the app, offline and interactive, so the presenter can answer "which one should I use, and why" from real data.

**Architecture:** A pure-Python module, `results_view.py`, picks a run directory and reads its CSVs through `csv_schema`. It returns JSON-ready chart series and computes nothing that is not already in the CSVs, apart from medians, counts and the geometric model curve. A static `standards.json`, keyed by registry name, holds the standards facts. A test checks its keys against `algorithms.ALGORITHMS`. A new "Results" view in `results.js` draws hand-written SVG charts through one shared chart helper; each chart has a hover/focus readout and a table view of the same series. Routes stay thin in `app.py`.

**Tech Stack:** Python 3.12, csv_schema, FastAPI, vanilla JS/SVG, Playwright, axe.

**Spec:** `docs/design/2026-11-29-demo-showcase-design.md` (S10, §5).

## Global Constraints

- Numbers come only from a real run's CSVs. The run id, date, profile and machine come from `env.json`, and they are shown on the view.
- `results/sample` (`run_id=SAMPLE-FAKE`) is used only when no real run exists. When it is used, it is labelled "SAMPLE DATA — not measurements" on every chart (project rule 3).
- An algorithm missing from a run, for example the RFC 10073 composite added after the latest run, is shown as "not in this run". It is never filled with numbers from anywhere else.
- Standards facts come only from the local research report. Secondary claims are tagged. Each fact has a source.
- Offline: no chart library, no external requests. The family palette is shared with `plot_generator`, with one source of the colours: the Python module serves them to the UI.
- Accessibility: every chart has a text or table alternative; hover readouts are also available by keyboard focus; axe shows no serious or critical issues; contrast is AA.
- 100 % Python coverage (CI gate 95 %). e2e tests assert the DOM against the API JSON. No tool-attribution wording.

## Review Focus

1. Run selection when several runs exist or a run is incomplete (missing CSV): pick the newest complete run and say which one. A half-written run must not crash the view.
2. Log-scale charts with zero or empty values (verify time of 0, empty sig_bytes for keygen rows): no NaN or Infinity in the SVG.
3. The rejection histogram uses the measured counts and the geometric model P(k) = (1−p)^(k−1)·p with p = 1/E[k] from FIPS 204. The model is labelled as a model.
4. A table view and the chart show identical numbers, because both are built from one series.
5. An unknown `run` query parameter → 404. A traversal attempt (`../`) → 404.

---

### Task 1: Results data module and API

**Files:** Create `src/pqc_sign/results_view.py`. Modify `web/app.py` and `web/session.py` (only if state needs `results_available`). Tests: `tests/test_results_view.py` and `tests/test_web_api.py`.

**Interfaces:**
- `list_runs(results_dir: Path) -> list[dict]`: each entry is `{run_id, created, profile, complete: bool, sample: bool}`, newest first. A run is complete when it has env.json and every CSV in `csv_schema.SCHEMAS` that exp1/exp3 need.
- `load_run(results_dir: Path, run_id: str | None) -> dict`. Returns `{run, families: {family: colour}, size_speed: [...], operations: [...], rejections: {...}, filesize: [...], bloat: [...], missing_algorithms: [...]}`.
  - `size_speed`: one point per algorithm with `sig_bytes`, `pk_bytes`, sign/verify/keygen `median_ms`, `p5`, `p95`, `n` and `family`.
  - `rejections`: for each ML-DSA set, a histogram of iteration counts (k → count), `samples`, `mean`, `expected` (FIPS 204 Table 1 from `rejection.EXPECTED_ITERATIONS`) and `model` (the geometric pmf for the same k range).
  - `filesize`: the exp2 median `t_total_ms` and the read, hash and crypto split per algorithm, mode and file label.
  - `bloat`: exp3 `added_bytes` and `bloat_pct` per algorithm and encoding.
  - `missing_algorithms`: core registry names absent from the run.
- `run_id` must match a listed run, otherwise raise `KeyError` (→ 404). The default is the newest complete real run, then the sample.
- Family colours: move the palette in `plot_generator` to one constant, and use it from both places.
- Routes: `GET /api/results/runs` and `GET /api/results?run=<id>`.

Tests:
- [ ] `test_default_run_is_newest_complete_real_run`
- [ ] `test_incomplete_run_is_listed_but_not_default`
- [ ] `test_sample_used_only_without_real_runs_and_flagged`
- [ ] `test_size_speed_matches_exp1_summary_medians`
- [ ] `test_rejection_model_is_geometric_with_fips_mean`
- [ ] `test_missing_algorithms_reported`
- [ ] `test_unknown_or_traversal_run_404`
- [ ] `test_palette_single_source`
- [ ] `test_no_nan_or_inf_in_payload`

Steps: RED → implement → GREEN → commit `feat: results data module and API`.

### Task 2: Standards panel data

**Files:** Create `src/pqc_sign/web/static/standards.json`. Tests: `tests/test_static_content.py`.

- Per registry algorithm, record:
  - NIST category (from the registry);
  - ETSI TS 119 312 V2.1.1 status for AdES: "recommended", "not listed" (e.g. 128-bit SLH-DSA), "excluded" (HashML-DSA, or HashSLH-DSA in CAdES/PAdES/XAdES) or "legacy" (RSA below 3000 bits, phased out after 2026);
  - RFCs (9881/9882 ML-DSA; 9814/9909 SLH-DSA; 10073/10082 composite);
  - CNSA 2.0 fit (ML-DSA-87 only; SLH-DSA excluded);
  - a one-line note.

  Every claim cites a source and carries a `confidence` field. Read `reports/Nghiên cứu ML DSA SLH DSA.md` locally; the report is not committed.
- The simplified hybrid is flagged "not an RFC 10073 encoding; protocol-level hybrid as ETSI §6.4 allows".
- Tests:
  - [ ] `test_standards_cover_every_registry_algorithm_exactly`
  - [ ] `test_standards_schema_sources_confidence`

Commit: `feat: standards facts per algorithm`.

### Task 3: Results view

**Files:** Create `static/results.js` and `static/charts.js` (one shared SVG chart helper: log/linear scales, axes, ticks, points/bars, focusable marks with a readout, legend, and a table view generated from the same series). Modify `index.html`, `styles.css`, `app.js` (nav) and `keys.js` (one new action, "B" for Benchmarks results, added to the table so the README sync test forces the README update). Tests: `tests/e2e/test_results.py`, plus additions to `tests/e2e/test_a11y.py`.

- Charts:
  1. Size–speed map: a log–log scatter of signature bytes against sign median ms, coloured by family, with a toggle for verify/keygen.
  2. ML-DSA rejection histogram: measured bars with the geometric-model line, one panel per set, showing mean against the FIPS 204 expectation.
  3. Document-size impact: grouped bars of exp2 total time per file size with the read/hash/crypto split.
  4. PDF growth: exp3 added bytes per algorithm, base64 against binary.
- Standards panel: a table with one row per algorithm, filterable by family. It shows the ETSI status chip, RFCs, CNSA fit and a note; tags and sources are shown on focus or hover and also in plain text.
- A run picker lists the runs (sample flagged). A run header shows the run id, date, profile and machine from env.json, plus the "not in this run" list.
- Tests:
  - [ ] `test_results_charts_match_api`: mark counts and readout values equal the JSON; table rows equal the chart marks.
  - [ ] `test_sample_banner_when_only_sample`
  - [ ] `test_run_picker_switches_data`
  - [ ] `test_standards_panel_rows_match_json`
  - [ ] `test_results_keyboard_readout`
  - [ ] `test_axe_results_view`
- Screenshots at 3 viewports, reviewed.

Commit: `feat: results and standards dashboard view`.

### Task 4: Real-browser pass and docs

- Check in Chrome on this Mac:
  - the run picker;
  - every chart, by mouse and by keyboard;
  - the table views;
  - stage mode;
  - 390 px width;
  - the sample-only case (a temporary results dir).
- Each bug gets a failing test first, then a `fix:` commit.
- Update the README (Results view), `docs/architecture.md` and `AGENTS.md`. Commit: `docs: results and standards dashboard (S10)`.
