# S8 — Presenter experience Implementation Plan

**Goal:** Make the demo easy to record and present. Every screen has meaningful sample content from the first click, an opening "Why now" timeline sets the context, a keyboard-driven stage mode works on a projector, and a visual and accessibility pass makes it look finished.

**Architecture:** Sample documents are generated deterministically by `fixtures.py` (one function per document kind) and exposed by `DemoSession.samples()` / `load_sample(id)`. Repeatable recordings use a persistent "recording keys" store, so Alice's key and certificate survive a reset. The "Why now" content is one static JSON data file rendered by a small `whynow.js`, so dates and sources live in one place. Stage mode and shortcuts form one keyboard module, `keys.js`, with a single action table that also drives the `?` overlay. The visual pass changes design tokens in `styles.css :root` first and components second. An automated accessibility check (axe-core via `axe-playwright-python`, dev-only) runs in e2e.

**Tech Stack:** Python 3.12, pypdf/fpdf2 (fixtures), FastAPI, vanilla JS/CSS, Playwright, axe-playwright-python (dev).

**Spec:** `docs/design/2026-11-29-demo-showcase-design.md` (S8 and §5). Decisions: English UI; no auto-play; the user records the demo by driving the app; sample data is provided.

## Global Constraints

- Offline. No external requests at runtime (a test enforces this). No frameworks, no build step.
- Sample data is clearly labelled as sample data in the UI and in file metadata (`/Producer` or `/Subject` "PQC Notary sample").
- Facts in "Why now" carry their date and source. A claim the research marked as secondary-source is worded as such. No invented dates.
- Shortcuts never fire while focus is in an input, select or textarea, or while a modifier key is held.
- Reduced motion is respected. Contrast meets WCAG AA. Every control has an accessible name. Checked at 1280×720, 1920×1080 and 390 px.
- 100 % Python coverage stays (CI gate 95 %). Behaviour is covered by e2e tests that assert against JSON and DOM. Fixes are test-first. No tool-attribution wording in any committed text.

## Review Focus

1. A shortcut fires while typing in the lab message box, or Space scrolls and advances at the same time. Expected: neither happens (Task 3).
2. Loading a sample mid-story leaves stale signed, tampered or shadowed documents from the previous file. Expected: a clean story (Task 1).
3. The "corrupted" and "non-PDF" samples crash or show raw library errors. Expected: the same clear inline error as an upload (Task 1).
4. Stage mode at 1280×720 hides the active step or the seal. Expected: the active step and verdict are visible without scrolling (Task 3).
5. Recording keys persist across "Start over" but must never leak secret keys through the API. Expected: only the public key and fingerprint are exposed (Task 1).

---

### Task 1: Demo dataset and recording keys

**Files:** Modify `src/pqc_sign/fixtures.py`, `src/pqc_sign/web/session.py`, `src/pqc_sign/web/app.py`, `static/index.html`, `static/app.js`. Tests: `tests/test_fixtures.py`, `tests/test_web_session.py`, `tests/test_web_api.py`, `tests/e2e/test_samples.py`.

**Interfaces:**
- `fixtures.SAMPLES: dict[str, SampleSpec]`. Each `SampleSpec` has id, title, description, kind ("pdf" | "invalid") and a builder. The ids are `contract`, `invoice`, `report` (multi-page, at least 5 pages with real text), `signed` (the contract pre-signed by a fixed "Previous signer" key: UNTRUSTED unless re-signed), `corrupted` (a truncated PDF that fails to parse) and `not-a-pdf` (plain text).
- Builders are deterministic: the same bytes on every call. A test checks this, except for `signed`, which is cached once per process.
- `DemoSession.samples() -> list[{id, title, description, kind}]`.
- `DemoSession.load_sample(id)` goes through the exact same validation path as `upload()`, so corrupted and not-a-pdf give the same `ValueError` messages as uploads. A valid sample clears derived documents like `create_contract`. `state()` exposes `source_sample` (the id or null).
- Recording keys: `DemoSession(recording=True)` (CLI `pqc-pdf ui --recording`) stores Alice's key pair and certificate per algorithm under the workspace `keys/` directory with mode 0600. `keygen` reuses them, so fingerprints are identical across resets and restarts. The API never returns secret keys (a test scans every JSON response for the secret-key bytes).
- Routes: `GET /api/samples` and `POST /api/sample/{id}` (unknown id → 404).

- [ ] Step 1, tests:
  - `test_samples_are_deterministic`
  - `test_each_sample_kind_behaves` (contract: shadow supported; report: at least 5 pages of text; signed: UNTRUSTED then VALID after re-signing; corrupted and not-a-pdf: the upload error messages)
  - `test_load_sample_clears_derived_documents`
  - `test_recording_keys_survive_reset_and_restart`
  - `test_no_secret_key_in_any_response`
  - e2e `test_sample_picker_story`
- [ ] Step 2: RED. Step 3: implement. Step 4: GREEN. Step 5: commit `feat: sample documents and repeatable recording keys`.

### Task 2: "Why now" opening view

**Files:** Create `static/whynow.json` and `static/whynow.js`. Modify `index.html`, `styles.css` and `app.js` (nav only). Tests: `tests/e2e/test_whynow.py`, `tests/test_static_content.py`.

- Data: an ordered list of `{date: "YYYY-MM-DD" | "YYYY", title, detail, source: {name, id_or_url_text}, confidence: "primary" | "secondary"}`.
- Content comes from the project research, read `reports/Nghiên cứu ML DSA SLH DSA.md` locally; it is not committed. Required entries:
  - FIPS 204/205 (2024-08-13).
  - RFC 9881/9882 (ML-DSA in X.509/CMS) and RFC 9814/9909 (SLH-DSA).
  - ETSI TS 119 312 V2.1.1 (2026-06): ML-DSA recommended for AdES; recommended hybrid ECDSA P-256/P-384 + ML-DSA-65.
  - NIST IR 8547 final (2026-10-27): quantum-vulnerable signatures deprecated after 2030 and disallowed after 2035. Mark it secondary where the research says so.
  - RFC 10073 composite signatures (2026-11).
  - liboqs advisory GHSA-4v62-6gqr-8xw7 (2026-11-25), which this project blocks.
  - CNSA 2.0: software/firmware signing by 2030; web and cloud by 2033.
  - Chrome: Merkle Tree Certificates for a PQ web PKI (planned 2027).
- Sources are shown as plain text (no outbound links that load anything).
- It is the default view on first load. The other views stay one click or key away.
- Tests:
  - `test_whynow_json_schema_and_sorted` (sorted by date, every entry has a source, confidence in the allowed set)
  - e2e `test_whynow_renders_every_entry`
  - e2e `test_whynow_is_default_and_nav_works`
- [ ] TDD steps as above. Commit `feat: why-now timeline as the opening view`.

### Task 3: Stage mode and keyboard shortcuts

**Files:** Create `static/keys.js`. Modify `index.html`, `styles.css` and `app.js` (expose story actions through one action table instead of ad-hoc listeners). Tests: `tests/e2e/test_stage.py`.

- A single action table with `{key, label, run, enabled()}` drives both the key handler and the `?` overlay (so they never disagree):
  - S: toggle stage mode
  - Space or →: next story step (the first enabled step button in order)
  - ←: previous document tab
  - V: verify the shown document
  - R: start over (with an inline "press R again to confirm" within 3 s; no browser dialog)
  - 1–5: document tabs
  - C: compare
  - I: Inside view
  - W: Why now
  - ?: overlay
  - Esc: close the overlay or leave stage mode
- Stage mode: `body.stage` class, a larger type scale through tokens, one focus column (steps plus document and seal), report collapsible, and the Fullscreen API when available (it degrades silently). It persists in `localStorage` (wrapped in try/catch).
- Tests:
  - `test_shortcuts_drive_story` (Space through to VALID, V, 1–5 tabs)
  - `test_shortcuts_ignored_in_inputs`
  - `test_overlay_lists_every_action` (overlay rows == action table)
  - `test_stage_mode_layout_1280x720` (active step and seal inside the viewport)
  - `test_reset_needs_confirmation`
- [ ] TDD steps. Commit `feat: stage mode and keyboard shortcuts`.

### Task 4: Visual refresh and accessibility audit

**Files:** Modify `styles.css` (tokens first), `index.html`, `common.js`, `app.js` and `lab.js` only where a component needs it. Tests: `tests/e2e/test_a11y.py`. Dev dependency `axe-playwright-python`, with axe-core bundled so it runs offline.

- Refined palette and type scale as tokens.
- One orchestrated motion per verdict: the seal stamps in and the checklist items reveal in sequence, all CSS, with no motion under reduced-motion.
- Focus rings visible on every control. AA contrast for all text tokens; a unit test computes the contrast ratio of the token pairs from `styles.css`.
- Axe runs on each view (Why now, Live demo after VALID, Compare, Inside × 3) with no serious or critical violations.
- Screenshots at three viewports, reviewed.
- Tests:
  - `test_axe_no_serious_violations[view]`
  - `test_token_contrast_ratios`
  - `test_verdict_motion_respects_reduced_motion`
- [ ] Commit `style: visual refresh and accessibility pass`.

### Task 5: Real-browser pass and docs

- Chrome on this Mac (browser chosen by the user), then the case matrix:
  - samples × story;
  - keyboard-only run of the whole story;
  - stage mode at 1280×720 and 1920×1080;
  - 390 px;
  - reduced motion;
  - reload in stage mode;
  - typing in the lab inputs.
- Every bug becomes a failing test first, then a `fix:` commit.
- Docs: README demo walkthrough (recording workflow: `pqc-pdf ui --recording`, sample picker, stage mode, shortcuts), `docs/architecture.md` and `AGENTS.md`. Commit `docs: presenter experience (S8)`.
