# Design: Demo showcase upgrade (specs S7–S10)

- Date: 2026-11-29
- Scope: the demo web app, CLI and benchmark of `pqc-pdf-signing`, upgraded for the class
  presentation using the November 2026 research on ML-DSA (FIPS 204), SLH-DSA (FIPS 205),
  implementation attacks and standards status.
- Legend: **[Decided]** decided by the user; **[Proposed]** implementer's proposal awaiting
  approval; **[Open]** needs the user's answer before building.

## 1. Intent

The app already works and is tested (VALID / INVALID / UNTRUSTED story, checklist, notary CA,
compare table, benchmark figures). What it does not yet do is make the audience *see why*:
which bytes are signed, what happens inside ML-DSA and SLH-DSA when a signature is made, how
the results compare at a glance, and how the project lines up with the standards published in
2025–2026. The upgrade turns the demo into a guided, visual explanation that a lecturer can
probe, built on real computations rather than animations of made-up data.

## 2. Goals / non-goals / anti-goals

**Goals**
1. Apply the new findings: close the liboqs SLH-DSA short-signature over-read
   (GHSA-4v62-6gqr-8xw7, 2026-11-25) at our layer, validate against NIST ACVP vectors, and add
   an RFC 10073 composite signature checked against the RFC's own test vectors.
2. "Inside the algorithm" views driven by real signing runs (ML-DSA rejection gates,
   SLH-DSA hypertree path, PDF byte map) plus two attack scenes from recent papers.
3. A presenter experience: keyboard-driven stage mode, a sample-data set, an opening
   "why now" timeline, and a visual refresh for a projector.
4. Interactive results and standards dashboard inside the app, offline.
5. Every feature covered by unit tests and Playwright end-to-end tests; CI stays green.

**Non-goals**
- No framework rewrite, no build step, no network access at demo time.
- No claim of PAdES/CMS conformance (custom `/PQC_*` fields stay; RFC 9882 CMS-in-`/Sig` is
  mentioned in the report as the production path).
- No liboqs upgrade until 0.17.0 is released (project rule 1); the fix is applied in our code.

**Anti-goals**
- Visualisations that show invented numbers or animate a "typical" run instead of the actual one.
- Any regression in the existing story, tests or CSV contract.

## 3. Approaches

| Approach | Trade-off |
|---|---|
| **A. Incremental upgrade of the existing vanilla JS/FastAPI app** [Proposed] | Keeps the zero-build, offline, already-tested app; new views are new panels and endpoints. Limited by hand-written SVG/CSS for visuals. |
| B. Rewrite the front end in React + a chart library | Richer component ecosystem, but needs a build pipeline, vendored bundles for offline use, and re-testing everything; high risk a week before presenting. |
| C. Keep the app, put the new visuals only in slides | Cheapest, but loses the "live and real" effect, which is the point. |

Recommendation: **A** — the existing tests and design system carry over, and SVG is enough for
the hypertree, gate lights, byte map and charts.

## 4. Specs

### S7 — Standards conformance and hardening ("apply the new papers")
1. **Exact lengths.** ML-DSA and SLH-DSA verification accepts only the exact signature and
   public-key lengths of the parameter set (FIPS 204 §3.6.2; FIPS 205 Alg. 20 inputs). This
   prevents the liboqs 0.16.0 SLH-DSA over-read (GHSA-4v62-6gqr-8xw7) from being reachable
   through a crafted PDF. Regression tests feed 0..n-1 byte signatures to every SLH-DSA set.
2. **Property-based fuzzing** (Hypothesis) of `UnifiedSigner.verify`, key-file loading and
   `verify_bytes` on mutated PDFs: never raise, never crash, never `VALID` for mutated input.
3. **NIST ACVP known-answer tests.** Vendor a small excerpt of the public ACVP-Server
   `ML-DSA-sigVer-FIPS204` and `SLH-DSA-sigVer-FIPS205` vectors (and keyGen where liboqs
   exposes seeded keygen) and check our liboqs path accepts every valid vector and rejects
   every invalid one, including the context-string cases.
4. **RFC 10073 composite signature.** **[Decided]** *Add* `Composite-ML-DSA-65-ECDSA-P256`
   (`id-MLDSA65-ECDSA-P256-SHA512`, the ETSI TS 119 312 recommended PAdES hybrid) implemented
   exactly as RFC 10073 (Prefix `CompositeAlgorithmSignatures2025`, Label
   `COMPSIG-MLDSA65-ECDSA-P256-SHA512`, pre-hash SHA-512, signature = ML-DSA ‖ ECDSA,
   public key = ML-DSA ‖ uncompressed point) and verify the RFC's Appendix E test vector byte for
   byte. The existing `Hybrid-ECDSA-P256+ML-DSA-44` stays (CSV continuity) and is described as the
   "simplified, non-RFC encoding" hybrid.

### S8 — Presenter experience
1. **Stage mode** (`S` key or button): full-screen, larger type scale for a projector, one
   focus column; keyboard: Space/→ next step, ← back, V verify, R reset, 1–4 document tabs,
   C compare, `?` shortcut overlay.
2. **Demo dataset** **[Decided: no auto-play — the user records the demo video by driving the
   app]**: a ready-made set of realistic inputs so every screen has meaningful content from the
   first click — several sample documents (contract, invoice, multi-page report, an already
   signed file, a deliberately corrupted file, a non-PDF), selectable from the UI, plus seeded
   keys/certificates for repeatable recordings. Clearly labelled as sample data.
3. **Opening "Why now" screen**: dated timeline from the research — NIST IR 8547 final
   (2026-10-27: deprecate 2030, disallow 2035), CNSA 2.0 (2030 / 2033), ETSI TS 119 312
   (June 2026, ML-DSA recommended for AdES), Chrome PQ root store via Merkle Tree Certificates
   (2027) — each with its source.
4. **Visual refresh** guided by the design skills: refined palette and type, one orchestrated
   motion per verdict, accessibility audit (contrast, focus, reduced motion), checked at
   1280×720, 1920×1080 and 390 px.

### S9 — Inside the algorithm (real data)
1. **ML-DSA lab**: sign a chosen message with the instrumented reference implementation and
   replay every attempt: four gate lights (‖z‖∞ < γ1−β, ‖r0‖∞ < γ2−β, ‖c·t0‖∞ < γ2, hint
   weight ≤ ω) with the actual values and bounds, an attempt counter, and the final signature
   anatomy (c̃ / z / h byte split). Shows that liboqs signs hedged (two signatures of the same
   message differ).
2. **SLH-DSA lab**: take a real liboqs signature, split it into R / FORS / d hypertree layers,
   recompute H_msg (FIPS 205 Alg. 19) to obtain the real `idx_tree` / `idx_leaf`, and animate
   that path up the hypertree; toggle 128s vs 128f to show why small is slow.
3. **PDF anatomy**: byte map of the signed file (original bytes, canonical update, signature),
   with the tamper offset marked. The tamper-offset marker is deferred: the byte map shows
   segments, and the shadow scene's appended bytes are marked.
4. **Two new attack scenes from recent work**: (a) shadow incremental update rewriting the page
   → `MODIFIED_AFTER_SIGNING` (the attack our canonical update blocks); (b) simulated fault
   during SLH-DSA signing (SLasH-DSA, 2025) caught by verify-after-sign before the PDF is
   written.

### S10 — Results and standards dashboard
1. Interactive, offline SVG charts from the latest `results/<run-id>`: size–speed trade-off map
   (log–log scatter), rejection-iteration histogram against the geometric model (exp 1C),
   document-size impact, PDF growth; hover details, legend, table view.
2. Standards panel per algorithm: NIST category, ETSI TS 119 312 status for AdES (e.g.
   SLH-DSA 128-bit not listed), RFC numbers (9881/9882/9909/9814/10073/10082), CNSA 2.0 fit.

## 5. Engineering and testing standards [Decided]
**Fix properly, never patch.** When a test or a real-browser session exposes a bug, find the root
cause and fix it at the right layer with a clear responsibility boundary. No stacked one-line
guards, no duplicated special cases. If a module has accumulated special cases, refactor it
(e.g. one validation layer for signature/key inputs, one rendering path per view) before adding
features on top. Every fix starts with a failing test that reproduces it.

**Test pyramid for the whole repository** (existing modules included, not only new code):
- *Unit tests* for every public function of every module (`algorithms`, `crypto_wrapper`, `pki`,
  `pdf_signer`, `fixtures`, `csv_schema`, `sample_data`, `envinfo`, `benchmark_runner`,
  `plot_generator`, `rejection`, `web/session`, `web/app`, `cli`), with a coverage report
  (`pytest-cov`); target ≥ 90 % line coverage and an explicit list of any uncovered lines.
- *Integration tests* across module boundaries: CLI → pdf_signer → crypto_wrapper → liboqs;
  CA issue → sign with certificate → verify with CA; benchmark run → CSV → figures; HTTP API →
  session → PDF files on disk.
- *Known-answer tests*: NIST ACVP sigVer vectors, RFC 10073 Appendix E.
- *Property-based fuzzing* (Hypothesis) for verification and parsing.
- *End-to-end tests* (Playwright, headless) for every story step, attack scene, lab view,
  keyboard shortcut, sample-document choice, upload path and error state.
- *Real-browser exploratory testing* in Chrome after each UI spec, driven by a written case
  matrix (story order, out-of-order actions, double clicks, reload mid-story, every algorithm,
  base64/binary, uploads: valid / non-PDF / encrypted / huge / already-signed, every view at three
  viewports, keyboard-only use, reduced motion, slow network). Every bug found becomes a failing
  automated test before it is fixed.
- An independent second-opinion code review at the
  end of each spec; CI must be green before moving on.

## 6. Constraints
Offline; vanilla JS/CSS; English UI and docs; liboqs pinned at 0.16.0; the CSV
contract changes only with dictionary + sample updates; the presentation is imminent, so each
spec must leave the app demo-ready on its own.

## 7. Order
S7 → S9 → S8 → S10 (security first; then the biggest "wow"; then polish; then dashboard).

## 8. Decisions (2026-11-29)
1. RFC 10073 composite: add ML-DSA-65 + ECDSA-P256 alongside the existing simplified hybrid.
2. UI language: English only.
3. Demo: recorded by the user driving the app manually; no auto-play; provide sample data.
4. Design approved; implementation starts with S7.
