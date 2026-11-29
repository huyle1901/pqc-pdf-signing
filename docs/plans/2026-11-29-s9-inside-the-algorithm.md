# S9 — Inside the algorithm Implementation Plan

**Goal:** Show the audience what happens inside ML-DSA and SLH-DSA and inside the signed PDF, using values computed from real signing runs, plus two attack scenes from recent work.

**Architecture:** Three new pure-Python analysis modules with no web dependency: `mldsa_trace` (instrumented FIPS 204 Alg. 7 loop), `slhdsa_trace` (FIPS 205 verification that records the hypertree path of a liboqs signature) and `pdf_anatomy` (byte segments of a signed file). `pdf_signer` gains the shadow-update attack, and its verify-after-sign gate is exercised by a fault scene. `web/session.py` exposes them as JSON-ready dicts. `web/app.py` adds thin routes. The front end gets an "Inside" view and two more attack steps, written as a separate `lab.js` module.

**Tech Stack:** Python 3.12, dilithium-py (reference ML-DSA), liboqs 0.16.0 via `load_oqs()`, hashlib, FastAPI, vanilla JS/SVG, Playwright.

**Spec:** `docs/design/2026-11-29-demo-showcase-design.md` (S9 and §5).

## Global Constraints

- No invented numbers. Every value shown comes from the run being displayed (anti-goal of the spec).
- Timings still come only from liboqs. dilithium-py and the Python SLH-DSA code are used for inspection only.
- liboqs is reached only via `oqs_loader.load_oqs()`. `UnifiedSigner` stays the signing/verification facade for the PDF flow.
- Offline, vanilla JS/CSS, no new runtime dependencies, English UI, no external requests (a test enforces this).
- Unit tests for every new public function; Playwright e2e for every new view and scene; coverage stays 100 % (CI gate 95 %).
- No tool-attribution wording in any committed text; broad wording scan before every commit.

## Review Focus

1. A trace whose signature differs from the reference implementation's would show a fake run. Pin byte equality with `_sign_internal` for a fixed `rnd`, and check that liboqs verifies the traced signature (Task 1).
2. The SLH-DSA path must be the real one. The Python verifier must accept real liboqs signatures for every registry set and reject a 1-byte change, naming the failing component (Task 2).
3. Lab inputs from the UI (empty message, 10 kB message, unicode, unknown algorithm) must give a clean 400, never a 500 (Task 4).
4. Lab requests run CPU-heavy Python. Concurrent clicks must not crash the session or block the story (Task 4).
5. The shadow update must render the changed amount in a normal reader (pypdf text) while verification returns MODIFIED_AFTER_SIGNING (Task 3).

---

### Task 1: ML-DSA signing trace

**Files:** Create `src/pqc_sign/mldsa_trace.py`, `tests/test_mldsa_trace.py`.

**Interfaces (produces):**
- `@dataclass Attempt(index: int, z_norm: int, z_bound: int, r0_norm: int, r0_bound: int, ct0_norm: int, ct0_bound: int, hint_weight: int, hint_bound: int, failed_gate: Literal["z","r0","ct0","hint"] | None)`. Gates are ‖z‖∞ < γ1−β, ‖r0‖∞ < γ2−β, ‖c·t0‖∞ < γ2 and weight(h) ≤ ω. All four values are computed on every attempt, even after an earlier gate fails, so the UI can show them. `failed_gate` is the first gate that fails in FIPS order.
- `@dataclass Trace(algorithm: str, attempts: list[Attempt], signature: bytes, public_key: bytes, layout: dict[str, tuple[int, int]])`. `layout` holds the byte ranges of `c_tilde`, `z` and `h` in the signature.
- `trace_signing(algorithm: str, message: bytes, rnd: bytes | None = None, keys: tuple[bytes, bytes] | None = None) -> Trace`. It re-runs Alg. 7 with dilithium-py's primitives (same `mu`/`rho_prime` derivation as `ML_DSA.sign` with empty ctx). `rnd=None` → `os.urandom(32)`, the hedged mode.
- `hedged_pair(algorithm: str, message: bytes) -> tuple[bytes, bytes]`. Two liboqs signatures of the same message under one key (they differ).

- [ ] Step 1: tests.
  - `test_trace_matches_reference_signature`: fixed `rnd`; the signature equals `scheme._sign_internal(sk, M', rnd)` with M' as in `ML_DSA.sign`, for 44/65/87.
  - `test_traced_signature_verifies_with_liboqs`: liboqs verifies the traced signature under the dilithium-py public key.
  - `test_attempt_gates_consistent`: every attempt but the last has a `failed_gate`, the last has none, and each value/bound pair agrees with `failed_gate`.
  - `test_layout_covers_signature`: the ranges are contiguous and cover `len(signature)` (2420/3309/4627).
  - `test_hedged_pair_differs_and_both_verify`.
  - `test_unknown_algorithm_raises_value_error`.
- [ ] Step 2: run them → FAIL. Step 3: implement. Step 4: green. Step 5: commit `feat: ML-DSA signing trace with the four rejection gates`.

### Task 2: SLH-DSA hypertree path from a real signature

**Files:** Create `src/pqc_sign/slhdsa_trace.py`, `tests/test_slhdsa_trace.py`.

**Interfaces (produces):**
- `PARAMS: dict[str, SlhParams]` for the 7 pure registry sets, with n, h, d, h′, a, k, lg_w=4, m and the hash family. Values come from FIPS 205 Table 2.
- `@dataclass Layer(index: int, tree: int, leaf: int, ok: bool)`.
- `@dataclass PathTrace(algorithm: str, idx_tree: int, idx_leaf: int, layers: list[Layer], fors_ok: bool, valid: bool, layout: dict[str, tuple[int, int]])`. `layout` covers R, the FORS signature and one entry per hypertree layer.
- `trace_signature(algorithm: str, message: bytes, signature: bytes, public_key: bytes) -> PathTrace`. This is a pure-Python FIPS 205 verification (Alg. 20 with M′ = 0x00‖0x00‖M for pure, empty ctx).
  - H_msg follows FIPS 205 §11: SHA2 uses MGF1 with SHA-256 for category 1 and SHA-512 for categories 3/5; SHAKE uses SHAKE256.
  - It implements WOTS+ pkFromSig, XMSS pkFromSig, FORS pkFromSig and the address encoding, including the compressed ADRS for SHA2.
  - It records per layer whether the recomputed root matched the next layer's expectation (top layer = PK.root). `valid` is the final comparison.
  - It never raises on a wrong-length signature: it returns `valid=False` with a `layout` error flag. The facade still guards liboqs.
- [ ] Step 1: tests.
  - `test_real_liboqs_signatures_verify[set]` for every pure registry set, including SHAKE and 192/256: `valid is True`, `len(layers) == d`, and `idx_tree`/`idx_leaf` are within range.
  - `test_one_byte_change_is_located`: a flip inside layer i's region → `layers[i].ok is False`, and `valid is False`. A flip in the FORS region → `fors_ok is False`.
  - `test_message_change_changes_path` (the idx values differ for most messages).
  - `test_layout_sizes_match_liboqs` (the ranges sum to liboqs `length_signature`).
  - Runtime of the test file < 15 s.
- [ ] Step 2: FAIL → Step 3: implement → Step 4: green → Step 5: commit `feat: SLH-DSA hypertree path traced from a real liboqs signature`.

### Task 3: PDF anatomy, shadow update and fault scene

**Files:** Create `src/pqc_sign/pdf_anatomy.py`, `tests/test_pdf_anatomy.py`. Modify `src/pqc_sign/pdf_signer.py` (`shadow_update_pdf`), `tests/test_pdf_attacks.py`.

**Interfaces (produces):**
- `pdf_anatomy.segments(data: bytes) -> list[dict]`. Each item is `{"kind": "original"|"update"|"signature"|"appended", "start": int, "end": int, "label": str}`. It covers the file contiguously and is based on `_read_info`/`_canonical_update`. "appended" marks bytes after the canonical update (a shadow update). For an unsigned file it returns one "original" segment.
- `pdf_signer.shadow_update_bytes(signed: bytes, find: str = "1,000,000", replace: str = "9,000,000") -> bytes`. It appends a real incremental update with pypdf that replaces the page content stream. A normal reader then shows `replace`. Verification of the result must be `MODIFIED_AFTER_SIGNING`. If `find` is absent, it raises `ValueError`.
- `pdf_signer.FaultySigner(signer: UnifiedSigner, layer_offset: int)` is a test and demo double. Its `sign` returns the real signature with one byte flipped at `layer_offset`. `sign_bytes(original, FaultySigner(...))` must raise `ValueError` ("self-check") and produce no output.
- [ ] Step 1: tests.
  - `test_segments_contiguous_and_typed` (unsigned, base64, binary).
  - `test_signature_segment_matches_info` (the signature bytes inside the segment decode to `info.signature`).
  - `test_shadow_update_reads_changed_amount_but_is_modified`: pypdf text contains 9,000,000, and the status is MODIFIED_AFTER_SIGNING.
  - `test_shadow_segments_mark_appended`.
  - `test_faulty_slh_signature_is_caught_before_writing`.
  - `test_shadow_update_without_amount_raises`.
- [ ] Step 2–4 TDD → Step 5: commit `feat: PDF byte anatomy, shadow incremental update and fault-injection scene`.

### Task 4: Session and HTTP API for the labs and scenes

**Files:** Modify `src/pqc_sign/web/session.py`, `src/pqc_sign/web/app.py`, `tests/test_web_session.py`, `tests/test_web_api.py`.

**Interfaces (produces):**
- `DemoSession.lab_mldsa(algorithm: str, message: str) -> dict`. It returns attempts, layout, signature size and a hedged-pair flag. The message is capped at 1 KiB of UTF-8; longer input raises `ValueError`.
- `DemoSession.lab_slhdsa(algorithm: str, message: str) -> dict`. It signs with liboqs under a lab key that is cached per algorithm, then traces the signature. It returns params, `idx_tree`/`idx_leaf`, layers, layout and the liboqs sign time.
- `DemoSession.anatomy(role: str) -> dict`, where role is any existing document.
- `DemoSession.shadow() -> dict`. It needs a signed document and creates the document "shadowed".
- `DemoSession.fault() -> dict`. It needs Alice's key to be SLH-DSA, otherwise it uses a lab SLH-DSA key. It returns `{"caught": True, "layer": i, "detail": ...}` and writes no file.
- Labs do not hold the story lock while computing; they use their own lock, so story buttons stay responsive.
- Routes:
  - `POST /api/lab/mldsa` and `POST /api/lab/slhdsa` with body `{algorithm, message}`.
  - `GET /api/anatomy/{role}`.
  - `POST /api/shadow` and `POST /api/fault`.
  - Errors use the existing mapping: ValueError → 400, StepError → 409.
- [ ] Step 1: tests.
  - Session unit tests for each method, including the ordering errors.
  - API tests: happy path, unknown algorithm → 400, oversize message → 400, unicode message OK, shadow before sign → 409.
  - `test_lab_does_not_block_story` (a lab running in a thread while `state()` returns).
- [ ] Step 2–4 → Step 5: commit `feat: lab and attack-scene endpoints`.

### Task 5: "Inside" view and new attack steps in the UI

**Files:** Create `src/pqc_sign/web/static/lab.js`. Modify `index.html`, `styles.css`, `app.js` (only the nav and attack-step wiring), `tests/e2e/test_ui_flow.py` (new tests in `tests/e2e/test_inside.py`).

- The Inside view has three tabs: ML-DSA lab, SLH-DSA lab and PDF anatomy.
  - **ML-DSA lab:** one row per attempt with four gate lights, showing value / bound and the failed gate in red. It shows an attempt counter, a c̃|z|h bar scaled to bytes, and a "sign twice" demo showing that the two signatures differ.
  - **SLH-DSA lab:** an SVG hypertree with d layers stacked bottom-up. The active leaf and tree per layer come from the trace, and the path animates upward. There is an R/FORS/layers byte bar, a 128s/128f toggle that shows d, h′ and the sign time, and a "flip one byte" button that reruns the trace and marks the failing layer.
  - **PDF anatomy:** a proportional byte bar of the selected document's segments with hover labels; the shadowed document shows the appended segment.
- Demo story step 4 gains "Shadow update as Mallory" (then Verify → MODIFIED AFTER SIGNING, with the byte map showing the appended part) and "Inject a signing fault" (an inline result: caught by verify-after-sign, no file written).
- Motion follows `prefers-reduced-motion`. Every control is reachable by keyboard and has an accessible name. The layout is checked at 1280×720, 1920×1080 and 390 px.
- [ ] Step 1: e2e tests first.
  - `test_mldsa_lab_shows_gates_and_counter`.
  - `test_slhdsa_lab_path_and_flip`.
  - `test_anatomy_bar_segments`.
  - `test_shadow_update_scene`.
  - `test_fault_scene`.
  - `test_inside_no_console_errors_no_foreign_requests`.
  - `test_reduced_motion_disables_animation`.
- [ ] Step 2–4: implement and screenshot-review at the three viewports via `scripts/ui_screenshots.py` (extend it for the Inside view).
- [ ] Step 5: commit `feat: Inside-the-algorithm view and two new attack scenes`.

### Task 6: Real-browser exploratory pass and docs

- Drive the app in Chrome through the case matrix of spec §5:
  - story order and out-of-order actions;
  - double clicks, and a reload mid-story;
  - every algorithm in both labs;
  - uploads that are valid, non-PDF, encrypted, huge or already signed;
  - every view at three viewports;
  - keyboard-only use, reduced motion and a slow network.
- Every bug becomes a failing automated test first, then a root-cause fix (separate `fix:` commits).
- Update `docs/architecture.md`, `README.md` and `AGENTS.md` (new modules and endpoints). Commit `docs: inside-the-algorithm view (S9)`.
