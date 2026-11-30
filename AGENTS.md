# AGENTS.md

Contributor guidance for working in this repository.

Course mini project (*New Trends in IT*, MSc CS, HCMUT): post-quantum signatures — FIPS 204
**ML-DSA** and FIPS 205 **SLH-DSA** — applied to PDF signing and benchmarked against RSA/ECDSA
and a hybrid ECDSA+ML-DSA scheme. This repo is the code half; teammates build slides and the
report from the CSVs/figures it produces, so the CSV contract matters as much as the code.

- Design spec (binding authority): `docs/design/2026-11-10-pqc-pdf-signing-design.md`
- Per-spec implementation plans (S0–S5): `docs/plans/`
- CSV contract with the evaluation team: `docs/csv-data-dictionary.md`

## Setup and commands

```bash
brew install cmake openssl@3 gitleaks          # macOS prerequisites; uv must be installed
bash scripts/build_liboqs.sh                   # pinned liboqs 0.16.0 -> third_party/liboqs-install
uv sync                                        # Python 3.12 venv (system 3.14 is not supported)
git config core.hooksPath scripts/git-hooks    # gitleaks + private-key pre-commit guard

uv run pytest -q                                           # full suite (~90 s with Playwright and coverage)
HYPOTHESIS_PROFILE=ci uv run pytest -q --cov=pqc_sign       # CI settings (gate: --cov-fail-under=95)
uv run pytest tests/test_crypto_wrapper.py -q              # one file
uv run pytest "tests/test_crypto_wrapper.py::test_roundtrip[ML-DSA-65]" -q   # one param case
uv run ruff check . && uv run ruff format .                # docs/ and third_party/ are excluded
uv run pqc-pdf algorithms                                  # sanity check: 17 rows, no MISSING
uv run pqc-pdf sample-csv --out results/sample             # regenerate FAKE sample CSVs
uv run pqc-pdf ui                                          # demo web UI on 127.0.0.1:8765
bash scripts/demo.sh --auto                                # terminal demo, no pauses
uv run playwright install chromium                         # once; enables tests/e2e (else skipped)
```

UI screenshots for visual review (Playwright):
`uv run pqc-pdf ui --no-open --port 8799 &` then
`uv run python scripts/ui_screenshots.py --url http://127.0.0.1:8799/` → `results/ui-screenshots/`.
Restart the server after changing Python code (no auto-reload).

`bash scripts/build_liboqs.sh --clean` rebuilds liboqs from scratch (~20 s on the M5 Pro).

## Architecture (big picture)

```
algorithms.py ──► crypto_wrapper.py ──► pdf_signer.py (S2) ──► cli.py (`pqc-pdf`)
   (registry)      (UnifiedSigner)          │
        │                 │                 ▼
        └────────► benchmark_runner.py (S3) ──► csv_schema.write_csv ──► results/<run-id>/*.csv
                                                                          │
                                              plot_generator.py (S4) ◄────┘
oqs_loader.py: the only way any module obtains liboqs
```

- **`oqs_loader.load_oqs()` is the single gate to liboqs.** It `dlopen`s the pinned library itself
  and checks `BUILD_INFO.json` flags first. When liboqs-python cannot find a
  liboqs it clones and builds one into `~/_oqs` with its own default CMake flags (uncontrolled
  build = unusable benchmark numbers); the loader checks our pinned
  build exists *before* importing `oqs`, then verifies version `0.16.0` and that the loaded
  dylib lives inside `install_dir()` (`$OQS_INSTALL_PATH` or `third_party/liboqs-install`,
  resolved from the package path, not cwd). It also filters liboqs-python's INFO logging, which
  otherwise prints to stdout and corrupts CLI output. Never `import oqs` directly.
- **`algorithms.ALGORITHMS` is the source of truth for names.** Display names (e.g.
  `SLH-DSA-SHA2-128f`) appear verbatim in CLI output, CSV `algorithm` columns and figures; the
  tuple order is the display order. Each entry also fixes the NIST category and the `digest_alg`
  used for PDF payload hashing, matched to classical security strength λ (FIPS 204 §5.4 / FIPS 205
  §10.2): SHA-256 for λ=128 (ML-DSA-44, SLH-DSA-128x, the simplified hybrid, RSA, ECDSA-P256),
  SHA-384 for λ=192 (ML-DSA-65, SLH-DSA-192x, ECDSA-P384), SHA-512 for λ=256 (ML-DSA-87, SLH-DSA-256x).
  `core=False` marks HashSLH-DSA, which is only used in experiment 2A. 17 algorithms, 16 core;
  `AlgorithmSpec.kind` selects the backend.
- **`UnifiedSigner` keeps keys loaded on purpose.** `generate_keypair()`/`load_keypair()` load the
  secret key once so `sign()` times signing only; `verify()` caches the parsed public key so it
  excludes key parsing. Benchmarks depend on this — don't move key parsing into `sign`/`verify`.
  `verify()` must return `False` (never raise) for malformed signatures or keys; the PDF verifier
  maps results to statuses and the live demo cannot crash.
- **Backends (`backends/`) and the validation boundary.** One backend per family (`classical`,
  `oqs`, `hybrid`, `composite`) behind the protocol in `base.py`: `well_formed` checks structure
  and exact lengths, `verify_unchecked` does only crypto and is called only after `well_formed`
  is `True`. `UnifiedSigner.verify` is the single site that enforces this order and maps
  exceptions to `False`; don't add other call paths. Reason: liboqs 0.16.0 advisory
  GHSA-4v62-6gqr-8xw7 (SLH-DSA verify reads out of bounds on a too-short signature, fixed in
  0.17.0); liboqs stays pinned (rule 1) and the exact-length checks block it here.
- **Key encodings differ by family:** classical = DER SubjectPublicKeyInfo / PKCS#8; PQC = raw
  liboqs bytes; hybrid = `pack_parts(ml_dsa_part, ecdsa_part)` (u32 big-endian length prefixes,
  strict: trailing bytes are an error). The simplified hybrid's components sign
  `HYBRID_LABEL + message` and both must verify. The RFC 10073 composite
  (`Composite-ML-DSA-65-ECDSA-P256`, OID 1.3.6.1.5.5.7.6.45) is separate: RFC key/signature
  encodings (ML-DSA part || EC point / DER), both sign M' = Prefix‖Label‖len(ctx)‖ctx‖SHA-512(M);
  its secret key is an internal `pack_parts` format. ECDSA DER signatures vary in length (≤ 72 B for P-256, sometimes < 70).
- **Key files:** `<prefix>.pub.json` (with a fingerprint = sha256(alg‖0x00‖pk), checked on load)
  and `<prefix>.key.json` (mode 0600). Both patterns are gitignored.
- **CSV contract:** every CSV is written through `csv_schema.write_csv`, which picks the schema
  by file name and rejects missing/extra columns. `results/sample/` holds FAKE data
  (`run_id=SAMPLE-FAKE`) generated by `sample_data.py`; a test asserts the committed sample files
  equal the generator output, so regenerate them after changing the generator or a schema.

- **PDF signing (`pdf_signer.py`)** never rewrites the original: `sign_bytes` appends a
  **canonical, hand-written incremental update** (`_canonical_update`: new `/Info` with the
  `/PQC_*` fields, optional signature stream, classic xref, trailer with `/Prev`). `verify`
  rebuilds that update from the signed fields and requires `file[L:]` to match byte for byte —
  this is what stops "shadow update" attacks; do not switch back to pypdf's incremental writer.
  The signed payload is canonical JSON binding alg, digest alg, signed length, digest, key
  fingerprint and time; `sign_bytes` self-checks the signature (catches mismatched key pairs).
  Verification order: NOT_SIGNED → INVALID_SIGNATURE → MODIFIED_AFTER_SIGNING →
  UNTRUSTED_SIGNER → VALID. Encrypted PDFs are refused.
- **Trust (`pki.py`)**: a mini CA — certificates are canonical JSON signed by the CA key and
  embedded in the PDF (`/PQC_Certificate`, its SHA-256 bound into the payload). `verify_bytes`
  returns `checks` (content_intact, no_extra_data, signer_trusted) and `signer_name`.
- **Experiment 1C (`rejection.py`)** counts ML-DSA signing-loop iterations by wrapping
  `dilithium-py`'s `_expand_mask_vector` (one call per iteration); counts only, never timings.
- **Web UI (`web/`)**: `session.py` holds all demo logic and returns JSON-ready dicts (testable
  without HTTP); `app.py` is a thin FastAPI layer; `static/` is vanilla JS/CSS with vendored
  fonts and no external requests (a test enforces this). Design tokens are in
  `styles.css` `:root`.
- **Inspection modules (S9, inspection only; benchmark numbers always come from liboqs):**
  `mldsa_trace.py` (FIPS 204 Alg. 7 trace on `dilithium-py`: four rejection gates, `params()`),
  `slhdsa_trace.py` (pure-Python FIPS 205 verifier that recomputes the hypertree path of a real
  liboqs signature; it must keep accepting genuine signatures; `reference` localises a fault to
  one layer/FORS), `pdf_anatomy.py` (byte segments). `pdf_signer` adds `shadow_update_bytes`,
  `FaultySigner` and `SelfCheckError` (verify-after-sign). `web/limits.py` is the ASGI body-size
  limit (413); `session.py` has the lab/anatomy/shadow/fault methods and the "shadowed" role.
  Routes: `POST /api/lab/mldsa`, `POST /api/lab/slhdsa`, `GET /api/anatomy/{role}`,
  `POST /api/shadow`, `POST /api/fault`; validation errors are 400 `{"error": ...}`. Static:
  `common.js` (shared helpers; ECDSA/hybrid/composite sizes shown as "<=" via
  `sig_is_upper_bound`) and `lab.js` (Inside view). `tests/e2e/conftest.py` holds the shared live
  server and Chromium fixtures.

- **Presenter experience (S8):** `fixtures.SAMPLES` (`SampleSpec`; `kind="invalid"` samples must be
  refused on load) backs `GET /api/samples` and `POST /api/sample/{id}`. `web/recording_keys.py`
  (`RecordingKeys`) persists the CA and Alice keys in `~/.pqc-notary-recording/keys/` for
  `pqc-pdf ui --recording`. Static: `whynow.json` + `whynow.js` (opening timeline, sourced) and
  `keys.js`, whose `KEY_ACTIONS` table is the only list of shortcuts (handler and `?` overlay read
  it; add new shortcuts there and mirror them in the README list). One `<main>`; the view is kept
  in the URL hash. Dev dependency `axe-playwright-python` powers `tests/e2e/test_a11y.py`;
  `tests/test_token_contrast.py` checks token contrast; other e2e files: `test_stage.py`,
  `test_whynow.py`, `test_samples.py`, `test_ui_flow.py`.

- **Results dashboard (S10):** `results_view.py` reads `results/<run-id>/` (`PQC_RESULTS_DIR`
  overrides the dir) and serves `GET /api/results[/runs]`; `REQUIRED_FILES` is the one completeness
  rule (default: newest complete real run, else newest real run with empty states for its missing
  files, else the sample; the sample is flagged and is the default only when no real run exists;
  `incomplete_reasons` says why a run is incomplete, and sample data is exempt from
  `completed: true`); `UnknownRun` → 404, `RunDataError` → 422. Only medians, counts, the
  hash share and the geometric rejection model are computed there; the front end only formats.
  Static: `charts.js` (the single SVG chart helper, each chart has a table), `results.js`,
  `standards.json` (ETSI/RFC/CNSA facts with sources; `not stated` = sources silent, `derived`
  = inferred). Palette: `algorithms.FAMILY_COLORS` only (served by `/api/algorithms`); the NIST
  category comes from the registry, not from `standards.json`. Key `B` is in `keys.js`; mirror it in the
  README list. Tests: `test_results_view.py` + `_results_fixtures.py`, `test_static_content.py`,
  `e2e/test_results.py`, `e2e/test_a11y.py`.

**Conformance tests:** `tests/vectors/` holds the NIST ACVP sigVer fixtures and the RFC 10073
Appendix E vector, generated by `scripts/extract_acvp_vectors.py` and
`scripts/extract_rfc10073_vector.py` (rerun them rather than editing fixtures). Hypothesis
profiles `dev`/`ci` live in `tests/conftest.py` (`HYPOTHESIS_PROFILE`). CI enforces
`--cov-fail-under=95`.

`fixtures.py` generates the demo contract and the synthetic 100 KB / 5 MB / 50 MB PDFs
(deterministic per seed). CI: `.github/workflows/tests.yml` (lint, pytest incl. Playwright,
quick benchmark).

## Project rules

1. liboqs version and CMake flags are part of the experiment (note: the SHA-2/SHA-3 OpenSSL flags do
   not affect ML-DSA/SLH-DSA, which hash with their own portable C code): change them only together in
   `scripts/build_liboqs.sh`, the Dockerfile and the spec. `BUILD_INFO.json` records them.
2. A CSV schema change requires updating `docs/csv-data-dictionary.md` (a test checks every
   column is documented), regenerating `results/sample/`, and telling the evaluation team.
3. Never write `SAMPLE-FAKE` rows into real results or present sample numbers as data.
4. Never trust the public key embedded in a PDF; verification requires a trusted key/trust store.
5. Official benchmark numbers come from native macOS runs only; Docker is for reproducibility.
6. Benchmark code records measurements and never encodes an expected conclusion.
7. The module names `crypto_wrapper`, `pdf_signer`, `benchmark_runner`, `plot_generator` are
   referenced by the team's report — do not rename them.
8. All repo documentation, comments, CSV columns and figure labels are in English.
9. Work spec by spec: plan in `docs/plans/`, TDD, English Conventional Commits.

## Branches, commits and pull requests

- One change per branch and per pull request: one spec, one bug fix or one chore. Later specs
  may be stacked on the previous spec's branch (PR base = that branch) so each diff shows one spec.
- Branch names: `feat/<slug>`, `fix/<slug>`, `docs/<slug>`, `test/<slug>`, `chore/<slug>`.
- Commit messages and **pull request titles** follow [Conventional Commits](https://www.conventionalcommits.org/):
  `<type>(<optional scope>): <imperative summary>`, lower-case type, no trailing period, English.
  Types: `feat` (user-visible feature), `fix` (bug fix), `docs`, `test`, `refactor`, `perf`,
  `style` (formatting/visual only), `build`, `ci`, `chore` (data, housekeeping, e.g.
  `chore(results): add the full benchmark run of 2026-11-30`). Add `(S<n>)` for spec work, e.g.
  `feat: results and standards dashboard (S10)`.
- PR description: what changed and why, how it was tested (commands and results), and the CSV
  impact for the evaluation team (or "None").
- Merge with a merge commit (keeps stacked branches valid) whose subject is the PR title followed
  by the PR number, e.g. `fix: byte-map labels state the range once (#7)`.
- Every bug found by hand becomes a failing test first, then a `fix:` PR of its own.
