# Software Architecture & Experimental Environment (report Chapter 3.1)

Material for Chapter 3.1 and the architecture slides. Diagrams are Mermaid (render on GitHub, in
VS Code, or paste into <https://mermaid.live>).

## 3.1.1 Module structure

```mermaid
flowchart LR
    subgraph core["pqc_sign (Python 3.12)"]
        ALG["algorithms.py<br/>registry: 17 algorithms,<br/>NIST category, digest"]
        CW["crypto_wrapper.py<br/>UnifiedSigner"]
        BE["backends/<br/>classical · oqs · hybrid · composite"]
        PS["pdf_signer.py<br/>sign / verify / tamper / forge"]
        BR["benchmark_runner.py<br/>experiments 1–3"]
        PG["plot_generator.py<br/>figures"]
        CSV["csv_schema.py<br/>frozen CSV contract"]
        ENV["envinfo.py<br/>env.json"]
        CLI["cli.py<br/>pqc-pdf"]
        WEB["web/<br/>FastAPI + vanilla JS demo"]
        TR["mldsa_trace · slhdsa_trace · pdf_anatomy<br/>inspection only"]
    end
    OQS["liboqs 0.16.0 (C)<br/>ML-DSA · SLH-DSA"]
    CRY["cryptography / OpenSSL<br/>RSA-PSS · ECDSA"]
    PYPDF["pypdf<br/>incremental update"]

    ALG --> CW
    CW --> BE
    BE -->|"liboqs-python<br/>(via oqs_loader)"| OQS
    BE --> CRY
    CW --> PS
    PS --> PYPDF
    CW --> BR
    PS --> BR
    BR --> CSV
    ENV --> BR
    CSV --> PG
    PS --> CLI
    BR --> CLI
    PG --> CLI
    PS --> WEB
    TR --> WEB
```

| Module | Responsibility |
|---|---|
| `crypto_wrapper.py` | `UnifiedSigner`: one keygen/sign/verify interface over RSA-PSS, ECDSA (cryptography) and ML-DSA / SLH-DSA / HashSLH-DSA (liboqs), plus the simplified hybrid ECDSA-P256 + ML-DSA-44 (non-RFC encoding) and the RFC 10073 composite ML-DSA-65 + ECDSA-P256 (verified against the RFC test vector). Keeps the secret key loaded so `sign()` measures signing only; caches parsed public keys so `verify()` excludes parsing. Key files with fingerprints. |
| `backends/` | One backend per family (`classical`, `oqs`, `hybrid`, `composite`) behind the `Backend` protocol in `base.py`. Each backend splits `well_formed` (structure and exact lengths) from `verify_unchecked` (cryptography only). |
| `pdf_signer.py` | ByteRange-style PDF signing via an incremental update; verification against trusted keys with five statuses; tamper and attacker re-sign simulations. |
| `benchmark_runner.py` | The three experiments; writes the seven CSVs and `env.json`. |
| `plot_generator.py` | Slide-ready figures (PNG 300 dpi + SVG) from a results directory. |
| `oqs_loader.py` | Pins liboqs to the repository's own source build (blocks liboqs-python's auto-install). |
| `mldsa_trace.py` | Inspection only. Replays FIPS 204 Alg. 7 (the signing loop) with `dilithium-py`: per attempt the four rejection gates with their actual values and bounds, the attempt count, and the c̃ / z / h split of the signature. `params()` exposes the parameter set. |
| `slhdsa_trace.py` | Inspection only. Pure-Python FIPS 205 verification (Alg. 20) that decodes a liboqs signature into R / FORS / hypertree layers and recomputes `idx_tree` / `idx_leaf`. With a known-good `reference` signature it localises a fault to one layer or to FORS. |
| `pdf_anatomy.py` | Splits a PDF into labelled byte segments (original bytes, canonical update, signature, appended or garbled data). |
| `fixtures.py` | Deterministic test and demo documents. `SAMPLES` (a `SampleSpec` per entry: id, title, description, `kind` of `pdf` or `invalid`, builder) feeds the demo's sample picker; the "signed by someone else" sample takes a key loader so it can use a persistent key. |
| `web/recording_keys.py` | `RecordingKeys`: the key store behind `pqc-pdf ui --recording`. Keys live in one private directory (`~/.pqc-notary-recording/keys/`); an unreadable, damaged or wrong-algorithm file is regenerated, replaced atomically and reported in `notice` (one reason per event, cleared on each reset). Opening the store makes the directory 0700 and removes leftover `.tmp-*` directories. |
| `results_view.py` | Read-only view of `results/<run-id>/` for the dashboard (S10): `list_runs`, `load_run`, `REQUIRED_FILES` (the one completeness rule; `env.json` is not required for the committed sample). See *Results view* below. |
| `web/` | Offline demo UI (`pqc-pdf ui`), including the *Inside the algorithm* view and a request-body size limit (`web/limits.py`). |

### Inspection modules (Inside the algorithm)

The three inspection modules exist to show what the bytes mean; they never produce data for the
CSVs. All timings, sizes and benchmark numbers still come from liboqs. The ML-DSA trace uses
`dilithium-py` for the signing loop (liboqs does not expose its internals), and the web view
labels it as the reference implementation. Nothing in the SLH-DSA view is invented: the
pure-Python verifier is checked against genuine liboqs signatures (it accepts every registry
parameter set and rejects any one-byte change), so the `idx_tree` / `idx_leaf` path it draws is
the path the real signature takes. Classical key and signature sizes come from `cryptography`
(RSA is measured from a probe key; ECDSA uses the DER upper bound). ECDSA, hybrid and composite
signature sizes are reported as deterministic upper bounds (`sig_is_upper_bound`, shown as "≤").

Two attack scenes use these modules in the web demo:

- **Shadow incremental update.** `shadow_update_bytes` appends a well-formed revision that makes
  the page show another amount. The signed bytes are untouched, yet `verify` rebuilds the
  canonical update, finds `file[L:]` different, and reports `MODIFIED_AFTER_SIGNING`. The byte
  map marks the appended bytes. (For the edited copy of the story, the byte map marks the
  tamper offset instead.)
- **Signing fault.** Simulated fault: `FaultySigner` flips one bit of the finished signature
  (in a hypertree layer) before the signer's self-check, while an SLH-DSA key signs.
  `sign_bytes` verifies its own signature before returning, raises `SelfCheckError`, and no PDF
  is written. This is the countermeasure motivated by fault attacks on SLH-DSA signing
  (SLasH-DSA, 2025): a faulty signature can leak forgeable material.

The Inside view (`static/lab.js`, shared helpers in `static/common.js`) has three tabs: ML-DSA lab
(gate lights per attempt), SLH-DSA lab (hypertree path, optional one-byte flip localised to a
layer) and PDF anatomy (byte map). Routes: `POST /api/lab/mldsa`, `POST /api/lab/slhdsa`,
`GET /api/anatomy/{role}`, `POST /api/shadow`, `POST /api/fault`. Invalid requests return status
400 with `{"error": ...}`.

### Presenter experience (web UI)

- **Opening view.** `static/whynow.json` holds the sourced timeline (each entry has date, title,
  detail, source and confidence; `tests/test_static_content.py` checks shape, ordering and
  coverage). `static/whynow.js` renders it; the page opens on this view.
- **Views and the URL.** Four views (`whynow`, `demo`, `compare`, `inside`) live in one
  `<main>`; `app.js` keeps the current one in `location.hash` and moves focus to the view's
  title (the heading its `aria-labelledby` names; always rendered, also in stage mode) on every switch. The page has a single `<main>` landmark (tested).
- **Keyboard and stage mode.** `static/keys.js` defines one `KEY_ACTIONS` table (id, keys, label,
  group, `enabled`, `run`). The key handler and the `?` overlay both read it, so a shortcut
  cannot be missing from the help. Story keys apply only on the Live demo view; elsewhere Space
  scrolls natively, as does Space on a region reached with Tab; a held key acts once. Stage mode
  toggles a `stage` class on `<body>`, persists in `localStorage` and requests full screen where
  available (leaving full screen with the browser's Esc keeps it). Because it hides every step but
  the current one, step errors are also written to `#stage-error`, the one error surface shown there.
  `#toast` is always rendered (empty means invisible) so screen readers announce it.
- **Accessibility tests.** `tests/e2e/test_a11y.py` runs axe-core (via the dev dependency
  `axe-playwright-python`, bundled so it works offline) on every view with no serious or critical
  violations, plus keyboard, reduced-motion and focus checks. `tests/test_token_contrast.py`
  computes WCAG contrast ratios for the text and background token pairs in `styles.css` `:root`.

### Results view (S10)

`results_view.py` turns a results directory into JSON for `GET /api/results/runs` and
`GET /api/results?run=<id>`; `web/app.py` only maps errors. Contract:

- **Runs.** `list_runs` lists subdirectories with a readable `env.json` (symlinks and anything
  that resolves outside the results directory are skipped), newest first; a run
  whose CSV rows carry `csv_schema.SAMPLE_RUN_ID` (the committed `results/sample/`, or a copy of
  it, whatever its name) is flagged `sample`, may lack `env.json`, and sorts last. A run is `complete`
  when none of `REQUIRED_FILES` is missing and its `env.json` says `completed: true` (a run that
  was interrupted is incomplete; sample data is exempt); `missing_files` and `incomplete_reasons` (one list
  of causes, used by the picker and the header) are reported in the list and the payload. The default run is the newest complete real run, else the newest real run
  (incomplete), else the sample; an incomplete run loads with empty sections for the CSVs it
  lacks. The results directory is `PQC_RESULTS_DIR` or `results/` of the checkout.
- **Payload.** `run` (id, date, profile, `sample`, machine fields from `env.json` of the expected types,
  and `completed`), `size_speed`, `operations`, `rejections`, `filesize`,
  `bloat`, `missing_files`, `missing_algorithms` (core algorithms absent from `exp1_summary.csv`).
  Empty, NaN and infinite cells become `null`, so the payload is always valid JSON.
- **Computation is limited** to medians, means and counts, `hash_share` (per row `t_hash / t_total`
  over the rows with a positive total, then the median; `n` and every other median use the
  same rows) and, per ML-DSA parameter set, the geometric
  model `n (1 - p)^(k-1) p` with `p = 1 / E[k]` from `rejection.EXPECTED_ITERATIONS` (FIPS 204
  Table 1), plus the expected count beyond the last measured k. The model is labelled as a model.
- **Errors.** `UnknownRun` (a `LookupError`; unknown id, path traversal, or no run at all) is
  HTTP 404; `RunDataError` (a `ValueError` naming the malformed file: a bad header, a row with the wrong
  number of fields, an unparsable cell, or signing attempts outside 1 to 1000) is HTTP 422. Both return
  `{"error": ...}`.

Front end: `static/charts.js` is the single SVG chart helper (`Charts.render`): a chart is data
(axes, marks in data units, overlays, legend) and the helper draws scales, axes, marks, one
readout (plain text, not a live region: a focused mark is announced through its own label) for the focused or hovered mark and a table built from the same marks, so the figure and
its table cannot disagree; marks are keyboard-reachable. `static/results.js` fetches the payload,
builds the chart declarations, the run picker and header, the "not in this run" and missing-file
messages and the SAMPLE banner (shown whenever the selected run's CSV rows carry the sample run id), and renders the
standards panel from `static/standards.json`. That file holds, per registry algorithm, the ETSI
TS 119 312 status, RFCs and CNSA 2.0 fit, each with a source id and confidence; `not stated`
means the sources are silent and `derived: true` marks a conclusion drawn from another stated
fact. The palette has one source, `algorithms.FAMILY_COLORS`, used by `plot_generator` and sent
by `GET /api/algorithms` (not in the run payload, so it does not depend on the run); the CSS tokens are not a second copy. Tests: `tests/test_results_view.py` (with
`tests/_results_fixtures.py`), `tests/test_static_content.py` (standards coverage, schema, sources),
`tests/e2e/test_results.py` and the results cases of `tests/e2e/test_a11y.py`.

### Request-body limit

`web/limits.py` is a pure ASGI middleware applied to every `POST /api/*` route: a declared
`Content-Length` over the limit is refused with 413 before the body is read, and streamed bodies
are counted as they arrive and refused once past the limit. Uploads get the file limit, other
calls 64 KiB. Nothing is buffered.

### Validation boundary

`UnifiedSigner.verify` is the only place that calls a backend for verification, and it always
runs `well_formed(signature, public_key)` first. Post-quantum backends require the exact
signature and public-key length of the parameter set, so a truncated or padded signature is
rejected before it reaches liboqs. `verify_unchecked` runs only after `well_formed` returned
`True`; `UnifiedSigner.verify` is also the single site that maps any remaining library
exception to `False`, so verification never raises.

This matters because of liboqs 0.16.0 advisory GHSA-4v62-6gqr-8xw7 (2026-11-25): SLH-DSA
verification reads out of bounds when the signature is too short. It is fixed upstream in
liboqs 0.17.0 (not yet released). The project keeps liboqs pinned at 0.16.0 (the version is part
of the experiment) and blocks the issue at its own layer with the exact-length checks.

### Two hybrid schemes

- **Simplified hybrid** `Hybrid-ECDSA-P256+ML-DSA-44`: both components sign `HYBRID_LABEL + message`;
  key and signature are `pack_parts` (u32 length-prefixed). Not an RFC encoding.
- **RFC 10073 composite** `Composite-ML-DSA-65-ECDSA-P256` (`id-MLDSA65-ECDSA-P256-SHA512`,
  OID 1.3.6.1.5.5.7.6.45): both components sign `M' = Prefix || Label || len(ctx) || ctx ||
  SHA-512(M)` with `Prefix = "CompositeAlgorithmSignatures2025"` and
  `Label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512"`; ML-DSA-65 uses the Label as its context string and
  ECDSA uses SHA-256. Public key = ML-DSA pk (1952 B) || uncompressed P-256 point (65 B);
  signature = ML-DSA sig (3309 B) || ECDSA DER signature. The secret key is an internal
  `pack_parts` format, not the RFC seed encoding (liboqs has no seeded ML-DSA keygen).

The composite sits next to the simplified hybrid instead of replacing it: the hybrid is the
design's original, smaller scheme, while the composite shows interoperability with the
standardized encoding. Both verify only if both components verify.

### Conformance testing

| Layer | Test | What it establishes |
|---|---|---|
| NIST ACVP | `tests/test_acvp.py`, fixtures `tests/vectors/acvp_*_sigver.json.gz` (from `scripts/extract_acvp_vectors.py`) | ML-DSA and SLH-DSA sigVer vectors give the expected verdict; vectors the length layer rejects are pinned. |
| RFC 10073 | `tests/test_composite.py`, fixture `tests/vectors/rfc10073_mldsa65_ecdsa_p256.json` (from `scripts/extract_rfc10073_vector.py`) | The Appendix E vector verifies; signing is covered by round trips. |
| Backends | `tests/test_backends.py` | `well_formed` / `verify_unchecked` contract per backend. |
| Fuzzing | `tests/test_fuzz.py` (Hypothesis; profiles `dev` and `ci`, selected with `HYPOTHESIS_PROFILE`) | Verification and parsers never raise on arbitrary bytes. |
| Integration | `tests/integration/test_flows.py` | Sign, verify, tamper and re-sign flows across algorithms. |
| Coverage gate | CI runs `pytest --cov=pqc_sign --cov-fail-under=95` | Line coverage of `pqc_sign` stays at or above 95%. |

## 3.1.2 PDF signing model

The original file is never rewritten. The signature lives in an incremental update appended
after the original bytes, so the signed range is simply `file[0 : L]` — the same idea as the
`/ByteRange` of a PAdES signature, without the CMS/X.509 layer.

**The update itself is canonical.** The tool writes the update by hand in one fixed,
deterministic format: a new document-information dictionary holding the `/PQC_*` fields (plus,
for the binary encoding, one stream object with the raw signature), a classic xref section for
those objects only, and a trailer pointing back to the original (`/Prev`). It never redefines an
original object. The verifier rebuilds the expected update from the signed fields and requires
`file[L:]` to match it **byte for byte**. Consequently nothing outside the signed range is
unauthenticated except the signature value itself, which is checked cryptographically — an
attacker cannot add a "shadow" update that overrides page content, and any appended data is
reported as `MODIFIED_AFTER_SIGNING`.

```
┌──────────────────────────────── signed.pdf ────────────────────────────────┐
│ original PDF bytes B  (length L)                     │ canonical update     │
│ %PDF-1.x … objects … xref … trailer … %%EOF          │ N 0 obj <</PQC_*>>   │
│ ◄──────────────── covered by the signature ────────► │ xref … trailer %%EOF │
└──────────────────────────────────────────────────────┴──────────────────────┘
                                                         rebuilt and compared
                                                         byte for byte by verify
```

Signed payload (canonical JSON, sorted keys, no spaces):

```json
{"alg":"ML-DSA-65","digest":"<SHA-384(B) hex>","digest_alg":"sha384",
 "key_fingerprint":"<SHA-256(alg‖0x00‖pk) hex>","signed_at":"2026-11-10T08:00:00Z",
 "signed_length":L,"v":"PQC-PDF-SIG-v1"}
```

The digest matches the algorithm's classical security strength (FIPS 204 §5.4 / FIPS 205 §10.2
pre-hash rule): SHA-256 for λ = 128, SHA-384 for λ = 192, SHA-512 for λ = 256. Binding `alg` and
`digest_alg` prevents algorithm/hash downgrade; binding `signed_at` and the fingerprint makes
every displayed field tamper-evident.

```mermaid
sequenceDiagram
    participant A as Alice (signer)
    participant F as signed.pdf
    participant B as Bob (verifier)
    A->>A: B = original bytes, L = len(B)
    A->>A: payload = JSON(alg, digest_alg, L, H(B), fp(pk), time)
    A->>A: sig = Sign(sk, payload)
    A->>F: append the canonical update: new /Info with /PQC_* (sig, pk, fields)
    B->>F: read /PQC_* from the latest /Info
    B->>B: rebuild payload from H(file[0:L]) and the fields
    B->>B: Verify(pk_embedded, payload, sig)?
    alt math fails
        B-->>B: INVALID_SIGNATURE
    else file[L:] differs from the rebuilt canonical update
        B-->>B: MODIFIED_AFTER_SIGNING
    else fp(pk_embedded) not in Bob's trusted keys
        B-->>B: UNTRUSTED_SIGNER
    else
        B-->>B: VALID
    end
```

**Why a trusted key is required.** The public key embedded in the PDF only lets the verifier
check the mathematics. An attacker who edits the content can generate her own key pair and
re-sign the whole file (`pqc-pdf attack-resign`); the result is mathematically valid with the
embedded key. Only a key the verifier already trusts — a pinned key or, in production, a
certificate chain (PKI) — exposes the forgery (`UNTRUSTED_SIGNER`).

### Trust: pinned keys or a certificate authority

The verifier answers three independent questions and shows them as a checklist:
**content unchanged** (the signature matches the signed bytes), **nothing added after signing**
(only the canonical update follows them) and **signer trusted**. A signer is trusted when its
key is pinned (`--trusted-key`) or when the PDF embeds a certificate, issued by a CA the
verifier trusts (`--ca`), that names this exact key (`pqc_sign/pki.py`). The certificate is
canonical JSON signed by the CA (ML-DSA-87 by default), checked for validity at the signing
time, and its SHA-256 is bound into the signed payload so it cannot be swapped. The web demo
uses this model: Bob trusts only the notary CA; Mallory's re-signed forgery carries no
certificate and is reported as `UNTRUSTED_SIGNER`.

## 3.1.3 Verification statuses

| Status | Exit code | Meaning |
|---|---|---|
| `VALID` | 0 | Signature verifies and the signer's key is trusted |
| `INVALID_SIGNATURE` | 2 | Signed content or signature fields were modified (or malformed) |
| `UNTRUSTED_SIGNER` | 3 | Mathematically valid, but signed with a key the verifier does not trust |
| `MODIFIED_AFTER_SIGNING` | 4 | Anything after the signed bytes differs from the canonical signature update (appended or replaced data) |
| `NOT_SIGNED` | 5 | No PQC signature found (or not a readable PDF) |

## 3.1.4 Measurement environment

Every benchmark run records its environment in `results/<run-id>/env.json`. The official run:

| Item | Value |
|---|---|
| Machine | Apple M5 Pro (`Mac17,9`), 15 cores, 24 GB RAM, macOS 26 (Darwin 25.6, arm64) |
| Runs | `results/20261111-085116-mac17-9` (latest, includes experiment 1C), `results/20261110-142728-mac17-9` and `results/20261110-142931-mac17-9` (two consecutive full runs, ~123 s each, on battery power — recorded in `env.json`). Run-to-run difference of the exp1 medians: 0.4 % median, ≤ 11 % worst case (sub-millisecond operations) |
| Python | 3.12 (uv-managed virtual environment) |
| liboqs | 0.16.0, built from source (commit `5a1a854`), flags `BUILD_SHARED_LIBS=ON OQS_USE_OPENSSL=ON OQS_USE_SHA2_OPENSSL=ON OQS_USE_SHA3_OPENSSL=OFF OQS_DIST_BUILD=ON OQS_BUILD_ONLY_LIB=ON CMAKE_BUILD_TYPE=Release` |
| Bindings / libraries | liboqs-python 0.16.0.2, cryptography 50.0.2 (OpenSSL), pypdf 7.0.0 |
| Timing | `time.perf_counter_ns`, garbage collector disabled inside timed regions, warm-up runs discarded |
| Key generation timing | key generation only — RSA/ECDSA keys are not DER-serialised inside the timed region |
| Iterations (full profile) | 500 (RSA, ECDSA, ML-DSA, Hybrid) · 100 (SLH-DSA-128f) · 30 (other SLH-DSA) · 5,000 ML-DSA distribution samples · 10 per file-size cell |

Implementation notes that affect interpretation (state them in the report):

- liboqs's SLH-DSA (vendored slhdsa-c) hashes with its own **portable C** SHA-2/SHAKE code, and
  ML-DSA uses liboqs's portable Keccak on arm64 — CPU hash instructions are not used, so SHA-2
  vs SHAKE results compare software implementations.
- In Experiment 2A, application pre-hashing uses Python `hashlib` (OpenSSL, hardware SHA-256)
  while library-internal hashing uses portable C; pure SLH-DSA also hashes the message twice
  (PRF_msg and H_msg).
- Timings include the Python binding overhead (ctypes for liboqs, cffi/Rust for cryptography),
  which is roughly constant per call and matters most for the fastest operations.
- liboqs-python copies the message into a C buffer, so `pure` / HashSLH-DSA modes briefly hold
  two copies of a document (≈ 2× file size of peak memory) and the copy time is part of the
  library-call time.
- The original document information (title, author, dates…) is copied into the new
  dictionary, so viewers still show it; encrypted PDFs are refused.
- Experiment 1C counts ML-DSA rejection-sampling iterations with the pure-Python reference
  implementation `dilithium-py` (counts only — all timings come from liboqs).
- ML-DSA signing in liboqs is hedged (fresh randomness per call), so signing time varies from
  call to call with the number of rejection-sampling iterations.
