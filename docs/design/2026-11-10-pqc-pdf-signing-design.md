# Design: Post-Quantum Digital Signatures (FIPS 204 & FIPS 205) for PDF Documents — Mini Project

- Date: 2026-11-10
- Scope: **all source code** (team member 1) of the Mini Project for *New Trends in IT* (MSc Computer Science, HCMUT).
- Origin: the team plan in Google Docs ("Implementation plan for Seminar & Mini Project…") plus the corrections agreed during review.
- Legend: **[Decided]** = decided by the user; **[Implementer's call]** = default chosen during implementation, the user may override; **[Builder's call]** = left to the implementer.

---

## 1. Intent

The 3-person team delivers a Seminar (PQC theory) and a Mini Project (experiments). The code is the single source of data for:

- **Member 3 (TV3)**: CSV files + figures → Mini Project results slides, report Chapter 4.
- **Member 1** (the user): the live demo in class, report Chapter 3.1, README.
- **The lecturer**: must be able to re-run everything (reproducible) and must not be able to fault the cryptographic correctness.

Therefore the code must: (1) measure with a sound methodology and produce clean data; (2) use a PDF-signing model that is correct security-wise (no "anyone can re-sign" hole); (3) give a stable, visual demo; (4) deliver CSVs early, in the agreed format.

## 2. Goals / Non-goals / Anti-goals

### Goals
1. A unified signing interface (`UnifiedSigner`) for RSA, ECDSA, ML-DSA, SLH-DSA and the hybrid ECDSA-P256 + ML-DSA-44.
2. A PDF sign/verify CLI: the signature covers the original bytes (ByteRange-style via incremental update), verification uses a **trusted public key**, with a tamper command and a command simulating an attacker re-signing.
3. An automated benchmark of 3 experiments, CSV output in a fixed schema + recorded measurement environment.
4. A plotting script from CSV (slide-quality PNG).
5. Packaging: native macOS run (official measurement environment) + a Linux Dockerfile for reproducibility.
6. A private GitHub repo with `AGENTS.md`, README, automated tests.

### Non-goals
- No standard PAdES/CMS signature recognized by Adobe Reader (we only model the ByteRange mechanism).
- No home-made cryptographic algorithms — only liboqs and `cryptography`.
- No GUI/web; a CLI is enough for the demo.
- No claim of conformance with IETF composite signatures — it is a "simplified composite".

### Anti-goals (failure even if it runs)
- Verification trusting the public key embedded in the PDF itself.
- Conclusions "baked into" the CSV/figures (e.g. forcing pre-hash to look faster) instead of letting measurements decide.
- Measurements without environment info (CPU, OS, liboqs version, build flags) → nobody can reproduce them.
- A demo that depends on Internet access or on Docker Desktop running.

## 3. Constraints

| Item | Value |
|---|---|
| Official measurement machine | Apple M5 Pro, macOS (Darwin 25), arm64 — ARM CPU; `sysctl` reports FEAT_SHA256, FEAT_SHA512 and FEAT_SHA3 (ARMv8.0 Crypto Extensions give SHA-1/SHA-256; SHA-512/SHA-3 are optional Armv8.2 features). **Note:** liboqs's PQC code uses none of these instructions (see S0) |
| Python | 3.12 (via `uv`); the system Python 3.14 is **not** used |
| Environment management | `uv` + `pyproject.toml` + `uv.lock` |
| liboqs | **0.16.0**, built from source; `liboqs-python` **0.16.0.x** (must match the liboqs version) |
| Other libraries | `cryptography` (RSA/ECDSA), `pypdf` ≥ 5.0 (incremental mode added in 5.0.0; called as `PdfWriter(<stream or path>, incremental=True)` — in pypdf 7 the `clone_from=` keyword does not work in incremental mode; currently 7.0.0), `matplotlib`, `fpdf2` (demo PDF generation) |
| Time | All code done within the week of 2026-11-10..16; sample CSVs to TV3 on 2026-11-10, real CSVs on 2026-11-13 |
| Language | All documentation, code, comments, CSV/column names and figure labels in English **[Decided]** |

### Verified facts about liboqs 0.16.0
- ML-DSA: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` — supports context strings (`sign_with_ctx_str`). **No HashML-DSA** in liboqs.
- SLH-DSA (FIPS 205, not round-3 SPHINCS+): names like `SLH_DSA_PURE_SHA2_128F`, `SLH_DSA_PURE_SHAKE_128F`, … and **HashSLH-DSA** such as `SLH_DSA_SHA2_256_PREHASH_SHA2_128F`.
- Confirmed on the real machine via `oqs.get_enabled_sig_mechanisms()` (S0); all signature sizes match FIPS.

## 4. Approaches

| Approach | Description | Trade-off |
|---|---|---|
| **A. Native macOS primary + Docker for packaging** | Benchmark/demo run natively on the M5 Pro; Linux Dockerfile for reproducibility | Cleanest numbers, stable demo; two environments to maintain, results are ARM-specific |
| B. Docker only | Everything in a container | One environment; but an extra VM layer adds measurement noise, demo depends on Docker Desktop |
| C. Native only | No Docker | Simplest; hard to reproduce, breaks the team's "Git/Docker packaging" commitment |

**[Decided] Approach A.** Reason: benchmark data feeds all of Chapter 4 and must be as clean as possible; Docker still satisfies the submission requirement.

Secondary choices:
- **[Decided]** In scope: verification against a trusted key + the "attacker re-signs" demo scene; ByteRange-style signing via incremental update.
- **[Implementer's call]** `pypdf` incremental update rather than `pyHanko`: pyHanko supports ML-DSA (≥ 0.35.1, 2026) but not SLH-DSA or our hybrid, and we want one liboqs-backed code path for all 16 algorithms without an X.509/CMS layer (out of scope).
- **[Implementer's call]** Private GitHub repo `pqc-pdf-signing`.

## 5. Architecture

```
pqc-pdf-signing/
├── AGENTS.md                  # guidance for AI agents (and humans) working in the repo
├── README.md                  # setup, demo, benchmark
├── pyproject.toml / uv.lock
├── Dockerfile                 # Linux, builds pinned liboqs 0.16.0
├── scripts/
│   ├── build_liboqs.sh        # pinned liboqs source build
│   ├── git-hooks/pre-commit   # gitleaks secret scan + private-key guard
│   ├── demo.sh                # step-by-step live demo with pauses
│   └── run_all_experiments.sh
├── src/pqc_sign/
│   ├── crypto_wrapper.py      # UnifiedSigner + Hybrid + key files
│   ├── pdf_signer.py          # PDF sign/verify, trust store, tamper, attack
│   ├── benchmark_runner.py    # 3 experiments → CSV
│   ├── plot_generator.py      # CSV → PNG
│   ├── fixtures.py            # sample PDFs (demo contract, 100KB/5MB/50MB)
│   ├── envinfo.py             # measurement environment capture
│   ├── algorithms.py / csv_schema.py / oqs_loader.py / sample_data.py
│   └── cli.py                 # `pqc-pdf` entry point
├── tests/
├── data/                      # generated PDF fixtures (large files gitignored)
├── results/
│   ├── sample/                # FAKE sample CSVs for TV3 (committed)
│   └── <run-id>/              # real runs: CSV + env.json + figures/
└── docs/
    ├── design/               # this design
    ├── plans/                # implementation plans per spec
    └── csv-data-dictionary.md # column-by-column guide for TV2/TV3
```

The four module names `crypto_wrapper`, `pdf_signer`, `benchmark_runner`, `plot_generator` are kept to match the team plan, slides and report.

## 6. Detailed design per spec

The project is split into specs implemented in order. Each spec gets its own plan (`docs/plans/`) and is finished, tested and committed before the next one.

### S0 — Repo foundation & environment
- `git` + private GitHub repo, `.gitignore`, `AGENTS.md`, README skeleton, gitleaks pre-commit hook.
- `pyproject.toml` (Python 3.12, src layout, entry point `pqc-pdf`), `uv.lock`, `pytest`, `ruff`.
- **[Implementer's call]** liboqs 0.16.0 is **built from source** by `scripts/build_liboqs.sh` with documented CMake flags, identical on macOS and in Docker: `-DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=ON -DOQS_USE_SHA2_OPENSSL=ON -DOQS_USE_SHA3_OPENSSL=OFF -DOQS_DIST_BUILD=ON -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release` (verified against the liboqs 0.16.0 sources: these flags only affect liboqs's *common* `OQS_SHA2_*` API, which **none of the benchmarked algorithms use**. SLH-DSA (vendored slhdsa-c) has its own portable-C SHA-256/512 and Keccak, including the HashSLH-DSA pre-hash; ML-DSA (mldsa-native, aarch64 backend) uses only SHAKE through liboqs's portable `plain-64bits` Keccak — no runtime dispatch and no ARMv8 SHA/SHA3 instructions on arm64. Python's `hashlib` uses its own bundled OpenSSL, a different build. Consequence: SHA-2 vs SHAKE results compare two portable-C implementations and must **not** be attributed to hardware SHA extensions). Installed locally, `OQS_INSTALL_PATH` points there. Homebrew bottles are not used for official numbers because their build flags are not controlled. `env.json` records version + flags + the OpenSSL version liboqs links against. Docker numbers are never mixed with official numbers.
- Smoke test: list algorithms, assert every algorithm in §7 is available.
- **[Implementer's call]** The deliverables for TV3 are pulled into S0: `docs/csv-data-dictionary.md` (schemas from S3) and `results/sample/*.csv` with fake data (`run_id = SAMPLE-FAKE`), so TV3 has the schema and sample CSVs right after S0.
- **Done when:** `uv run pytest` green; `uv run pqc-pdf algorithms` lists every algorithm.

### S1 — `crypto_wrapper.py` (UnifiedSigner)
- Common interface: `name`, `family` (`classical|ml-dsa|slh-dsa|hybrid`), `nist_level`, `generate_keypair() -> KeyPair`, `sign(msg) -> bytes`, `verify(msg, sig, pk) -> bool`, pk/sk/sig sizes.
- Registry mapping **unified display names** (used in CSV, e.g. `SLH-DSA-SHA2-128f`) ↔ liboqs names (`SLH_DSA_PURE_SHA2_128F`).
- Classical: RSA-PSS (MGF1-SHA256, salt = digest length) + SHA-256; ECDSA P-256/SHA-256, P-384/SHA-384 (DER signatures have variable length, mostly 70–72 B for P-256 and occasionally shorter → CSV records the actual length of every run).
- **Hybrid ECDSA-P256 + ML-DSA-44** ("simplified composite"): both sign the **same message** prefixed with a fixed domain separator; signature = length-prefixed parts; valid iff **both** are valid. Hybrid public key = length-prefixed concatenation of both keys.
- Key serialization: public key JSON `{"alg", "public_key_b64", "fingerprint"}`; secret key in a separate file (mode 600). Fingerprint = SHA-256(alg ‖ 0x00 ‖ pk), displayed as the first 16 hex digits in groups of 4.
- **Done when:** round-trip tests for every algorithm in §7; verification fails when 1 bit of message/signature changes; hybrid fails when only one component is broken.

### S2 — `pdf_signer.py` + CLI (PDF signing, trust store, demo)
**Signing model (modeled on PAdES ByteRange):**
1. Read the original PDF bytes `B` (length `L`).
2. The signed payload is a domain-separated, canonically encoded structure (e.g. sorted-key JSON or length-prefixed TLV): `"PQC-PDF-SIG-v1"`, `alg`, `digest_alg`, `signed_length = L`, `digest = H(B)`, `key_fingerprint`, `signed_at`. Every displayed metadata field (signing time, fingerprint, algorithm) is **inside** the payload, so it cannot be changed without breaking the signature; binding the algorithm name prevents downgrade. **[Implementer's call]** The digest matches the algorithm's classical security strength, following the pre-hash rule of FIPS 204 §5.4 ("at least λ bits … against collision and second preimage", λ = 128/192/256 for ML-DSA-44/65/87) and FIPS 205 §10.2 (8n bits, n = 16/24/32): SHA-256 for ML-DSA-44, SLH-DSA-128x and the Hybrid; SHA-384 for ML-DSA-65 and SLH-DSA-192x; SHA-512 for ML-DSA-87 and SLH-DSA-256x. Classical algorithms (no NIST PQC category) follow SP 800-57 Pt 1 strength: SHA-256 for RSA-2048 (112 bits), RSA-3072 and ECDSA-P256 (128 bits); SHA-384 for ECDSA-P384 (192 bits). `/PQC_DigestAlg` is written to the PDF.
3. **[Changed after the final review]** Write a **canonical, hand-written incremental update** (originally pypdf's writer; replaced because an attacker could append a different update overriding page content and still verify VALID): add to a new `/Info` (not `/Metadata` — `/Metadata` is the XMP stream) the keys `/PQC_Alg`, `/PQC_SignedLength` (= `L`), `/PQC_Signature`, `/PQC_PublicKey`, `/PQC_KeyFingerprint`, `/PQC_SignedAt`, `/PQC_DigestAlg`. Bytes `B` stay untouched at the start of the file.
4. Signature encoding: Base64 in a PDF string (default); option `--encoding binary` stores the signature in a binary stream (used by Experiment 3 to measure the ~33% Base64 overhead).

**Verification:**
1. Read `/PQC_*` from the last update; take `L`, hash `file[0:L]`, rebuild the payload, check the signature.
2. **Trusted key:** `--trusted-key <file.pub.json>` or `--trust-store <dir>` is mandatory. The fingerprint of the key embedded in the PDF is compared with the trusted key; mismatch → `UNTRUSTED_SIGNER` even if the signature is mathematically valid. The embedded key is only used for display/matching, never trusted on its own.
3. Detect **anything after the signed range other than the canonical update** → `MODIFIED_AFTER_SIGNING`: the verifier rebuilds the expected update from the signed fields and compares `file[L:]` byte for byte.
4. The result is one of: `VALID`, `INVALID_SIGNATURE` (content modified), `UNTRUSTED_SIGNER`, `MODIFIED_AFTER_SIGNING`, `NOT_SIGNED`. Distinct exit codes per status; clear colored output for the demo.

**CLI commands (`pqc-pdf …`):**
| Command | Purpose |
|---|---|
| `algorithms` | List algorithms and key/signature sizes |
| `keygen --alg <A> --out <prefix>` | Generate a key pair |
| `sign <in.pdf> --key <sk> --out <signed.pdf> [--encoding base64\|binary]` | Sign and embed |
| `verify <signed.pdf> --trusted-key <pk>` | Verify |
| `inspect <signed.pdf>` | Show the embedded signature info |
| `tamper <signed.pdf> --out <tampered.pdf> [--find X --replace Y]` | Modify content inside the signed range, keeping the file openable |
| `attack-resign <signed.pdf> --out <forged.pdf>` | Simulate an attacker: modify content, generate a new key, re-sign everything |

**Demo PDF:** `fixtures.py` generates `contract_demo.pdf` with `fpdf2` and **content-stream compression disabled**, containing a line such as "Total contract value: 1,000,000 VND". `tamper` by default replaces `1,000,000` → `9,000,000` (same length) so the file still opens and the audience sees the amount change. **[Implementer's call]** `fpdf2` because it is light and lets us control compression.

**Live demo script (`scripts/demo.sh`):** keygen (ML-DSA-65) → sign → verify `VALID` → open the PDF → tamper → verify `INVALID_SIGNATURE` → attack-resign → verify with the real signer's trusted key → `UNTRUSTED_SIGNER` (message: "this is why PKI is needed") → quick repeat with SLH-DSA-SHA2-256s to show the bigger file. Offline, each step waits for Enter.

**Done when:** tests for all 5 verification statuses; signed/tampered files still open with pypdf; `attack-resign` yields `UNTRUSTED_SIGNER` with the real key but `VALID` if one (wrongly) trusts the attacker's key — this test illustrates why a trusted key is required.

### S2b — Demo web UI (`pqc-pdf ui`) **[Decided: user asked for a polished UI for the class demo]**
A local, **fully offline** single-page web app that drives the same library as the CLI, for
presenting on a projector. Built from a written design brief and
tested end-to-end with Playwright.

- **Audience / job:** lecturer and classmates watching a projector from the back of a room. The
  job is to make every step's outcome unmistakable (status readable at a glance) and to show the
  cost of post-quantum signatures (bytes and milliseconds) next to classical ones.
- **Story (a real sequence, so numbered steps are justified):** 1 Create contract (or upload any
  PDF) → 2 Generate Alice's key (algorithm picker, all 16 registry algorithms) → 3 Sign as Alice →
  4 Verify with Bob's trust store (Bob trusts only Alice) → 5 Tamper (`1,000,000` → `9,000,000`;
  for uploaded PDFs without that text: flip one byte inside the signed range) → 6 Mallory forges
  and re-signs → verify → `UNTRUSTED_SIGNER`. Each document (original / signed / tampered /
  forged) is a tab; the PDF is shown with the browser's built-in viewer so the changed amount is
  visible.
- **Memorable element:** a verification seal stamped onto the document preview, colored and
  worded by status (VALID / INVALID SIGNATURE / UNTRUSTED SIGNER / MODIFIED AFTER SIGNING /
  NOT SIGNED). It is the only orchestrated motion (stamps in on verify; respects
  `prefers-reduced-motion`).
- **Signature report panel:** algorithm, NIST level, digest, signature/public-key size with a
  bar against ECDSA-P256, file size before/after (+%), sign and verify time of this action,
  signer vs. trusted fingerprints.
- **Compare view:** one live run of keygen/sign/verify for every core algorithm on the current
  contract: signature size (log bar), signed-file bloat, sign/verify ms — labelled "single live
  run; see benchmark results for statistics". Later (S4/S5) also shows the benchmark figures from
  the latest `results/<run-id>/figures/`.
- **Design tokens [Implementer's call]:** light theme for projector contrast; paper `#FFFFFF` document
  on a cool archive-grey desk `#E8ECF1`; ink `#17213A`; muted `#5B6577`; rules `#C9D1DC`; status
  colors seal-green `#1F7A4D`, wax-red `#B3261E`, ochre `#A26500`, plum `#6E3FA3`. Type:
  Schibsted Grotesk (UI and headings), IBM Plex Mono only for fingerprints/hex data. Fonts are
  vendored (OFL) — no CDN, works offline.
- **Stack [Implementer's call]:** FastAPI + uvicorn bound to `127.0.0.1`, vanilla HTML/CSS/JS (no
  build step, no external requests). One in-memory demo session with a temporary workspace; file
  access restricted to the session's known documents; uploads limited to 60 MB.
- **Done when:** API tests (FastAPI TestClient) cover the whole story and error cases; a
  Playwright end-to-end test clicks through the full story headlessly and asserts each status and
  screenshot; screenshots are reviewed for layout at 1440×900 and 1920×1080 and at 390 px width.

### S3 — `benchmark_runner.py` (3 experiments → CSV)
**General measurement rules:**
- `time.perf_counter_ns()`, `gc.disable()` inside measurement loops, 10 warm-up runs per operation (discarded).
- Each run creates `results/<YYYYMMDD-HHMMSS>-<host>/` with the CSVs + `env.json` (CPU, OS, RAM, Python, liboqs/liboqs-python/cryptography/pypdf versions, liboqs build info, power source if available, git commit).
- README guidance: plugged in, heavy apps closed, run twice to check stability.
- Iteration counts and algorithm lists live in a config so `--quick` runs fast during development and the full run is used for official numbers.
- **No pre-written conclusions.** CSVs contain measurements only; interpretation is TV3's job.

**Experiment 1 — Core performance, hybrid, ML-DSA signing-time distribution**
- Input: a 32-byte message in RAM.
- 1A: KeyGen/Sign/Verify for every algorithm in §7. Iterations: 500 (RSA, ECDSA, ML-DSA, Hybrid), 30 (SLH-DSA `-s` and 192/256), 100 (SLH-DSA 128f) **[Implementer's call, configurable]**. RSA-3072 keygen can be slow and highly variable — accepted, all samples recorded.
- 1B: ML-DSA-44/65/87 signing-time distribution: **5,000 samples per algorithm, each with a different random message.** liboqs ML-DSA signing is *hedged* (fresh 32-byte `rnd` per call, FIPS 204 Alg. 2), so the rejection count varies even for a repeated message; distinct messages additionally rule out any message-dependent caching effect. All samples exported for histogram + boxplot.
- 1C (stretch, S6): count rejection-loop iterations with an instrumented `dilithium-py` and compare with the theoretical expectation (~4.25 / 5.1 / 3.85) — direct evidence for the "long tail from rejection sampling" claim.
- Output: `exp1_raw.csv`, `exp1_summary.csv`, `exp1_mldsa_distribution.csv`.

**Experiment 2 — File size & hash architecture**
- Input: synthetic 100 KB / 5 MB / 50 MB PDFs (generated by `fixtures.py`, incompressible pseudo-random content, fixed seed). The file is read into RAM **before** timing (disk I/O separated from measurement); `T_read` is recorded separately for reference.
- 2A (Pure vs Pre-hash), per file size:
  - ML-DSA-65: `pure` (whole bytes into `sign`) vs `app-prehash` (application-level hash → sign the digest). Note: liboqs has no HashML-DSA.
  - SLH-DSA-SHA2-128f: `pure` vs `app-prehash` vs **`hash-slh-dsa`** (standard FIPS 205 HashSLH-DSA, `SLH_DSA_SHA2_256_PREHASH_SHA2_128F`).
  - Record `T_hash` (application hashing, if any) and `T_crypto` separately; at least 10 iterations per cell **[configurable]**.
  - Measure both `sign` and `verify` (pure-mode verify also hashes the whole file).
  - **Caveat to state in the report:** the hashing paths are not like-for-like — `app-prehash` uses Python `hashlib` (OpenSSL, hardware SHA-256), while `pure` and `hash-slh-dsa` hash inside liboqs with portable C; pure SLH-DSA also passes the message through hashing twice (PRF_msg and H_msg, FIPS 205 Alg. 19). Differences therefore mix implementation effects with standard-level effects.
  - **Memory [Implementer's call]:** measured separately from timing. Each cell (algorithm × mode × file) runs in **its own child process** performing the whole "sign a file from disk" flow (read → (hash) → sign), recording baseline RSS before reading and peak `ru_maxrss` after signing (bytes; note macOS reports bytes, Linux KB). An extra mode `app-prehash-stream` (hash in 1 MB chunks, never holding the whole file in RAM) exists only in `exp2_memory.csv`; its `wall_ms` includes I/O and is documented as such. `tracemalloc` is not used (it cannot see liboqs's C-side allocations).
- 2B (SHA-2 vs SHAKE): SLH-DSA-SHA2-128f vs SHAKE-128f and SHA2-128s vs SHAKE-128s — KeyGen/Sign/Verify on a 32-byte message. Both families run on liboqs's portable-C hash code, so this compares the hash constructions as implemented in software, not CPU hash instructions.
- Output: `exp2_filesize_impact.csv`, `exp2_memory.csv`, `exp2_sha2_vs_shake.csv`.

**Experiment 3 — PDF file bloat**
- Input: a small PDF (contract ~100 KB), optionally also 1 MB.
- Sign with every algorithm in §7 × 2 encodings (`base64`, `binary`), using `pdf_signer` itself.
- Baseline = the original file (an incremental update leaves the original part unchanged). Record original size, signed size, added bytes, % bloat, raw signature size, encoded size.
- Confirm every signed file is `VALID` (column `verify_status`).
- Output: `exp3_pdf_bloat.csv`.

**CSV schemas:** frozen here at column level; details in `docs/csv-data-dictionary.md`. Conventions: "long/tidy" (one row per measurement), `algorithm` uses the unified display names, times in **ms** (float), sizes in **bytes** (int), `run_id` column.
- `exp1_raw.csv`: `run_id, algorithm, family, nist_level, operation(keygen|sign|verify), iteration, time_ms, sig_bytes` (`sig_bytes` = actual length of that run, important for ECDSA DER; empty for keygen/verify)
- `exp1_summary.csv`: `run_id, algorithm, family, nist_level, operation, n, mean_ms, median_ms, stdev_ms, p5_ms, p95_ms, min_ms, max_ms, pk_bytes, sk_bytes, sig_bytes, sig_bytes_min, sig_bytes_max` (`sig_bytes` = mean)
- `exp1_mldsa_distribution.csv`: `run_id, algorithm, sample, sign_time_ms`
- `exp2_filesize_impact.csv` (timing): `run_id, algorithm, mode(pure|app-prehash|hash-slh-dsa), operation(sign|verify), file_label, file_bytes, iteration, t_read_ms, t_hash_ms, t_crypto_ms, t_total_ms` (`t_total_ms = t_hash_ms + t_crypto_ms`, excluding `t_read_ms`)
- `exp2_memory.csv` (memory): `run_id, algorithm, mode(pure|app-prehash|app-prehash-stream|hash-slh-dsa), file_label, file_bytes, baseline_rss_bytes, peak_rss_bytes, delta_rss_bytes, wall_ms`
- `exp2_sha2_vs_shake.csv`: `run_id, algorithm, hash_family, variant(s|f), operation, n, mean_ms, median_ms, stdev_ms`
- `exp3_pdf_bloat.csv`: `run_id, input_file, algorithm, encoding, original_bytes, signed_bytes, added_bytes, bloat_pct, sig_raw_bytes, sig_encoded_bytes, pk_raw_bytes, verify_status`

**Sample CSVs for TV3:** delivered in S0 (`results/sample/`, `run_id = SAMPLE-FAKE`). In S3, if a schema must change, update the data dictionary + sample CSVs together and tell TV3. Sample data is never mixed into real results.

**Done when:** `--quick` runs all 3 experiments in under ~2 minutes; tests check CSV columns; one full run on the measurement machine, results + `env.json` committed.

### S4 — `plot_generator.py`
- Input: one `results/<run-id>/` directory; output `figures/*.png` (300 dpi) and `*.svg`.
- Figures:
  1. Log-scale bars of KeyGen/Sign/Verify time per algorithm (colored by family).
  2. Log-scale bars of pk/sig size.
  3. Histogram + boxplot of ML-DSA-44/65/87 signing time.
  4. Stacked bars `T_hash` + `T_crypto` by file size and mode (Experiment 2A); peak-memory chart.
  5. SHA-2 vs SHAKE (grouped bars).
  6. PDF bloat % per algorithm, base64 vs binary.
- English axis labels, units and captions; small `run_id` in a corner.
- Consistent colors per algorithm family, legible in grayscale print.
- **Done when:** running on `results/sample/` and on real results produces all 6 figure groups; a smoke test checks the files.

### S5 — Packaging, docs, demo preparation
- `Dockerfile` (Linux, Python 3.12, pinned liboqs 0.16.0 build with the same flags, `uv sync --frozen`); `docker run … pqc-pdf demo` and `… bench --quick` work. README states: official numbers come from native macOS, Docker is for reproducibility only.
- README: setup on macOS/Linux/Docker, demo, benchmark, repo layout, how to read the CSVs.
- `docs/csv-data-dictionary.md` for TV2/TV3.
- Chapter 3.1 material (architecture diagram, sign/verify flow) — **[Builder's call]** Markdown + Mermaid.
- Demo rehearsal: `scripts/demo.sh` runs fully offline, with a reset command.

### S6 — Extensions (only if time allows, in this order) — **all four implemented on 2026-11-11**
1. Rejection-loop counting with `dilithium-py` (Experiment 1C) — `exp1_mldsa_rejections.csv`, figure `fig3_mldsa_rejections`.
2. Mini-CA: a CA signs the signer's public key; verification uses the CA key instead of pinning each key — `pqc_sign/pki.py`, `ca-init` / `ca-issue` / `sign --cert` / `verify --ca`, used by the web demo.
3. GitHub Actions running `pytest` + `bench --quick` on Ubuntu — `.github/workflows/tests.yml`.
4. Cross-check Python numbers against liboqs's `speed_sig` (C) to quantify binding overhead — not done (optional).

## 7. Benchmark algorithm matrix

| Group | Algorithm (display name) | Notes |
|---|---|---|
| Classical | RSA-2048, RSA-3072 | PSS + SHA-256 |
| | ECDSA-P256, ECDSA-P384 | SHA-256 / SHA-384 |
| FIPS 204 | ML-DSA-44, ML-DSA-65, ML-DSA-87 | Levels 2/3/5 |
| FIPS 205 | SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f | Small vs Fast (7,856 B vs 17,088 B) |
| | SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f | SHA-2 vs SHAKE pair |
| | SLH-DSA-SHA2-192f | 35,664 B signature |
| | SLH-DSA-SHA2-256s | 29,792 B signature (level 5) |
| | SLH-DSA-SHA2-256f | 49,856 B — the largest **[Implementer's call: added]** |
| | HashSLH-DSA-SHA2-128f (SHA-256 pre-hash) | Experiment 2A only |
| Hybrid | Hybrid-ECDSA-P256+ML-DSA-44 | Simplified composite (non-RFC encoding, kept as the original scheme); `nist_level` 2 comes from ML-DSA-44 only (ECDSA is not quantum-resistant) |
| | Composite-ML-DSA-65-ECDSA-P256 | RFC 10073 `id-MLDSA65-ECDSA-P256-SHA512` (OID 1.3.6.1.5.5.7.6.45), RFC key/signature encodings, verified against the Appendix E vector; `nist_level` 3 comes from ML-DSA-65 only **[Added in S7]** |

## 8. Changes from the original team plan — tell TV2 and TV3

1. Verification uses a **trusted key**, never the key embedded in the PDF; the demo adds the scene "attacker re-signs → UNTRUSTED_SIGNER" (suggest TV3 link it to the PKI/X.509 slide of the Seminar).
2. The signature is stored in `/Info` via an incremental update (not `/Metadata`) and covers the original bytes like PAdES `/ByteRange`.
3. Chrome (default since Chrome 131) and Cloudflare deploy **hybrid key exchange** (X25519MLKEM768), not hybrid signatures. For composite signatures cite **RFC 10073** (IETF LAMPS composite ML-DSA, Proposed Standard, Nov 2026; formerly `draft-ietf-lamps-pq-composite-sigs`), which defines `id-MLDSA44-ECDSA-P256-SHA256`. Our hybrid is a simplified composite: RFC 10073 signs M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-256(M), we sign a fixed label ‖ M.
4. SLH-DSA signature sizes: 7.9 kB → 49.9 kB (decimal; 7,856 B to 49,856 B, FIPS 205 Table 2). 192f = 35.7 kB is larger than 256s = 29.8 kB. Fix "~7.8–30 KB" and "~30 KB is the maximum".
5. Replace "absolute hash security" with "relies only on hash-function security assumptions".
6. Application-level "pre-hash" is **not** HashML-DSA. Experiment 2A adds standard FIPS 205 HashSLH-DSA. Do not pre-write "pre-hash is clearly faster" — wait for the numbers.
7. Rejection-sampling figure: histogram of 5,000 samples with distinct messages, not just a 500-sample boxplot.
8. Do **not** attribute SHA-2 vs SHAKE differences to CPU SHA extensions (neither x86 SHA-NI nor ARMv8): liboqs's SLH-DSA and ML-DSA code hashes with portable C on this machine. The measurement machine is an Apple M5 Pro (arm64).
9. Experiment 2A must state its methodology caveat: application pre-hashing uses OpenSSL (`hashlib`, hardware SHA-256) while library hashing uses portable C, and pure SLH-DSA hashes the message twice — differences mix implementation and standard effects.
10. Code schedule compressed to one week (2026-11-10..16): sample CSVs on 11-10, real CSVs + figures on 11-13 — TV2/TV3 adjust their slide/report schedule accordingly.

## 8b. Schedule **[Decided: all code done in the week of 2026-11-10..16]**

| Day | Code milestone |
|---|---|
| Mon 11-10 | S0 (incl. sample CSVs + data dictionary to TV3 the same day), S1 |
| Tue 11-11 | S2 — sign/verify/tamper/attack demo working |
| Wed 11-12 | S3 — 3 experiments, `--quick` mode |
| Thu 11-13 | Official benchmark run → real CSVs to TV3; S4 figures |
| Fri 11-14 | S5 — Docker, README, Chapter 3.1 material, demo rehearsal |
| Sat–Sun 11-15..16 | Buffer; S6 if time allows |

If late, cut in this order: S6 → `exp2_memory` → the `--encoding binary` variant of Experiment 3 → Docker only needs to run `--quick`. Never cut: trust store, ByteRange, Experiment 1, the demo.

## 9. Left to the builder
- The exact binary format of hybrid signatures/keys (as long as it is length-prefixed and tested).
- The `MODIFIED_AFTER_SIGNING` detection mechanism.
- `argparse` or another CLI library (prefer few dependencies).
- Internal module structure, helper names.
- Diagram format for Chapter 3.1.

## 10. Workflow
- For each spec S0…S5 (and S6 if done): write an implementation plan → implement test-first → verify → review → commit and push.
- Small commits, English Conventional Commits.
- Never commit large PDFs (5 MB/50 MB) — regenerate them with `fixtures.py` and a fixed seed.
