# CSV Data Dictionary

> ⚠️ **`results/sample/` contains FAKE data** (`run_id = SAMPLE-FAKE`). Use it only to build
> chart/table layouts and slide/report structure. **Never quote sample numbers in the report.**
> Real data lives in `results/<YYYYMMDD-HHMMSS>-<host>/` together with `env.json`
> (measurement machine, library versions, liboqs build flags).

## General conventions

| Convention | Value |
|---|---|
| Encoding / delimiter | UTF-8, comma `,`, decimal point `.` |
| Time | milliseconds (ms), float |
| Size | bytes, integer |
| Empty cell | Not applicable (e.g. `sig_bytes` for a `verify` row) |
| Algorithm name | Exactly the display name shown by `pqc-pdf algorithms` (e.g. `SLH-DSA-SHA2-128f`) |
| `nist_level` | 1–5 for PQC algorithms; **empty** for RSA/ECDSA (not quantum-resistant) |

**Opening the files correctly:** Google Sheets (*File → Import*), or Excel *Data → From
Text/CSV* with Delimiter = Comma and a locale that uses `.` as the decimal separator (e.g.
English (United States)). Do not double-click the file in an Excel configured with a Vietnamese
locale — Excel will misread `0.125` as a date or a wrong number.

---

## Experiment 1 — Core performance

### `exp1_raw.csv` — every measurement (one row = one run of one operation)
Used for: distribution checks, computing any other statistic you need.

| Column | Type | Unit | Meaning |
|---|---|---|---|
| `run_id` | string | – | Benchmark run identifier (result directory name) |
| `algorithm` | string | – | Algorithm name |
| `family` | string | – | `classical`, `ml-dsa`, `slh-dsa`, `hybrid` (both `Hybrid-ECDSA-P256+ML-DSA-44`, a simplified non-RFC encoding, and `Composite-ML-DSA-65-ECDSA-P256`, RFC 10073) |
| `nist_level` | integer | – | NIST security level (empty for RSA/ECDSA) |
| `operation` | string | – | `keygen`, `sign`, `verify` |
| `iteration` | integer | – | Measurement index (from 0, warm-up runs excluded) |
| `time_ms` | float | ms | Duration of that measurement. `keygen` = key generation only (RSA/ECDSA keys are not DER-serialised inside the timed region) |
| `sig_bytes` | integer | byte | **Actual** signature length of that run (`sign` only; ECDSA DER signatures vary, mostly 70–72 B for P-256 and occasionally shorter) |

### `exp1_summary.csv` — statistics per (algorithm × operation)
Used for: log-scale speed & size bar charts, comparison table in Chapter 4.1.

| Column | Type | Unit | Meaning |
|---|---|---|---|
| `run_id`, `algorithm`, `family`, `nist_level`, `operation` | | | As above |
| `n` | integer | – | Number of samples |
| `mean_ms` | float | ms | Mean |
| `median_ms` | float | ms | Median — **recommended headline number**, robust to OS noise |
| `stdev_ms` | float | ms | Standard deviation |
| `p5_ms` | float | ms | 5th percentile |
| `p95_ms` | float | ms | 95th percentile |
| `min_ms` | float | ms | Minimum |
| `max_ms` | float | ms | Maximum |
| `pk_bytes` | integer | byte | Public key size (RSA/ECDSA: DER SubjectPublicKeyInfo; PQC: raw liboqs bytes) |
| `sk_bytes` | integer | byte | Secret key size (RSA/ECDSA: PKCS#8 DER; PQC: raw bytes) |
| `sig_bytes` | number | byte | Mean signature size (`sign` rows only); an integer when every signature has the same size, otherwise a decimal (ECDSA) |
| `sig_bytes_min` | integer | byte | Smallest observed signature |
| `sig_bytes_max` | integer | byte | Largest observed signature |

### `exp1_mldsa_distribution.csv` — ML-DSA signing-time distribution
Used for: histogram + boxplot illustrating rejection sampling (Chapter 4.1, slides 8–9).
Each sample signs a **different random message**. liboqs ML-DSA signing is hedged (fresh randomness per call), so the number of rejection iterations varies from sample to sample.

| Column | Type | Unit | Meaning |
|---|---|---|---|
| `run_id`, `algorithm` | | | As above (`ML-DSA-44/65/87`) |
| `sample` | integer | – | Sample index |
| `sign_time_ms` | float | ms | Signing time of that sample |

Interpretation hint: a right-skewed (long-tailed) distribution indicates a random number of loop
iterations. The theoretical expected number of iterations is ≈ 4.25 (44) / 5.1 (65) / 3.85 (87).
Part of the tail may come from OS noise — state this limitation in the report.

### `exp1_mldsa_rejections.csv` — rejection-sampling iterations per ML-DSA signature (experiment 1C)
Used for: the bar chart of iteration counts against the theoretical geometric distribution
(Chapter 4.1) — direct evidence for the long tail in `exp1_mldsa_distribution.csv`.
Counted with the pure-Python reference implementation `dilithium-py` (one mask expansion per
loop iteration); liboqs does not expose the count. Only counts come from it, never timings.

| Column | Type | Unit | Meaning |
|---|---|---|---|
| `run_id`, `algorithm` | | | As above (`ML-DSA-44/65/87`) |
| `sample` | integer | – | Signature index (each signs a different random message) |
| `iterations` | integer | – | Number of times the signing loop ran before a signature was accepted (≥ 1) |
| `expected_iterations` | float | – | Theoretical expectation from FIPS 204 Table 1: 4.25 / 5.1 / 3.85 |

The count follows a geometric distribution: P(k) = (1 − p)^(k−1) · p with p = 1 / expected. The FIPS 204 values are
analytical estimates (dominated by the z / r0 norm checks), so small deviations of a few percent
in the observed mean are expected — e.g. the 2026-11-11 run measured 4.36 / 5.17 / 4.04 over
2,000 signatures each.

---

## Experiment 2 — File size & hash functions

### `exp2_filesize_impact.csv` — sign/verify time for 100 KB / 5 MB / 50 MB files
Used for: stacked bar chart `t_hash_ms` + `t_crypto_ms` (Chapter 4.2).

| Column | Type | Unit | Meaning |
|---|---|---|---|
| `run_id`, `algorithm` | | | As above |
| `mode` | string | – | `pure`: the whole file goes into the signing function; `app-prehash`: the application hashes the file (SHA-256/384/512 by security level) and signs the digest — **not** HashML-DSA; `hash-slh-dsa`: standard FIPS 205 HashSLH-DSA (the library computes SHA-256(M) and signs the domain-separated encoding 0x01 ‖ len(ctx) ‖ ctx ‖ OID(SHA-256) ‖ SHA-256(M), FIPS 205 Alg. 23) |
| `operation` | string | – | `sign` or `verify` (`pure`-mode verify also hashes the whole file) |
| `file_label` | string | – | `100KB`, `5MB`, `50MB` |
| `file_bytes` | integer | byte | Exact file size |
| `iteration` | integer | – | Measurement index |
| `t_read_ms` | float | ms | Time to read the file from disk into RAM (reference only, **not** included in the total) |
| `t_hash_ms` | float | ms | Application-level hashing time (`app-prehash` only, Python `hashlib`/OpenSSL; 0 for other modes, where hashing happens inside liboqs in portable C — state this when comparing modes) |
| `t_crypto_ms` | float | ms | Time spent in the library's sign/verify call |
| `t_total_ms` | float | ms | `t_hash_ms + t_crypto_ms` |

### `exp2_memory.csv` — peak memory when signing a file from disk
Each row is measured in **its own process** (read file → (hash) → sign), so numbers do not interfere.

| Column | Type | Unit | Meaning |
|---|---|---|---|
| `run_id`, `algorithm`, `file_label`, `file_bytes` | | | As above |
| `mode` | string | – | As above, plus `app-prehash-stream`: hash in 1 MB chunks, never holding the whole file in RAM |
| `baseline_rss_bytes` | integer | byte | Peak RSS of the process so far (`ru_maxrss`) just before reading the file, i.e. after imports, key generation and one warm-up signature |
| `peak_rss_bytes` | integer | byte | Peak memory during the whole flow |
| `delta_rss_bytes` | integer | byte | `peak - baseline` — **the number to compare**. Values below ~100 KB are page-granularity noise |
| `wall_ms` | float | ms | Total time of the whole flow, **including** disk reads |

**Known measurement artefacts (state them when interpreting Experiment 2):**
- *Binding copy.* liboqs-python copies the message into a C buffer before calling liboqs, so in
  `pure` and `hash-slh-dsa` modes the process briefly holds **two** copies of the document
  (≈ 2× file size in `exp2_memory.csv`), and the copy time is included in `t_crypto_ms`.
  In `app-prehash` only the 32–64-byte digest crosses the binding.
- *Warm-up.* Experiment 2 uses at most 2 warm-up runs per cell (large files), versus 10 in
  Experiment 1.

### `exp2_sha2_vs_shake.csv` — SLH-DSA SHA-2 vs SHAKE families
Used for: grouped bar chart (Chapter 4.2). In liboqs 0.16.0, SLH-DSA computes both SHA-2 and SHAKE with
its own **portable C code** (no CPU hash instructions, no OpenSSL), so this compares the two hash
constructions as implemented in software — do not attribute differences to hardware SHA extensions.

| Column | Type | Unit | Meaning |
|---|---|---|---|
| `run_id`, `algorithm`, `operation`, `n`, `mean_ms`, `median_ms`, `stdev_ms` | | | As in `exp1_summary.csv` |
| `hash_family` | string | – | `SHA2` or `SHAKE` |
| `variant` | string | – | `s` (small) or `f` (fast) |

---

## Experiment 3 — PDF file bloat

### `exp3_pdf_bloat.csv`
Used for: bloat % chart per algorithm (Chapter 4.3).

| Column | Type | Unit | Meaning |
|---|---|---|---|
| `run_id`, `algorithm` | | | As above |
| `input_file` | string | – | Original PDF file name |
| `encoding` | string | – | `base64` (signature as a Base64 string in `/Info`) or `binary` (signature as a binary stream object; for tiny ECDSA signatures the stream object overhead can make `binary` larger than `base64`) |
| `original_bytes` | integer | byte | Original file size |
| `signed_bytes` | integer | byte | File size after signing |
| `added_bytes` | integer | byte | `signed - original` |
| `bloat_pct` | float | % | `100 × added / original` |
| `sig_raw_bytes` | integer | byte | Raw signature size |
| `sig_encoded_bytes` | integer | byte | Signature size as stored in the file: Base64 (exactly 4·⌈n/3⌉, stored verbatim as a PDF literal string, ≈ +33%) or raw binary |
| `pk_raw_bytes` | integer | byte | Raw size of the embedded public key |
| `verify_status` | string | – | Result of re-verifying the signed file (must be `VALID`) |
