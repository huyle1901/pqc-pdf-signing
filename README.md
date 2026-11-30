# pqc-pdf-signing — Post-Quantum Digital Signatures (FIPS 204 & FIPS 205) for PDF Documents

Mini project for the course *New Trends in IT* (MSc Computer Science, HCMUT). The code consists of:

- `crypto_wrapper` — a unified signing interface (17 algorithms) for RSA, ECDSA, ML-DSA (FIPS 204), SLH-DSA (FIPS 205), the simplified hybrid ECDSA-P256 + ML-DSA-44 (non-RFC encoding) and the RFC 10073 composite ML-DSA-65 + ECDSA-P256.
- `pdf_signer` — ByteRange-style PDF signing/verification (incremental update), verification against a trusted key, tamper/attack demo.
- `benchmark_runner` — 3 experiments, CSV output.
- `plot_generator` — figures from the CSVs.

## Requirements

- macOS arm64 (official measurement machine) or Linux / Docker
- [uv](https://docs.astral.sh/uv/), Homebrew `cmake`, `openssl@3`, `gitleaks`

## Setup

```bash
brew install cmake openssl@3 gitleaks
bash scripts/build_liboqs.sh     # builds liboqs 0.16.0 with pinned flags into third_party/
uv sync
git config core.hooksPath scripts/git-hooks
uv run pytest -q
```

## Live demo

**Web UI (recommended for the class):**

```bash
uv run pqc-pdf ui            # opens http://127.0.0.1:8765/ — fully offline
```

Six steps: create (or upload) a contract → generate Alice's key (any of the 17 algorithms;
a notary CA certifies it) → sign → Bob, who trusts only the CA, verifies (`VALID`, signer
"Alice") → Mallory changes 1,000,000 to 9,000,000 (`INVALID SIGNATURE`, the changed amount is
highlighted) → Mallory re-signs with her own key (`UNTRUSTED SIGNER`: no certificate). Every
verification shows a three-line checklist: content unchanged, nothing added, signer trusted.
The *Compare algorithms* view signs the same contract with every algorithm and shows signature
size, file growth and timings. *Page text* shows the extracted text with changes highlighted;
*PDF file* shows the real PDF in the browser's viewer.

### Results view

*Results* (`B`, `#results`) shows a benchmark run next to the standards position of each
algorithm. Every number comes from the run's CSV files (`GET /api/results`); the only computation
is a median, a mean, a count, the per-row hashing share and the model curve below. Each chart has
a *Table view* button with the same values (also for marks the chart could not place) and a
readout for the focused or hovered mark (Tab to the chart, then the arrow keys).

- **Signature size against time** (`exp1_summary.csv`): one point per algorithm; further right is a
  larger signature, higher is a slower sign / verify / key generation (switch with the buttons).
  Both axes are logarithmic, so equal distances are equal ratios. Each time is a median of n runs.
- **ML-DSA signing attempts** (`exp1_mldsa_rejections.csv`): bars are the measured number of
  signatures that needed k attempts; the line is the FIPS 204 model (geometric, p = 1/E[k], from
  the expected iterations in Table 1), not a measurement. The note under each chart gives the
  number of signatures the model expects beyond the last plotted k.
- **Document size and signing time** (`exp2_filesize_impact.csv`): each bar is drawn to the median
  total time of the file sizes in the run (100 KB, 5 MB and 50 MB in the full benchmark), split by the median share of application hashing
  (`t_hash_ms / t_total_ms`, taken per row, then the median). In pure and HashSLH-DSA modes the
  library hashes the document itself, so that time is inside the library call. Each panel has its
  own time axis.
- **PDF growth after signing** (`exp3_pdf_bloat.csv`): bytes added by the signature update,
  Base64 against binary, per algorithm, for the chosen input file.

The run picker lists the runs under `results/` (newest first; the sample last). The default is the
newest complete real run, else the newest real run (incomplete), else the sample. The run header shows the date, profile, machine, CPU,
memory and OS from `env.json`. A run is complete when it has `env.json`, `exp1_summary.csv`,
`exp1_mldsa_rejections.csv`, `exp2_filesize_impact.csv` and `exp3_pdf_bloat.csv`; an incomplete run
is listed, and when no real run is complete it is the default; the header names the missing files,
while the charts that need them say "No data: <file> is not in this run". Algorithms with no row in `exp1_summary.csv` are
listed as "Not in this run". The **SAMPLE DATA** banner shows whenever the selected run's CSV rows
carry the sample run id `SAMPLE-FAKE`, wherever the directory is (the committed `results/sample/`
holds fake values for layout only); a real run never carries it. Set
`PQC_RESULTS_DIR` to read results from another directory (default: `results/` of the checkout).
`GET /api/results/runs` lists the runs; `GET /api/results?run=<id>` returns 404 for an unknown run
and 422, naming the file, for a malformed CSV. Family colours are the same palette as the figures
from `plot_generator` (`algorithms.FAMILY_COLORS`, served by `GET /api/algorithms`), and families also differ by marker shape.

The **standards panel** (from `static/standards.json`, no network) gives, per algorithm: the
ETSI TS 119 312 status for AdES signatures (recommended, legacy, excluded, not listed or *not
stated*), the related IETF RFCs, and the fit with NSA CNSA 2.0 (yes, no or not stated). *Not
stated* means the cited sources say nothing about that algorithm; it is not a "no". *Derived* marks
a CNSA 2.0 fit that no source states for the algorithm itself but follows from what it does state
(for example, CNSA 2.0 names ML-DSA-87, so the other ML-DSA sets do not meet it). Every fact has a
source and a confidence (primary or secondary); the source list is at the foot of the panel. The
CNSA 2.0 source is a vendor summary, not the NSA document.

### Recording the demo

```bash
uv run pqc-pdf ui --recording
```

The page opens on *Why now*, a sourced timeline of the post-quantum transition that frames the
talk; the *Start the demo* button (or `D`) moves to the live story. The current view is kept in
the URL hash (`#whynow`, `#demo`, `#compare`, `#inside`), so a reload or the browser's back
button returns to the same view.

With `--recording` the notary CA key, Alice's keys and the previous signer's key persist in `~/.pqc-notary-recording/keys/`
(a private directory; key files are mode 0600), so fingerprints stay the same across *Start over*,
restarts and re-takes. A badge next to the title reads "Recording keys"; it also reports each key
that had to be regenerated (its file was unreadable or held another algorithm). The command refuses to start
if the key directory cannot be created or written. Delete that directory to start with
new keys. Everything else (documents, signatures) is rebuilt on each run.

Step 1 has a sample picker next to the upload button; choose one and press *Load sample*:

| Sample | Purpose |
|---|---|
| Sales contract | The standard story: the amount 1,000,000 VND that Mallory later edits. |
| Invoice | A short one-page document for a second signing; it carries the same amount. |
| Quarterly report (6 pages) | A multi-page document to show page text and file growth. It has no 1,000,000 amount, so the shadow-update scene is unavailable (the demo says so). |
| Contract already signed by someone else | Signed by a previous signer the notary does not certify: shows `UNTRUSTED SIGNER` until Alice re-signs it. Works with the shadow-update scene too. |
| Corrupted PDF | A truncated file; the demo refuses it with a clear message. |
| Not a PDF | Plain text with a `.pdf` name; refused as well. |

**Stage mode** (`S`, or the *Stage* button) is for projectors and screen recordings: it hides the
tagline and every step but the current one, and requests full screen. The
choice is remembered in the browser; `S` or `Esc` on the page leaves it (leaving full screen with the
browser's own `Esc` keeps stage mode). The signature report moves into a drawer
(*Show report* / *Hide report*).

**Keyboard shortcuts** (press `?` for the same list in the page; shortcuts are ignored while
typing in a field):

| Group | Keys | Action |
|---|---|---|
| Story | Space or → | Next story step |
| Story | V | Verify the shown document |
| Story | R | Start over (press twice) |
| Documents | 1–5 | Show a document tab |
| Documents | ← | Previous document tab |
| Views | D | Live demo |
| Views | C | Compare algorithms |
| Views | I | Inside the algorithm |
| Views | B | Benchmark results |
| Views | W | Why now |
| Display | S | Stage mode on or off |
| Display | ? | This list of shortcuts |
| Display | Esc | Close this list, or leave stage mode |

The story keys work on the Live demo view only; on the other views Space keeps its normal behaviour
(it scrolls the page), and so does Space on a text region or button you reached with Tab. A held key
acts once. With a document tab focused, ← and → move between the tabs.

**Inside the algorithm** (third tab at the top): *ML-DSA lab* signs a message you type and replays
every attempt of the signing loop with its four rejection gates (the actual values against their
bounds) and the c̃ / z / h split of the signature; two signatures of the same message differ
because liboqs signs hedged. *SLH-DSA lab* takes a real liboqs signature, splits it into R / FORS /
hypertree layers and draws the path it takes (try 128s against 128f); flipping one bit turns the
damaged layer red. *PDF anatomy* is a byte map of the original, signed, tampered and shadowed
files. Two extra scenes: *shadow update* appends a revision that shows another amount and is
reported as `MODIFIED_AFTER_SIGNING`; *signing fault* flips one bit of the finished signature
before the signer's self-check (a simulated fault), and the signer refuses to release the PDF
because it verifies its own output.

Demo walkthrough: run the six steps, open *Inside the algorithm*, sign the same message twice in the
ML-DSA lab, switch to SLH-DSA and flip one bit, then open *PDF anatomy* for the signed file and run
the shadow scene. Finish on *Results* (`B`): the size–speed chart, the ML-DSA attempts against the
model, and the standards table. The ML-DSA lab uses `dilithium-py` and the SLH-DSA lab a pure-Python FIPS 205
verifier, for inspection only; benchmark numbers always come from liboqs.

Demo API (JSON, local only): `POST /api/lab/mldsa`, `POST /api/lab/slhdsa`,
`GET /api/anatomy/{role}`, `POST /api/shadow`, `POST /api/fault`; invalid requests return 400 with
`{"error": ...}`.

**Terminal version:**

```bash
bash scripts/demo.sh          # pauses before each step; --auto runs without pauses
```

## CLI

```bash
uv run pqc-pdf algorithms                                   # algorithms + key/signature sizes
uv run pqc-pdf fixtures --out data                          # demo contract + 100KB/5MB/50MB PDFs
uv run pqc-pdf keygen --alg ML-DSA-65 --out keys/alice      # keys/alice.pub.json + .key.json
uv run pqc-pdf sign data/contract_demo.pdf --key keys/alice.key.json --out signed.pdf
uv run pqc-pdf verify signed.pdf --trusted-key keys/alice.pub.json
uv run pqc-pdf inspect signed.pdf
uv run pqc-pdf tamper signed.pdf --out tampered.pdf
uv run pqc-pdf attack-resign signed.pdf --out forged.pdf

# certificate authority: trust a CA instead of pinning every key
uv run pqc-pdf ca-init --alg ML-DSA-87 --out keys/ca
uv run pqc-pdf ca-issue --ca keys/ca.key.json --subject Alice --pub keys/alice.pub.json --out keys/alice.cert.json
uv run pqc-pdf sign data/contract_demo.pdf --key keys/alice.key.json --cert keys/alice.cert.json --out signed.pdf
uv run pqc-pdf verify signed.pdf --ca keys/ca.pub.json
uv run pqc-pdf sample-csv --out results/sample              # FAKE sample CSVs (layout only)
```

`verify` exit codes: 0 `VALID`, 2 `INVALID_SIGNATURE`, 3 `UNTRUSTED_SIGNER`,
4 `MODIFIED_AFTER_SIGNING`, 5 `NOT_SIGNED`, 1 usage error.

## Benchmark

```bash
bash scripts/run_all_experiments.sh          # full profile + figures (plug in, close heavy apps)
uv run pqc-pdf bench --profile quick         # ~15 s smoke run
uv run pqc-pdf bench --profile full --only exp3
uv run pqc-pdf plots results/<run-id>        # PNG (300 dpi) + SVG figures into <run-id>/figures/
```

Each run writes `results/<YYYYMMDD-HHMMSS>-<machine>/` with seven CSVs (see
`docs/csv-data-dictionary.md`), `env.json` (machine, versions, liboqs build flags) and, after
`plots`, `figures/`. `results/sample/` is **fake** data for layout work only.

| Experiment | What it measures | CSV |
|---|---|---|
| 1 | Key generation / signing / verification time and key & signature sizes for 16 algorithms; ML-DSA signing-time distribution (5,000 samples each); ML-DSA rejection-sampling iterations per signature vs FIPS 204 (2,000 each) | `exp1_*.csv` |
| 2 | 100 KB / 5 MB / 50 MB documents: pure vs application pre-hash vs HashSLH-DSA, peak memory; SLH-DSA SHA-2 vs SHAKE | `exp2_*.csv` |
| 3 | PDF size increase after signing, Base64 vs binary signature storage | `exp3_pdf_bloat.csv` |

## Docker (reproducibility)

Official numbers come from the native macOS run; the image reproduces everything on Linux.

```bash
docker build -t pqc-pdf-signing .
docker run --rm pqc-pdf-signing algorithms
docker run --rm pqc-pdf-signing bench --profile quick --out /tmp/results
docker run --rm -p 8765:8765 pqc-pdf-signing ui --host 0.0.0.0 --no-open   # http://127.0.0.1:8765/
docker run --rm --entrypoint bash pqc-pdf-signing scripts/demo.sh --auto
```

Continuous integration (GitHub Actions) runs lint, the full test suite and a quick benchmark on
every push to `main`.

## Tests

```bash
uv run pytest -q                       # unit + API + end-to-end UI tests
uv run playwright install chromium     # once, for the end-to-end UI tests (skipped otherwise)
HYPOTHESIS_PROFILE=ci uv run pytest -q --cov=pqc_sign   # CI settings: deterministic fuzz examples + coverage
```

Beyond unit tests, the suite checks conformance and robustness: NIST ACVP sigVer vectors for
ML-DSA and SLH-DSA (`tests/test_acvp.py`), the RFC 10073 Appendix E test vector for the
composite (`tests/test_composite.py`), property-based fuzzing with Hypothesis
(`tests/test_fuzz.py`) and integration flows (`tests/integration/`). CI fails below 95% line
coverage of `pqc_sign`.

**Security note.** liboqs 0.16.0 is affected by advisory GHSA-4v62-6gqr-8xw7 (2026-11-25): SLH-DSA
verification reads out of bounds on a too-short signature. It is fixed in liboqs 0.17.0, which is
not yet released. liboqs stays pinned at 0.16.0 because the version is part of the experiment;
this project rejects malformed signatures with exact-length checks before calling liboqs.

## Documentation

- Design: `docs/design/2026-11-10-pqc-pdf-signing-design.md`
- CSV data dictionary (for the evaluation team): `docs/csv-data-dictionary.md`
- Architecture, signing model and measurement environment (report Chapter 3.1): `docs/architecture.md`
- Contributor guide (setup, architecture, project rules): `AGENTS.md`
