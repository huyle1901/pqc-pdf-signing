# S3 — benchmark_runner + envinfo Implementation Plan


**Goal:** `pqc-pdf bench --profile quick|full` runs the three experiments and writes the seven frozen CSVs plus `env.json` into `results/<run-id>/`.

**Architecture:** `envinfo.py` collects the measurement environment. `benchmark_runner.py` holds a `Profile` dataclass (iteration counts, file sizes, algorithm lists), one function per experiment returning row dicts, a memory-cell child-process entry point, and `run(profile, out_root) -> Path`. All CSVs go through `csv_schema.write_csv`.

**Tech Stack:** stdlib (`time.perf_counter_ns`, `gc`, `resource`, `subprocess`, `statistics`, `hashlib`), S1 `UnifiedSigner`, S2 `sign_bytes`/`verify_bytes`, S2 fixtures.

**Spec:** `docs/design/2026-11-10-pqc-pdf-signing-design.md` (S3, §7).

## Global Constraints

- Timing: `perf_counter_ns`, `gc.disable()` inside loops (re-enabled after), warm-up runs discarded, ms floats.
- Signing keys are loaded once per algorithm (`UnifiedSigner` keeps them); sign/verify loops never parse keys.
- `run_id` = `YYYYMMDD-HHMMSS-<machine-model>` (e.g. `Mac16,7` → `mac16-7`); never the hostname (it often contains a person's name). Real runs must never contain `SAMPLE-FAKE`.
- Full profile = spec numbers: exp1 500 / 100 (SLH 128f) / 30 (other SLH), 10 warm-up; ML-DSA distribution 5,000 samples with distinct random messages; exp2 files 100KB/5MB/50MB, ≥10 iterations, memory cells; exp3 inputs `contract_demo.pdf` and `contract_100KB.pdf` × core algorithms × {base64, binary}.
- Quick profile finishes in < 2 minutes (files 100KB/5MB, few iterations).
- Exp2 hashing for `app-prehash` uses the algorithm's registry `digest_alg` (ML-DSA-65 → SHA-384, SLH-DSA-SHA2-128f → SHA-256).
- Memory per cell in a child process: baseline = `ru_maxrss` after imports + keygen, peak = `ru_maxrss` after the flow; Linux KB × 1024.

## Review Focus

1. **Running full benchmark twice in the same second** → distinct run directories (suffix `-2`), never overwrite. (Task 3 test.)
2. **A failing verification inside a benchmark** (e.g. signature mismatch) → raise immediately; never record timings of a failed run. (Task 2 test: sanity verify of every exp1 signature.)
3. **Fixture files missing** → generated on demand in `data/` (deterministic), not an error. (Task 3 test with tmp data dir.)
4. **Interrupt (Ctrl+C) mid-run** → already-finished experiments' CSVs remain on disk; `env.json` written first. (Task 3: env.json exists before experiments; CSVs written per experiment.)
5. **`gc` left disabled after an exception** → `try/finally` re-enables. (Task 2 test.)

---

### Task 1: envinfo

**Files:** Create `src/pqc_sign/envinfo.py`; Test `tests/test_envinfo.py`.
**Produces:** `collect() -> dict` with keys `timestamp_utc`, `machine_model`, `cpu`, `cores`, `memory_bytes`, `os`, `python`, `packages` (cryptography, pypdf, liboqs-python, fastapi), `liboqs` (from `liboqs_info()` incl. `build_info`), `power_source`, `git` (`commit`, `dirty`); `machine_slug() -> str` (lowercase, `[a-z0-9-]` only).
- [ ] Tests: keys present; liboqs version 0.16.0 and flags present; slug charset; no hostname in output (`platform.node()` not a value anywhere unless it equals the model).
- [ ] RED → implement → GREEN → commit `feat: measurement environment capture`.

### Task 2: experiments

**Files:** Create `src/pqc_sign/benchmark_runner.py`; Test `tests/test_benchmark_runner.py`.
**Produces:** `@dataclass(frozen=True) Profile(name, warmup, iterations_fast, iterations_slh_f128, iterations_slh_slow, mldsa_samples, exp2_files: dict[str,int], exp2_iterations, exp2_memory: bool, exp2_memory_files: tuple[str,...], exp3_inputs: tuple[str,...], algorithms: tuple[str,...] | None)`; `PROFILES = {"quick": ..., "full": ...}`; `iterations_for(profile, spec) -> int`; `exp1(profile, run_id) -> tuple[list, list, list]` (raw, summary, distribution); `exp2_timing(profile, run_id, files: dict[str, Path]) -> list`; `exp2_memory(profile, run_id, files) -> list`; `exp2_sha2_vs_shake(summary_rows, run_id) -> list` (derived from exp1 summary of the four SLH-DSA 128 variants — same measurements, no second run); `exp3(profile, run_id, inputs: dict[str, Path]) -> list`; `memory_cell(algorithm, mode, path) -> dict` (child-process body; `python -m pqc_sign.benchmark_runner --memory-cell ALG MODE PATH` prints JSON).
- [ ] Tests (tiny profile, 3 algorithms, 3 iterations): exp1 row counts / ops / sig_bytes only on sign rows / positive times / summary stats consistent (min ≤ median ≤ max) / distribution count; exp2 modes per algorithm, `t_total = t_hash + t_crypto`, `t_hash > 0` only for app-prehash, both operations; memory cell JSON sane (`peak ≥ baseline`, delta ≥ 0) and stream mode delta < pure delta for a 20 MB file; sha2-vs-shake derived rows have families/variants; exp3 all VALID, `added = signed - original`, binary encoded < base64 encoded; gc enabled after an exception in a timed loop.
- [ ] RED → implement → GREEN → commit `feat: benchmark experiments 1-3`.

### Task 3: run orchestration + CLI

**Files:** Modify `benchmark_runner.py` (`run(profile, out_root=Path("results"), data_dir=Path("data"), only=None) -> Path`), `cli.py` (`bench [--profile quick|full] [--out results] [--data data] [--only exp1,exp2,exp3]`), Create `scripts/run_all_experiments.sh`; Test `tests/test_bench_run.py`.
- [ ] Tests: run with tiny profile writes env.json + all 7 CSVs, each passes `read_csv`, no `SAMPLE-FAKE`; `--only exp3` writes only exp3 CSV + env.json; two runs in the same second get distinct dirs; missing fixtures generated.
- [ ] RED → implement → GREEN; run `pqc-pdf bench --profile quick` for real and check < 2 min → commit `feat: bench command and experiment runner script`.
