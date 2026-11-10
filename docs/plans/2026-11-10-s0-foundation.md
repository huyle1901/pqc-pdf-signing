# S0 — Repo Foundation & Environment Implementation Plan


**Goal:** A reproducible Python 3.12 project with a pinned, self-built liboqs 0.16.0, an algorithm registry and `pqc-pdf algorithms` CLI, the frozen CSV schemas with fake sample CSVs + data dictionary for teammate TV3, and an `AGENTS.md`.

**Architecture:** `uv` src-layout package `pqc_sign`. liboqs is built from source into `third_party/liboqs-install` by a script; a tiny loader module sets `OQS_INSTALL_PATH` and refuses to let `liboqs-python` auto-download anything. CSV schemas live in one module that every later writer uses.

**Tech Stack:** Python 3.12, uv, liboqs 0.16.0 (C, CMake), liboqs-python 0.16.0.x, cryptography, pypdf, fpdf2, matplotlib, pytest, ruff.

**Spec:** `docs/design/2026-11-10-pqc-pdf-signing-design.md` (sections S0, §7, S3 CSV schema).

## Global Constraints

- Python `==3.12.*` (do not use system Python 3.14).
- liboqs exactly `0.16.0`; liboqs-python `>=0.16.0,<0.17`.
- liboqs CMake flags (identical on macOS and Docker): `-DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=ON -DOQS_USE_SHA2_OPENSSL=ON -DOQS_USE_SHA3_OPENSSL=OFF -DOQS_DIST_BUILD=ON -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release`. Generator: default Unix Makefiles (ninja is not installed). macOS: `-DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3)`.
- Code, identifiers, CSV columns, figure labels in English; README / data dictionary in English (user decision 2026-11-10: all docs in English).
- Display names in CSV are exactly the `name` values of the registry in Task 2.
- Sample data rows always carry `run_id = "SAMPLE-FAKE"`.
- Commit messages: Conventional Commits, English.

## Review Focus

1. **liboqs build missing or broken** → `liboqs-python` would silently download/build some liboqs into `~/_oqs`; expected: our loader raises `LiboqsNotFoundError` with the build command in the message, before `import oqs`. (Task 1 test.)
2. **A different liboqs on the system (e.g. Homebrew) gets loaded** → numbers come from an unknown build; expected: loader verifies the loaded library path is inside the configured install dir and version is `0.16.0`. (Task 1 test.)
3. **CLI run from another working directory** (`cd /tmp && pqc-pdf algorithms`) → expected to work; install path is derived from the package location, not cwd. (Task 1 test.)
4. **A writer passes rows with missing / extra / misordered columns** → expected `ValueError` naming the column; CSV columns always in schema order. (Task 3 test.)
5. **TV3 opens CSV in Excel with Vietnamese locale** (decimal comma) → numbers misread; expected: CSV is UTF-8, comma-separated, dot decimal, and the data dictionary tells TV3 to import via Google Sheets or Excel *Data → From Text/CSV* with "." decimal. (Task 4 doc + test that floats are written with `.`.)

---

### Task 1: liboqs source build, uv project, guarded oqs loader

**Files:**
- Create: `scripts/build_liboqs.sh`, `pyproject.toml`, `.python-version`, `src/pqc_sign/__init__.py`, `src/pqc_sign/oqs_loader.py`
- Test: `tests/test_oqs_loader.py`

**Interfaces:**
- Produces: `pqc_sign.oqs_loader.DEFAULT_INSTALL_DIR: Path` (= repo root `/third_party/liboqs-install`, computed from `Path(__file__)`), `install_dir() -> Path` (env `OQS_INSTALL_PATH` if set, else default), `class LiboqsNotFoundError(RuntimeError)`, `load_oqs() -> types.ModuleType` (returns the `oqs` module; cached), `liboqs_info() -> dict` with keys `version`, `library_path`, `install_dir`, `build_info` (contents of `BUILD_INFO.json`).

- [ ] **Step 1: Write `scripts/build_liboqs.sh`** — idempotent bash (`set -euo pipefail`): shallow-clone tag `0.16.0` of `https://github.com/open-quantum-safe/liboqs` into `third_party/liboqs-src` (skip if present), configure with the Global Constraints flags + `-DCMAKE_INSTALL_PREFIX=third_party/liboqs-install`, build with `cmake --build … -j`, install, then write `third_party/liboqs-install/BUILD_INFO.json` containing `liboqs_version`, `git_commit`, `cmake_flags` (array), `openssl_version` (`openssl version` of the brew prefix on macOS / system on Linux), `platform` (`uname -sm`), `built_at` (ISO-8601). Accepts `--clean` to wipe both dirs first.

- [ ] **Step 2: Run the build**

Run: `bash scripts/build_liboqs.sh`
Expected: exits 0; `third_party/liboqs-install/lib/liboqs.dylib` (or `.so`) and `BUILD_INFO.json` exist.

- [ ] **Step 3: Create the uv project** — `pyproject.toml` (name `pqc-pdf-signing`, package `pqc_sign` under `src/`, `requires-python = "==3.12.*"`, deps: `liboqs-python>=0.16.0,<0.17`, `cryptography>=46`, `pypdf>=5`, `fpdf2>=2.8`, `matplotlib>=3.9`; dev group: `pytest`, `ruff`; script `pqc-pdf = "pqc_sign.cli:main"`; ruff line-length 100), `.python-version` = `3.12`. Run `uv sync`.

- [ ] **Step 4: Write the failing tests** in `tests/test_oqs_loader.py`

```python
def test_loads_pinned_liboqs_from_repo_build():
    info = liboqs_info()
    assert info["version"] == "0.16.0"
    assert Path(info["library_path"]).resolve().is_relative_to(install_dir().resolve())
    assert "-DOQS_USE_SHA2_OPENSSL=ON" in info["build_info"]["cmake_flags"]

def test_missing_build_raises_clear_error(tmp_path, monkeypatch):
    # run in a subprocess so the cached real `oqs` import does not interfere
    env = {**os.environ, "OQS_INSTALL_PATH": str(tmp_path)}
    r = subprocess.run([sys.executable, "-c", "from pqc_sign.oqs_loader import load_oqs; load_oqs()"],
                       env=env, capture_output=True, text=True)
    assert r.returncode != 0
    assert "LiboqsNotFoundError" in r.stderr and "build_liboqs.sh" in r.stderr
    assert not (Path.home() / "_oqs").exists() or "Installing" not in r.stderr

def test_works_from_other_cwd(tmp_path):
    r = subprocess.run([sys.executable, "-c", "from pqc_sign.oqs_loader import liboqs_info; print(liboqs_info()['version'])"],
                       cwd=tmp_path, capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != "OQS_INSTALL_PATH"})
    assert r.stdout.strip() == "0.16.0"
```

- [ ] **Step 5: Run to verify failure** — `uv run pytest tests/test_oqs_loader.py -v` → FAIL (`ModuleNotFoundError: pqc_sign.oqs_loader`).

- [ ] **Step 6: Implement `oqs_loader.py`** — `load_oqs()` checks `install_dir()/lib/liboqs.{dylib,so}` (or `lib64`) exists *before* importing `oqs`, else raises `LiboqsNotFoundError("liboqs 0.16.0 not found in <dir>; run: bash scripts/build_liboqs.sh")`; sets `os.environ["OQS_INSTALL_PATH"]`; imports `oqs`; asserts `oqs.oqs_version() == "0.16.0"` and that `oqs.native()._name` resolves inside `install_dir()`, raising `LiboqsNotFoundError` otherwise.

- [ ] **Step 7: Run tests** — `uv run pytest tests/test_oqs_loader.py -v` → 3 PASS.

- [ ] **Step 8: Commit**

```bash
git add scripts/build_liboqs.sh pyproject.toml uv.lock .python-version src tests
git commit -m "build: pinned liboqs 0.16.0 source build and guarded oqs loader"
```

### Task 2: Algorithm registry + `pqc-pdf algorithms`

**Files:**
- Create: `src/pqc_sign/algorithms.py`, `src/pqc_sign/cli.py`
- Test: `tests/test_algorithms.py`

**Interfaces:**
- Consumes: `load_oqs()` (Task 1).
- Produces:
  - `@dataclass(frozen=True) class AlgorithmSpec: name: str; family: Literal["classical","ml-dsa","slh-dsa","hybrid"]; backend_id: str; nist_level: int | None; digest_alg: Literal["sha256","sha384","sha512"]; core: bool`
  - `ALGORITHMS: tuple[AlgorithmSpec, ...]` (order below = display order everywhere)
  - `get_algorithm(name: str) -> AlgorithmSpec` (raises `KeyError` listing valid names), `core_algorithms() -> tuple[AlgorithmSpec, ...]` (`core=True`), `liboqs_ids() -> set[str]`
  - `pqc_sign.cli.main(argv: list[str] | None = None) -> int` with argparse subcommands; this task adds `algorithms` (later specs add more).

Registry values (exact):

| name | family | backend_id | nist_level | digest_alg | core |
|---|---|---|---|---|---|
| RSA-2048 | classical | rsa-2048-pss-sha256 | None | sha256 | ✓ |
| RSA-3072 | classical | rsa-3072-pss-sha256 | None | sha256 | ✓ |
| ECDSA-P256 | classical | ecdsa-p256-sha256 | None | sha256 | ✓ |
| ECDSA-P384 | classical | ecdsa-p384-sha384 | None | sha384 | ✓ |
| ML-DSA-44 | ml-dsa | ML-DSA-44 | 2 | sha256 | ✓ |
| ML-DSA-65 | ml-dsa | ML-DSA-65 | 3 | sha384 | ✓ |
| ML-DSA-87 | ml-dsa | ML-DSA-87 | 5 | sha512 | ✓ |
| SLH-DSA-SHA2-128s | slh-dsa | SLH_DSA_PURE_SHA2_128S | 1 | sha256 | ✓ |
| SLH-DSA-SHA2-128f | slh-dsa | SLH_DSA_PURE_SHA2_128F | 1 | sha256 | ✓ |
| SLH-DSA-SHAKE-128s | slh-dsa | SLH_DSA_PURE_SHAKE_128S | 1 | sha256 | ✓ |
| SLH-DSA-SHAKE-128f | slh-dsa | SLH_DSA_PURE_SHAKE_128F | 1 | sha256 | ✓ |
| SLH-DSA-SHA2-192f | slh-dsa | SLH_DSA_PURE_SHA2_192F | 3 | sha384 | ✓ |
| SLH-DSA-SHA2-256s | slh-dsa | SLH_DSA_PURE_SHA2_256S | 5 | sha512 | ✓ |
| SLH-DSA-SHA2-256f | slh-dsa | SLH_DSA_PURE_SHA2_256F | 5 | sha512 | ✓ |
| HashSLH-DSA-SHA2-128f | slh-dsa | SLH_DSA_SHA2_256_PREHASH_SHA2_128F | 1 | sha256 | ✗ |
| Hybrid-ECDSA-P256+ML-DSA-44 | hybrid | ecdsa-p256-sha256+ML-DSA-44 | 2 | sha256 | ✓ |

- [ ] **Step 1: Write failing tests**

```python
def test_all_liboqs_ids_enabled():
    enabled = set(load_oqs().get_enabled_sig_mechanisms())
    assert liboqs_ids() <= enabled, liboqs_ids() - enabled

def test_liboqs_sig_sizes_match_fips():
    oqs = load_oqs()
    expected = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627,
                "SLH-DSA-SHA2-128s": 7856, "SLH-DSA-SHA2-128f": 17088,
                "SLH-DSA-SHA2-192f": 35664, "SLH-DSA-SHA2-256s": 29792, "SLH-DSA-SHA2-256f": 49856}
    for name, size in expected.items():
        with oqs.Signature(get_algorithm(name).backend_id) as s:
            assert s.details["length_signature"] == size

def test_registry_names_unique_and_core_excludes_hashslh():
    names = [a.name for a in ALGORITHMS]
    assert len(names) == len(set(names)) == 16
    assert "HashSLH-DSA-SHA2-128f" not in {a.name for a in core_algorithms()}

def test_unknown_algorithm_lists_valid_names():
    with pytest.raises(KeyError, match="ML-DSA-65"):
        get_algorithm("ML-DSA-99")

def test_cli_algorithms_lists_all(capsys):
    assert main(["algorithms"]) == 0
    out = capsys.readouterr().out
    assert all(a.name in out for a in ALGORITHMS) and "MISSING" not in out
```

- [ ] **Step 2: Run** — `uv run pytest tests/test_algorithms.py -v` → FAIL (module missing).
- [ ] **Step 3: Implement** `algorithms.py` (table above) and `cli.py`; `algorithms` prints one row per algorithm: name, family, NIST level, and for liboqs algorithms pk/sk/sig sizes from `Signature.details` plus `OK`/`MISSING`; classical/hybrid sizes shown as `-` (S1 fills them). Exit code 1 if any `MISSING`.
- [ ] **Step 4: Run** — `uv run pytest -v` → all PASS; `uv run pqc-pdf algorithms` shows 16 rows, no `MISSING`.
- [ ] **Step 5: Commit** — `git commit -m "feat: algorithm registry and algorithms CLI command"`

### Task 3: Frozen CSV schemas + validated writer

**Files:**
- Create: `src/pqc_sign/csv_schema.py`
- Test: `tests/test_csv_schema.py`

**Interfaces:**
- Produces: `SCHEMAS: dict[str, tuple[str, ...]]` keyed by file name (`"exp1_raw.csv"`, `"exp1_summary.csv"`, `"exp1_mldsa_distribution.csv"`, `"exp2_filesize_impact.csv"`, `"exp2_memory.csv"`, `"exp2_sha2_vs_shake.csv"`, `"exp3_pdf_bloat.csv"`) with columns copied verbatim, in order, from spec S3 "Schema CSV"; `SAMPLE_RUN_ID = "SAMPLE-FAKE"`; `write_csv(path: Path, rows: Iterable[Mapping[str, object]]) -> int` (schema chosen by `path.name`, returns rows written); `read_csv(path: Path) -> list[dict[str, str]]` (validates header).

- [ ] **Step 1: Write failing tests**

```python
def test_schema_columns_match_spec():
    assert SCHEMAS["exp2_filesize_impact.csv"] == ("run_id","algorithm","mode","operation","file_label","file_bytes",
        "iteration","t_read_ms","t_hash_ms","t_crypto_ms","t_total_ms")
    assert SCHEMAS["exp3_pdf_bloat.csv"][:3] == ("run_id","input_file","algorithm")
    assert "sig_bytes" in SCHEMAS["exp1_raw.csv"] and "sig_bytes_max" in SCHEMAS["exp1_summary.csv"]

def test_write_rejects_missing_or_extra_columns(tmp_path):
    row = {c: 1 for c in SCHEMAS["exp1_raw.csv"]}
    with pytest.raises(ValueError, match="sig_bytes"):
        write_csv(tmp_path / "exp1_raw.csv", [{k: v for k, v in row.items() if k != "sig_bytes"}])
    with pytest.raises(ValueError, match="bogus"):
        write_csv(tmp_path / "exp1_raw.csv", [{**row, "bogus": 1}])

def test_write_unknown_file_name(tmp_path):
    with pytest.raises(ValueError):
        write_csv(tmp_path / "nope.csv", [])

def test_roundtrip_header_order_dot_decimal_and_none_as_empty(tmp_path):
    cols = SCHEMAS["exp1_raw.csv"]
    row = dict(zip(cols, ["r", "ML-DSA-44", "ml-dsa", 2, "verify", 0, 0.125, None]))
    write_csv(tmp_path / "exp1_raw.csv", [row])
    text = (tmp_path / "exp1_raw.csv").read_text(encoding="utf-8")
    assert text.splitlines()[0] == ",".join(cols)
    assert "0.125" in text and text.splitlines()[1].endswith(",")
    assert read_csv(tmp_path / "exp1_raw.csv")[0]["algorithm"] == "ML-DSA-44"
```

- [ ] **Step 2: Run** — `uv run pytest tests/test_csv_schema.py -v` → FAIL.
- [ ] **Step 3: Implement** with stdlib `csv.DictWriter` (UTF-8, `newline=""`, `\n` line endings, `None` → empty, floats via `repr`-style `str`), validating each row's key set exactly equals the schema.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** — `git commit -m "feat: frozen CSV schemas with validated writer"`

### Task 4: Fake sample CSVs + data dictionary for TV3

**Files:**
- Create: `src/pqc_sign/sample_data.py`, `docs/csv-data-dictionary.md`, `results/sample/*.csv` (generated, committed)
- Modify: `src/pqc_sign/cli.py` (add `sample-csv --out DIR [--seed N]`)
- Test: `tests/test_sample_data.py`

**Interfaces:**
- Consumes: `SCHEMAS`, `write_csv`, `SAMPLE_RUN_ID` (Task 3); `ALGORITHMS`, `core_algorithms()` (Task 2).
- Produces: `write_sample_results(out_dir: Path, seed: int = 0) -> list[Path]` — one file per schema.

Sample content rules: every row `run_id = SAMPLE-FAKE`; algorithms/modes/file labels (`100KB`, `5MB`, `50MB`; exp3 `input_file = contract_demo.pdf`) exactly as the real run will produce them; signature sizes use the real FIPS values from Task 2's size test; times are plausible orders of magnitude with random noise (ML-DSA sign ~0.1–0.5 ms with a long right tail; SLH-DSA `s` sign hundreds of ms, `f` tens of ms; RSA-3072 keygen hundreds of ms). Small row counts (e.g. 50 samples per ML-DSA in the distribution file) — it's a shape demo, not data. Deterministic for a given seed.

- [ ] **Step 1: Write failing tests**

```python
def test_sample_files_cover_every_schema_and_are_marked_fake(tmp_path):
    paths = write_sample_results(tmp_path)
    assert {p.name for p in paths} == set(SCHEMAS)
    for p in paths:
        rows = read_csv(p)
        assert rows and all(r["run_id"] == SAMPLE_RUN_ID for r in rows)

def test_sample_uses_registry_names_and_is_deterministic(tmp_path):
    a = write_sample_results(tmp_path / "a", seed=1); b = write_sample_results(tmp_path / "b", seed=1)
    assert [p.read_bytes() for p in a] == [p.read_bytes() for p in b]
    algs = {r["algorithm"] for r in read_csv(tmp_path / "a" / "exp1_summary.csv")}
    assert algs == {x.name for x in core_algorithms()}

def test_data_dictionary_documents_every_column():
    doc = (REPO_ROOT / "docs/csv-data-dictionary.md").read_text(encoding="utf-8")
    for name, cols in SCHEMAS.items():
        assert name in doc
        for c in cols:
            assert f"`{c}`" in doc, (name, c)
```

- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement `sample_data.py` + `sample-csv` subcommand.**
- [ ] **Step 4: Write `docs/csv-data-dictionary.md`** (English): warning banner that `results/sample/` is fake; per file — purpose, which experiment/figure/report section uses it, one table `Column | Type | Unit | Meaning`; conventions (ms float, bytes int, empty = not applicable, `nist_level` empty for classical); how to open (Google Sheets, or Excel *Data → From Text/CSV*, delimiter comma, decimal "."); note on `sig_bytes` variability for ECDSA, `t_total_ms` excluding `t_read_ms`, `exp2_memory` measured in separate processes.
- [ ] **Step 5: Run** — `uv run pytest -v` → all PASS; `uv run pqc-pdf sample-csv --out results/sample` writes 7 files.
- [ ] **Step 6: Commit** — `git add src tests docs/csv-data-dictionary.md results/sample && git commit -m "feat: sample CSVs and data dictionary for evaluation team"`

### Task 5: AGENTS.md, README skeleton, lint, push

**Files:**
- Create: `AGENTS.md`, `README.md`
- Modify: `.gitignore` (already ignores `third_party/`, `results/*/` except `sample/`)

- [ ] **Step 1: Write `AGENTS.md`** (English, ≤ ~120 lines): project purpose in 3 lines + link to spec; setup (`bash scripts/build_liboqs.sh`, `uv sync`); commands (`uv run pytest`, `uv run ruff check .`, `uv run ruff format .`, `uv run pqc-pdf …`); layout and module responsibilities (the four module names are fixed — they match the team's report); hard rules: never import `oqs` directly (use `pqc_sign.oqs_loader.load_oqs`), never change liboqs version/flags without updating spec + `BUILD_INFO`, CSV only via `csv_schema.write_csv`, schema changes require updating `docs/csv-data-dictionary.md` + `results/sample/` + telling TV3, never write `SAMPLE-FAKE` rows into real results, never trust the public key embedded in a PDF, official benchmark numbers only from native macOS; workflow: specs → plans → TDD → verification → review → Conventional Commit → push; spec/plan locations.
- [ ] **Step 2: Write `README.md`** (English) skeleton: introduction, requirements (macOS arm64, Homebrew `cmake` + `openssl@3`, `uv`), setup, available commands (`algorithms`, `sample-csv`), sections marked "(added in S2/S3/S5)" for demo/benchmark/Docker.
- [ ] **Step 3: Verify** — `uv run ruff check . && uv run ruff format --check . && uv run pytest -q` → no lint errors, all tests pass. Fresh-clone check: `git clone . /tmp/s0-check && cd /tmp/s0-check && OQS_INSTALL_PATH=<repo>/third_party/liboqs-install uv run pqc-pdf algorithms` → 16 rows OK.
- [ ] **Step 4: Commit and push** — `git add AGENTS.md README.md && git commit -m "docs: AGENTS.md and README skeleton" && git push`
