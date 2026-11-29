# S7 — Standards conformance and hardening Implementation Plan


**Goal:** Make every verification path standards-exact (fixed-length PQC inputs, RFC 10073 composite, NIST ACVP vectors), fuzz it, and bring the whole repository to ≥ 95 % tested with explicit cross-module integration tests.

**Architecture:** Split the signing backends out of `crypto_wrapper.py` into a `pqc_sign/backends/` package behind one interface with two steps — `well_formed(signature, public_key)` (structure and exact lengths, no crypto) and `verify_unchecked(...)` (crypto). `UnifiedSigner.verify` is the single place that calls both and maps library exceptions to `False`; per-backend try/except and ad-hoc length checks disappear. The RFC 10073 composite is a new backend built from two existing ones, not a copy of their code.

**Tech Stack:** Python 3.12, liboqs 0.16.0 via `load_oqs()`, `cryptography`, Hypothesis, pytest-cov.

**Spec:** `docs/design/2026-11-29-demo-showcase-design.md` (S7, §5 standards).

## Global Constraints

- `crypto_wrapper` stays the public module name (`UnifiedSigner`, `KeyPair`, key-file functions keep their import paths).
- ML-DSA / SLH-DSA verification accepts only the exact signature and public-key lengths of the parameter set (FIPS 204 §3.6.2; FIPS 205 Alg. 20 inputs); anything else returns `False` without calling liboqs.
- RFC 10073 constants verbatim: Prefix = ASCII `CompositeAlgorithmSignatures2025`; Label = `COMPSIG-MLDSA65-ECDSA-P256-SHA512`; PH = SHA-512; M' = Prefix ‖ Label ‖ len(ctx) (1 byte) ‖ ctx ‖ SHA-512(M); ML-DSA-65 signs M' with ctx = Label; ECDSA P-256 signs M' with SHA-256; signature = ML-DSA sig (3309 B) ‖ ECDSA DER; public key = ML-DSA pk (1952 B) ‖ uncompressed P-256 point (65 B).
- New registry entry: name `Composite-ML-DSA-65-ECDSA-P256`, family `hybrid`, NIST level 3, digest `sha384`, core. The existing `Hybrid-ECDSA-P256+ML-DSA-44` keeps its name and is described as "simplified (non-RFC encoding)".
- liboqs stays at 0.16.0 (0.17.0 unreleased).
- English code, comments, docs, figure labels; no tool-attribution wording; a CSV change updates `docs/csv-data-dictionary.md` and regenerates `results/sample/`.

## Review Focus

1. A crafted PDF whose `/PQC_Signature` decodes to 1–15 bytes for an SLH-DSA algorithm → `INVALID_SIGNATURE`, process stays up (Task 1 end-to-end test through `verify_bytes`).
2. A composite signature whose ML-DSA half is valid but whose ECDSA half belongs to another message (component stripping/mixing) → `False` (Task 2).
3. An ACVP vector with a non-empty context string → verified with that context, not silently with an empty one (Task 3).
4. Hypothesis-generated mutations of a signed PDF anywhere in the file → never `VALID`, never an exception (Task 4).
5. Coverage regressions → CI fails below 95 % (Task 5).

---

### Task 1: Backend package with a single validation boundary

**Files:**
- Create: `src/pqc_sign/backends/__init__.py`, `base.py`, `classical.py`, `oqs.py`, `hybrid.py`
- Modify: `src/pqc_sign/crypto_wrapper.py` (facade only + key files), `src/pqc_sign/algorithms.py` (`AlgorithmSpec.kind`)
- Test: `tests/test_backends.py` (new), existing `tests/test_crypto_wrapper.py` unchanged and green

**Interfaces:**
- Produces: `backends.base.Backend` (Protocol): `generate_native() -> None`, `generate() -> tuple[bytes, bytes]`, `load(public_key, secret_key) -> None`, `sign(message) -> bytes`, `well_formed(signature, public_key) -> bool`, `verify_unchecked(message, signature, public_key) -> bool`, `close() -> None`, `nominal_sizes() -> tuple[int, int, int] | None`; `backends.create(spec) -> Backend`; `AlgorithmSpec.kind -> Literal["classical", "liboqs", "hybrid", "composite"]` (composite when `backend_id` starts with `composite:`).
- `UnifiedSigner.verify` = `well_formed` → `verify_unchecked`, catching `(ValueError, TypeError, RuntimeError, InvalidSignature, UnsupportedAlgorithm)` → `False`.

- [ ] Step 1: tests — `test_slh_dsa_short_signatures_never_reach_liboqs` (every SLH-DSA set, lengths 0..n and sig_len±1, liboqs `verify` monkeypatched to fail the test if called), `test_mldsa_exact_lengths`, `test_wrong_public_key_length_rejected`, `test_crafted_short_signature_pdf_is_invalid` (`verify_bytes` on a PDF with an 8-byte SLH signature → `INVALID_SIGNATURE`), `test_backend_kind_mapping`.
- [ ] Step 2: run → FAIL. Step 3: implement the package; move code, don't duplicate; delete the old in-backend length check and try/except blocks. Step 4: full suite green. Step 5: commit `refactor: backend package with one validation boundary; exact PQC input lengths (GHSA-4v62-6gqr-8xw7)`.

### Task 2: RFC 10073 composite ML-DSA-65 + ECDSA-P256

**Files:** Create `src/pqc_sign/backends/composite.py`, `tests/vectors/rfc10073_mldsa65_ecdsa_p256.json`, `tests/test_composite.py`; Modify `algorithms.py`, `sample_data.py` (sizes), `docs/csv-data-dictionary.md`, `results/sample/*`, web family label for the simplified hybrid.

**Interfaces:** `composite.message_representative(message: bytes, ctx: bytes = b"") -> bytes`; `composite.verify(public_key, message, signature, ctx=b"") -> bool`; `CompositeBackend` implements `Backend` (sk = `pack_parts(mldsa_sk, ec_pkcs8)` — internal format, documented as not the RFC seed encoding because liboqs exposes no seeded ML-DSA keygen).

- [ ] Step 1: tests — `test_message_representative_matches_rfc_example` (RFC 10073 §E example of M' for this OID), `test_rfc_vector_verifies` (`s`, empty ctx) and `test_rfc_vector_with_context_verifies` (`sWithContext`), `test_roundtrip`, `test_rejects_mixed_components`, `test_rejects_wrong_label`, `test_rejects_bad_lengths`, `test_registry_now_17_algorithms_16_core`, `test_pdf_sign_verify_with_composite`.
- [ ] Step 2: FAIL → Step 3: implement; extract the vector from the RFC text into the JSON fixture with a small script kept in `scripts/` → Step 4: suite green; `pqc-pdf algorithms` lists it → Step 5: commit `feat: RFC 10073 composite ML-DSA-65 + ECDSA-P256 verified against the RFC test vector`.

### Task 3: NIST ACVP known-answer tests

**Files:** Create `scripts/extract_acvp_vectors.py`, `tests/vectors/acvp_mldsa_sigver.json.gz`, `tests/vectors/acvp_slhdsa_sigver.json.gz`, `tests/test_acvp.py`.

- Vectors: ML-DSA-44/65/87 external/pure groups (all tests); SLH-DSA external/pure for the registry's 7 sets (≤ 3 tests per set incl. at least one valid and one invalid) plus HashSLH-DSA-SHA2-128f with `hashAlg` SHA2-256; source URL and retrieval date stored in the file header.
- [ ] Step 1: tests — `test_mldsa_acvp_sigver` and `test_slhdsa_acvp_sigver` (parametrised per tcId; liboqs `verify_with_ctx_str` with the vector's context; expected = `testPassed`), `test_valid_empty_context_vectors_pass_unified_signer` (our facade, so the exact-length layer is proven not to reject valid inputs).
- [ ] Step 2: FAIL (no fixtures) → Step 3: run the extractor once (network) and commit the trimmed fixtures → Step 4: green → Step 5: commit `test: NIST ACVP sigVer vectors for ML-DSA and SLH-DSA`.

### Task 4: Property-based fuzzing

**Files:** Create `tests/test_fuzz.py`; Modify `pyproject.toml` (dev: `hypothesis`, `pytest-cov`).
- [ ] Step 1: tests — `test_verify_never_raises_on_arbitrary_bytes` (each family, random signature/public key), `test_mutated_signed_pdf_is_never_valid` (random offset + byte, `assume` the byte changes), `test_key_and_certificate_loaders_reject_garbage_cleanly` (random JSON → `ValueError` only), `test_canonical_update_rebuild_is_deterministic`; profile `max_examples` tuned so the file runs < 20 s.
- [ ] Step 2–4: run, fix any root cause found (each fix gets its own named regression test) → Step 5: commit `test: property-based fuzzing of verification and parsers`.

### Task 5: Whole-repository coverage and integration suite

**Files:** Create `tests/integration/test_flows.py`; add unit tests where coverage is missing (`envinfo` Linux branches via monkeypatched `platform`/`/proc`, `cli ui`/`plots` errors, `benchmark_runner` memory-cell CLI and error paths, `oqs_loader` failure branches, `pki` edge cases, `web/session` compare/fallback paths); Modify `.github/workflows/tests.yml` (`--cov=pqc_sign --cov-fail-under=95`).
- Integration flows: CLI keygen → sign → verify → tamper → attack (exit codes); CA init → issue → sign --cert → verify --ca; `bench --profile quick` → CSV schema → `plots` → 15 figures; HTTP API story → files on disk → checklist.
- [ ] Step 1: measure (`pytest --cov`), list uncovered lines per module in the commit message → Step 2: write tests (each asserting behaviour, not lines) → Step 3: coverage ≥ 95 %, every remaining uncovered line justified → Step 4: commit `test: integration flows and coverage gate at 95%`.

### Task 6: Documentation

**Files:** Modify `docs/architecture.md` (backend package, validation boundary, RFC 10073, ACVP/fuzz), `README.md`, `AGENTS.md`, `docs/design/2026-11-10-pqc-pdf-signing-design.md` §7 matrix.
- [ ] Step 1: update; Step 2: the pre-commit attribution scan is clean; full suite + ruff green; Step 3: commit `docs: conformance and hardening (S7)`.
