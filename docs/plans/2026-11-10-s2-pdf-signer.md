# S2 — pdf_signer + CLI + live demo Implementation Plan


**Goal:** Sign PDFs ByteRange-style (signature covers the original bytes, stored in an incremental update), verify against trusted keys with five distinct statuses, and provide tamper / attacker-re-sign commands plus a scripted offline live demo.

**Architecture:** `fixtures.py` produces PDFs (uncompressed demo contract, synthetic sizes). `pdf_signer.py` is a pure library: `sign_pdf`, `verify_pdf`, `inspect_pdf`, `tamper_pdf`, `attack_resign`, trust-store loading. `cli.py` maps library results to colored output + exit codes. `scripts/demo.sh` drives the CLI.

**Tech Stack:** pypdf 7 (`PdfWriter(BytesIO(original), incremental=True)`), fpdf2 (`set_compression(False)`), S1 `UnifiedSigner` + key files.

**Spec:** `docs/design/2026-11-10-pqc-pdf-signing-design.md` (S2).

## Global Constraints

- Signed payload = canonical JSON (`sort_keys=True`, `separators=(",", ":")`, UTF-8) of `{"v": "PQC-PDF-SIG-v1", "alg", "digest_alg", "signed_length", "digest" (hex), "key_fingerprint", "signed_at"}`; `digest_alg` comes from the registry (`AlgorithmSpec.digest_alg`).
- `/Info` keys (all PDF text strings unless noted): `/PQC_Version`, `/PQC_Alg`, `/PQC_DigestAlg`, `/PQC_SignedLength` (integer), `/PQC_SignedAt` (ISO-8601 UTC), `/PQC_KeyFingerprint` (64 hex), `/PQC_PublicKey` (Base64), and either `/PQC_Signature` (Base64, encoding `base64`) or `/PQC_SignatureStream` (indirect binary stream, encoding `binary`).
- Statuses and exit codes: `VALID`=0, `INVALID_SIGNATURE`=2, `UNTRUSTED_SIGNER`=3, `MODIFIED_AFTER_SIGNING`=4, `NOT_SIGNED`=5; usage/IO errors = 1.
- Status precedence: `NOT_SIGNED` → `INVALID_SIGNATURE` (malformed fields, fingerprint≠embedded key, signed_length > file size, signature fails against the embedded key) → `MODIFIED_AFTER_SIGNING` (more than one `%%EOF` after `signed_length`, or non-whitespace bytes after the last `%%EOF`) → `UNTRUSTED_SIGNER` (embedded key's fingerprint not among trusted keys) → `VALID`.
- The embedded public key is used only to check the math and to match fingerprints; trust comes only from `--trusted-key` / `--trust-store`.
- Demo contract text contains `Total contract value: 1,000,000 VND`; default tamper replaces `1,000,000` with `9,000,000` (same length).
- pypdf logs "Overwriting cache…" warnings during incremental writes — silence the `pypdf` logger below ERROR inside `pdf_signer`.

## Review Focus

1. **Verifying a PDF that was never signed** (or a random non-PDF file) → `NOT_SIGNED` / exit 1 with a clear message, no traceback. (Task 2 tests.)
2. **Tamper target not found / different length** → `ValueError` naming the text; CLI exits 1. (Task 3 test.)
3. **Signing an already-signed PDF** → new signature covers the old one; verify of the result is `VALID` for the new signer. (Task 2 test.)
4. **Signature metadata edited after signing** (e.g. `/PQC_SignedAt` changed in a new update) → not `VALID` (`INVALID_SIGNATURE` or `MODIFIED_AFTER_SIGNING`). (Task 2 test.)
5. **Large synthetic PDFs (50 MB)** sign/verify without loading pypdf object streams more than once; sign keeps the original bytes as a prefix. (Task 1 fixture test checks size; Task 2 checks prefix on 5 MB.)

---

### Task 1: PDF fixtures

**Files:** Create `src/pqc_sign/fixtures.py`; Test `tests/test_fixtures.py`

**Produces:** `CONTRACT_AMOUNT = "1,000,000"`, `make_contract_pdf(path: Path, min_bytes: int = 0) -> Path` (uncompressed, adds clause pages until size ≥ `min_bytes`), `make_synthetic_pdf(path: Path, size_bytes: int, seed: int = 0) -> Path` (one page + incompressible pseudo-random embedded attachment; final size within ±2% of target), `ensure_fixtures(data_dir: Path) -> dict[str, Path]` (keys `contract`, `contract_100KB`, `100KB`, `5MB`, `50MB`; regenerates missing files only).

- [ ] Tests: `test_contract_contains_plain_amount`, `test_contract_min_bytes`, `test_synthetic_size_within_2pct_and_parseable` (100 KB and 5 MB), `test_synthetic_deterministic_per_seed`, `test_ensure_fixtures_idempotent`.
- [ ] RED → implement → GREEN → commit `feat: PDF fixtures for demo and experiments`.

### Task 2: sign / verify / inspect

**Files:** Create `src/pqc_sign/pdf_signer.py`; Test `tests/test_pdf_signer.py`

**Produces:** `class Status(StrEnum)` with the five values and `.exit_code`; `@dataclass SignatureInfo(alg, digest_alg, signed_length, signed_at, key_fingerprint, public_key: bytes, signature: bytes, encoding)`; `@dataclass SignResult(output: Path, original_bytes, signed_bytes, signature_bytes, encoded_signature_bytes, public_key_bytes)`; `@dataclass VerifyResult(status: Status, info: SignatureInfo | None, detail: str)`; `sign_pdf(src: Path, dst: Path, signer: UnifiedSigner, encoding: str = "base64", signed_at: str | None = None) -> SignResult`; `sign_bytes(original: bytes, signer, encoding="base64", signed_at=None) -> bytes` (used by S3 to avoid disk I/O); `verify_pdf(path: Path, trusted: Iterable[tuple[str, bytes]]) -> VerifyResult`; `verify_bytes(data: bytes, trusted) -> VerifyResult`; `inspect_pdf(path) -> SignatureInfo | None`; `load_trusted_keys(paths: Iterable[Path] = (), store: Path | None = None) -> list[tuple[str, bytes]]`.

- [ ] Tests: `test_sign_keeps_original_prefix_and_one_eof` (both encodings), `test_valid_with_trusted_key` (parametrized over ML-DSA-65, SLH-DSA-SHA2-128f, ECDSA-P256, RSA-2048, Hybrid), `test_binary_encoding_smaller_than_base64`, `test_not_signed`, `test_non_pdf_bytes_not_signed`, `test_content_byte_flip_invalid`, `test_wrong_trusted_key_untrusted`, `test_appended_update_modified_after_signing`, `test_edited_signed_at_not_valid`, `test_signed_length_beyond_file_invalid`, `test_resign_signed_pdf_valid_for_new_signer`, `test_trust_store_directory`, `test_inspect_roundtrip`, `test_digest_alg_matches_registry` (ML-DSA-87 → sha512).
- [ ] RED → implement → GREEN → commit `feat: ByteRange-style PDF signing and trusted-key verification`.

### Task 3: tamper + attacker re-sign

**Produces (in `pdf_signer.py`):** `tamper_pdf(src: Path, dst: Path, find: str = "1,000,000", replace: str = "9,000,000") -> int` (replaces the first occurrence inside the signed range of a signed PDF — or anywhere in an unsigned one; returns its offset; `ValueError` if not found or lengths differ); `attack_resign(src: Path, dst: Path, find=..., replace=..., algorithm: str | None = None) -> KeyPair` (takes the signed range of `src`, applies the replacement, generates a fresh attacker key of the same algorithm unless given, signs; returns the attacker key pair).

- [ ] Tests: `test_tamper_makes_invalid_and_file_still_parses`, `test_tamper_missing_text_raises`, `test_tamper_length_mismatch_raises`, `test_attack_resign_untrusted_with_real_key`, `test_attack_resign_valid_if_attacker_key_trusted` (documents why trust matters), `test_attack_resign_changes_amount`.
- [ ] RED → implement → GREEN → commit `feat: tamper and attacker re-sign simulations`.

### Task 4: CLI commands + demo script

**Files:** Modify `src/pqc_sign/cli.py`; Create `scripts/demo.sh`; Test `tests/test_cli_pdf.py`

Commands: `keygen --alg A --out PREFIX`, `sign IN --key KEY.json --out OUT [--encoding base64|binary]`, `verify IN (--trusted-key PUB.json ... | --trust-store DIR)` (at least one required → exit 1 otherwise), `inspect IN`, `tamper IN --out OUT [--find --replace]`, `attack-resign IN --out OUT [--attacker-key-out PREFIX]`, `fixtures --out data/`. `verify` prints the status word, detail, algorithm, short fingerprint and signed time; colors only when stdout is a TTY; returns `Status.exit_code`.

`scripts/demo.sh [--auto]`: works in `demo/` (gitignored) — reset, make contract, keygen ML-DSA-65 alice, sign, verify (VALID), open PDF (`open` on macOS if available, skipped with `--auto`), tamper → verify (INVALID_SIGNATURE), attack-resign → verify with alice's key (UNTRUSTED_SIGNER) → explain PKI, then SLH-DSA-SHA2-256s sign + `ls -l` size comparison. Pauses for Enter unless `--auto`.

- [ ] Tests: `test_cli_full_flow_exit_codes` (keygen→sign→verify 0→tamper→verify 2→attack-resign→verify 3), `test_cli_verify_requires_trust`, `test_cli_inspect_prints_alg`, `test_cli_tamper_missing_text_exit_1`, `test_demo_script_auto_runs` (runs `bash scripts/demo.sh --auto` in a temp copy dir, exit 0, output contains the three statuses).
- [ ] RED → implement → GREEN → update README "Live demo" section → commit `feat: PDF CLI commands and live demo script`.
