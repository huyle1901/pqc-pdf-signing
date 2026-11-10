# S1 — crypto_wrapper (UnifiedSigner) Implementation Plan


**Goal:** One signing interface over RSA-PSS, ECDSA (cryptography), ML-DSA / SLH-DSA / HashSLH-DSA (liboqs) and the simplified composite Hybrid ECDSA-P256 + ML-DSA-44, plus key files with fingerprints.

**Architecture:** `UnifiedSigner(name)` looks up the `AlgorithmSpec` (S0 registry) and delegates to one of three backends. A signer holds a *loaded* secret key so `sign()` measures signing, not key parsing; `verify()` caches the parsed public key for the same reason (benchmarks in S3 rely on this).

**Tech Stack:** cryptography 50, liboqs-python 0.16 via `load_oqs()`, stdlib `struct`, `json`, `base64`, `hashlib`.

**Spec:** `docs/design/2026-11-10-pqc-pdf-signing-design.md` (S1, §7).

## Global Constraints

- Never `import oqs` directly; use `pqc_sign.oqs_loader.load_oqs()`.
- Algorithm names only from `pqc_sign.algorithms`.
- RSA: PSS, MGF1-SHA256, salt length = digest length, SHA-256, e = 65537. ECDSA: P-256/SHA-256, P-384/SHA-384, DER signatures.
- Classical key encodings: public = DER SubjectPublicKeyInfo, secret = PKCS#8 DER (unencrypted). PQC keys: raw liboqs bytes.
- Hybrid: both components sign the same domain-separated message `b"PQC-HYBRID-v1|Hybrid-ECDSA-P256+ML-DSA-44|" + message`; valid iff both valid. Keys and signature = length-prefixed parts (u32 big-endian length, ML-DSA part first, then ECDSA).
- Fingerprint = `sha256(name.encode() + b"\x00" + public_key).hexdigest()`.

## Review Focus

1. **Malformed signature / public key bytes** (empty, truncated, wrong algorithm's key, garbage) → `verify` returns `False`, never raises (S2 maps exceptions to statuses; a crash during the live demo is fatal). (Task 1 + 2 tests.)
2. **Hybrid with only one valid component** (ECDSA part swapped, ML-DSA part zeroed) → `False`. (Task 2 test.)
3. **`sign()` before a key is loaded** → `RuntimeError("no secret key loaded")`, not a liboqs segfault/obscure error. (Task 1 test.)
4. **Secret key file readable by others** → written with mode `0o600`. (Task 3 test.)
5. **Key file for algorithm A used as algorithm B** → `load_*` returns the algorithm from the file; `UnifiedSigner.load_secret_key` rejects a key file whose `alg` mismatches with `ValueError`. (Task 3 test.)

---

### Task 1: UnifiedSigner for classical + liboqs algorithms

**Files:** Create `src/pqc_sign/crypto_wrapper.py`; Test `tests/test_crypto_wrapper.py`

**Interfaces:**
- Consumes: `get_algorithm`, `ALGORITHMS`, `AlgorithmSpec` (S0); `load_oqs()`.
- Produces:
  - `@dataclass(frozen=True) class KeyPair: algorithm: str; public_key: bytes; secret_key: bytes`
  - `class UnifiedSigner:` `__init__(self, name: str)`; `spec: AlgorithmSpec`; `generate_keypair() -> KeyPair` (also loads it); `load_keypair(kp: KeyPair) -> None`; `sign(message: bytes) -> bytes`; `verify(message: bytes, signature: bytes, public_key: bytes) -> bool`; `close()` + context manager.
  - `sizes() -> dict` with `pk_bytes`, `sk_bytes`, `sig_bytes` (nominal; for liboqs from `details`, for classical/hybrid from a generated key + one signature).

- [ ] Step 1: tests — parametrized over all 16 algorithms: `test_roundtrip`, `test_flipped_message_bit_fails`, `test_flipped_signature_bit_fails`, `test_other_keypair_fails`; plus `test_sign_without_key_raises`, `test_verify_garbage_returns_false` (empty sig, truncated sig, garbage pk), `test_reloaded_keypair_signs_verifiable`, `test_mldsa65_sizes` (`{"pk_bytes":1952,"sk_bytes":4032,"sig_bytes":3309}`), `test_ecdsa_der_signature_length_varies_within_70_72`.
- [ ] Step 2: run → FAIL (module missing).
- [ ] Step 3: implement backends `_ClassicalBackend`, `_OqsBackend`, `_HybridBackend` (hybrid may raise `NotImplementedError` until Task 2 — its parametrized tests are xfail-free only after Task 2, so implement Task 2 in the same commit if simpler).
- [ ] Step 4: `uv run pytest -q` → PASS.
- [ ] Step 5: commit `feat: UnifiedSigner over cryptography and liboqs`.

### Task 2: Hybrid composite

- [ ] Step 1: tests — `test_hybrid_rejects_when_only_ecdsa_valid`, `test_hybrid_rejects_when_only_mldsa_valid` (splice parts from two different signatures), `test_hybrid_rejects_trailing_bytes`, `test_hybrid_component_signs_domain_separated_message` (raw ML-DSA-44 verify of the bare message with the hybrid's ML-DSA part must be `False`).
- [ ] Step 2: FAIL → Step 3: implement `pack_parts(*parts: bytes) -> bytes`, `unpack_parts(data: bytes, count: int) -> tuple[bytes, ...]` (raises `ValueError` on any malformation, including trailing bytes) and `_HybridBackend` → Step 4: PASS → Step 5: commit `feat: hybrid ECDSA-P256 + ML-DSA-44 composite signature`.

### Task 3: Key files + fingerprints

**Produces:** `fingerprint(algorithm: str, public_key: bytes) -> str` (64 hex), `short_fingerprint(fp: str) -> str` (first 16 hex in groups of 4, `ab12:cd34:…`), `save_public_key(path, algorithm, public_key) -> None` (JSON `{"format":"pqc-pdf-public-key-v1","alg","public_key_b64","fingerprint"}`), `load_public_key(path) -> tuple[str, bytes]` (verifies stored fingerprint, `ValueError` on mismatch), `save_keypair(prefix: Path, kp: KeyPair) -> tuple[Path, Path]` writes `<prefix>.pub.json` + `<prefix>.key.json` (mode 600, `{"format":"pqc-pdf-secret-key-v1","alg","secret_key_b64","public_key_b64"}`), `load_keypair(path) -> KeyPair`; `UnifiedSigner.load_keypair` raises `ValueError` if `kp.algorithm != self.spec.name`.

- [ ] Step 1: tests — `test_public_key_file_roundtrip_and_fingerprint`, `test_tampered_public_key_file_rejected`, `test_secret_key_file_mode_600`, `test_load_keypair_roundtrip_signs`, `test_loading_wrong_algorithm_key_rejected`, `test_fingerprint_binds_algorithm` (same bytes, different alg → different fp).
- [ ] Step 2: FAIL → Step 3: implement → Step 4: PASS (full suite + ruff) → Step 5: commit `feat: key files with fingerprints`.
