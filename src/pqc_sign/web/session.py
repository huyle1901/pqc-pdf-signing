"""Demo session: the sign → verify → tamper → forge story behind the web UI.

Pure Python on top of :mod:`pqc_sign.pdf_signer`; every public method returns a JSON-ready
dict so the HTTP layer stays thin. Roles: Alice signs, Bob verifies and trusts only Alice,
Mallory forges.
"""

from __future__ import annotations

import difflib
import functools
import io
import re
import shutil
import statistics
import threading
import time
from pathlib import Path

from pypdf import PdfReader
from pypdf.errors import PyPdfError

from pqc_sign.algorithms import core_algorithms, get_algorithm
from pqc_sign.crypto_wrapper import KeyPair, UnifiedSigner, fingerprint, short_fingerprint
from pqc_sign.fixtures import CONTRACT_AMOUNT, make_contract_pdf
from pqc_sign.pdf_signer import (
    ENCODINGS,
    _read_info,
    attack_resign,
    flip_byte_pdf,
    sign_bytes,
    tamper_pdf,
    verify_bytes,
)
from pqc_sign.pki import issue_certificate

MAX_UPLOAD_BYTES = 60 * 1024 * 1024
ROLES = ("original", "signed", "tampered", "forged")
ECDSA_P256_MAX_SIG = 72
CA_NAME = "Notary CA"
CA_ALGORITHM = "ML-DSA-87"
COMPARE_RUNS = 3
TAMPERED_AMOUNT = "9,000,000"

_PREREQ_MESSAGES = {
    "original": "Create or upload a contract first (step 1).",
    "key": "Generate Alice's key first (step 2).",
    "signed": "Sign the contract as Alice first (step 3).",
    "tampered": "Change the amount first (step 5).",
    "forged": "Forge the contract as Mallory first (step 6).",
}


class StepError(Exception):
    """An action was requested before its prerequisite step."""


class UploadTooLarge(ValueError):
    """The uploaded file exceeds ``MAX_UPLOAD_BYTES``."""


def _locked(method):
    """Run a public session method under the session's re-entrant lock (incl. prerequisites)."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


def _ms(start_ns: int) -> float:
    return round((time.perf_counter_ns() - start_ns) / 1e6, 3)


def _key_summary(kp: KeyPair | None) -> dict | None:
    if kp is None:
        return None
    fp = fingerprint(kp.algorithm, kp.public_key)
    return {
        "algorithm": kp.algorithm,
        "fingerprint": fp,
        "short": short_fingerprint(fp),
        "pk_bytes": len(kp.public_key),
    }


class DemoSession:
    def __init__(self, workdir: Path):
        self.workdir = Path(workdir)
        self._lock = threading.RLock()
        self.reset()

    # ------------------------------------------------------------------ state

    @_locked
    def reset(self) -> dict:
        if self.workdir.exists():
            shutil.rmtree(self.workdir)
        self.workdir.mkdir(parents=True)
        self.source_name: str | None = None
        self.alice: KeyPair | None = None
        self.alice_cert: bytes | None = None
        with UnifiedSigner(CA_ALGORITHM) as ca:  # Bob trusts this CA, not individual keys
            self.ca: KeyPair = ca.generate_keypair()
        self.mallory: KeyPair | None = None
        self.last_verify: dict | None = None
        self.last_sign: dict | None = None
        self.last_action: dict | None = None
        self.steps_done: list[str] = []
        return self.state()

    def _file(self, role: str) -> Path:
        return self.workdir / f"{role}.pdf"

    @_locked
    def path_for(self, role: str) -> Path:
        if role not in ROLES or not self._file(role).exists():
            raise KeyError(role)
        return self._file(role)

    def _require(self, *needs: str) -> None:
        for need in needs:
            ok = self.alice is not None if need == "key" else self._file(need).exists()
            if not ok:
                raise StepError(_PREREQ_MESSAGES[need])

    def _done(self, step: str) -> None:
        if step not in self.steps_done:
            self.steps_done.append(step)

    def _clear(self, *roles: str) -> None:
        for role in roles:
            self._file(role).unlink(missing_ok=True)
        self.steps_done = [s for s in self.steps_done if s not in ("sign", "verify", *roles)]
        if "signed" in roles:
            self.steps_done = [s for s in self.steps_done if s not in ("tamper", "forge")]
            self.mallory = None
            self.last_sign = None
        self.last_verify = None

    @_locked
    def state(self) -> dict:
        documents = {
            role: {"bytes": self._file(role).stat().st_size, "url": f"/files/{role}.pdf"}
            for role in ROLES
            if self._file(role).exists()
        }
        alice = _key_summary(self.alice)
        ca = {"name": CA_NAME, **_key_summary(self.ca)}
        if alice:
            alice["certified_by"] = ca["short"] if self.alice_cert else None
        return {
            "algorithm": self.alice.algorithm if self.alice else None,
            "source_name": self.source_name,
            "documents": documents,
            "alice": alice,
            "mallory": _key_summary(self.mallory),
            "ca": ca,
            "trusted": [ca["short"]],
            "last_verify": self.last_verify,
            "last_sign": self.last_sign,
            "last_action": self.last_action,
            "steps_done": list(self.steps_done),
        }

    # ------------------------------------------------------------------ step 1

    @_locked
    def create_contract(self) -> dict:
        with self._lock:
            self._clear(*ROLES)
            make_contract_pdf(self._file("original"))
            self.source_name = "contract_demo.pdf"
            self._done("contract")
            self.last_action = {
                "action": "contract",
                "detail": f"Contract created: total value {CONTRACT_AMOUNT} VND.",
                "bytes": self._file("original").stat().st_size,
            }
            return self.last_action

    @_locked
    def upload(self, name: str, data: bytes) -> dict:
        if len(data) > MAX_UPLOAD_BYTES:
            raise UploadTooLarge(f"file too large: limit is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
        if not data.startswith(b"%PDF-"):
            raise ValueError("this file is not a PDF (it does not start with %PDF-)")
        try:
            reader = PdfReader(io.BytesIO(data))
            encrypted = reader.is_encrypted
            if not encrypted:
                _ = len(reader.pages)
        except (PyPdfError, ValueError, KeyError, TypeError) as e:
            raise ValueError(f"this PDF cannot be read ({e})") from e
        if encrypted:
            raise ValueError("encrypted (password-protected) PDFs are not supported")
        with self._lock:
            self._clear(*ROLES)
            self._file("original").write_bytes(data)
            self.source_name = Path(name).name or "upload.pdf"
            self._done("contract")
            self.last_action = {
                "action": "upload",
                "detail": f"Uploaded {self.source_name}.",
                "bytes": len(data),
            }
            return self.last_action

    # ------------------------------------------------------------------ step 2

    @_locked
    def keygen(self, algorithm: str) -> dict:
        get_algorithm(algorithm)  # KeyError → 400 for unknown names
        self._require("original")
        with self._lock:
            if self.alice is None or self.alice.algorithm != algorithm:
                self._clear("signed", "tampered", "forged")
            start = time.perf_counter_ns()
            with UnifiedSigner(algorithm) as s:
                self.alice = s.generate_keypair()
            with UnifiedSigner(self.ca.algorithm) as ca:
                ca.load_keypair(self.ca)
                self.alice_cert = issue_certificate(
                    ca, "Alice", self.alice.algorithm, self.alice.public_key
                )
            elapsed = _ms(start)
            self._done("key")
            self.last_action = {
                "action": "keygen",
                "detail": f"Alice generated a {algorithm} key pair.",
                "keygen_ms": elapsed,
                **_key_summary(self.alice),
                "sk_bytes": len(self.alice.secret_key),
            }
            return self.last_action

    # ------------------------------------------------------------------ step 3

    @_locked
    def sign(self, encoding: str = "base64") -> dict:
        if encoding not in ENCODINGS:
            raise ValueError(f"encoding must be one of {', '.join(ENCODINGS)}")
        self._require("original", "key")
        with self._lock:
            self._clear("signed", "tampered", "forged")
            original = self._file("original").read_bytes()
            with UnifiedSigner(self.alice.algorithm) as s:
                s.load_keypair(self.alice)
                start = time.perf_counter_ns()
                signed = sign_bytes(original, s, encoding=encoding, certificate=self.alice_cert)
                elapsed = _ms(start)
            self._file("signed").write_bytes(signed)
            info = _read_info(signed)
            added = len(signed) - len(original)
            self._done("sign")
            self.last_action = {
                "action": "sign",
                "detail": f"Alice signed the contract with {self.alice.algorithm}.",
                "algorithm": self.alice.algorithm,
                "encoding": encoding,
                "sign_ms": elapsed,
                "signature_bytes": len(info.signature),
                "public_key_bytes": len(info.public_key),
                "original_bytes": len(original),
                "signed_bytes": len(signed),
                "added_bytes": added,
                "bloat_pct": round(100 * added / len(original), 2),
                "certificate_bytes": len(self.alice_cert) if self.alice_cert else 0,
            }
            self.last_sign = self.last_action
            return self.last_action

    # ------------------------------------------------------------------ step 4

    @_locked
    def verify(self, document: str) -> dict:
        if document not in ROLES:
            raise ValueError(f"unknown document {document!r}")
        self._require("original")
        if document != "original":
            self._require("key", "signed", document)
        cas = [(self.ca.algorithm, self.ca.public_key)]
        with self._lock:
            data = self._file(document).read_bytes()
            start = time.perf_counter_ns()
            r = verify_bytes(data, [], cas)
            elapsed = _ms(start)
            info = r.info
            spec = get_algorithm(info.alg) if info else None
            ca_short = _key_summary(self.ca)["short"]
            result = {
                "action": "verify",
                "document": document,
                "status": r.status.value,
                "label": r.status.value.replace("_", " "),
                "detail": r.detail,
                "algorithm": info.alg if info else None,
                "nist_level": spec.nist_level if spec else None,
                "digest_alg": info.digest_alg if info else None,
                "signature_bytes": len(info.signature) if info else None,
                "public_key_bytes": len(info.public_key) if info else None,
                "ecdsa_signature_bytes": ECDSA_P256_MAX_SIG,
                "original_bytes": self._file("original").stat().st_size,
                "document_bytes": len(data),
                "verify_ms": elapsed,
                "signer_short": short_fingerprint(info.key_fingerprint) if info else None,
                "trusted_short": [ca_short],
                "signer_name": r.signer_name,
                "checks": r.checks,
                "signed_at": info.signed_at if info else None,
            }
            self._done("verify")
            self.last_verify = result
            self.last_action = result
            return result

    # ------------------------------------------------------------------ step 5

    @_locked
    def tamper(self) -> dict:
        self._require("original", "key", "signed")
        with self._lock:
            src, dst = self._file("signed"), self._file("tampered")
            try:
                offset = tamper_pdf(src, dst, CONTRACT_AMOUNT, TAMPERED_AMOUNT)
                detail = f"Mallory changed {CONTRACT_AMOUNT} to {TAMPERED_AMOUNT} VND"
            except ValueError:
                offset = flip_byte_pdf(src, dst)
                detail = "Mallory flipped one byte of the signed content"
            self._done("tamper")
            self.last_action = {
                "action": "tamper",
                "detail": f"{detail} (byte offset {offset}).",
                "offset": offset,
            }
            return self.last_action

    # ------------------------------------------------------------------ step 6

    @_locked
    def forge(self) -> dict:
        self._require("original", "key", "signed")
        with self._lock:
            src, dst = self._file("signed"), self._file("forged")
            try:
                self.mallory = attack_resign(
                    src, dst, CONTRACT_AMOUNT, TAMPERED_AMOUNT, algorithm=self.alice.algorithm
                )
                change = f"changed {CONTRACT_AMOUNT} to {TAMPERED_AMOUNT} VND"
            except ValueError:
                # uploaded PDF without the demo amount: flip one signed byte, then re-sign
                content = src.read_bytes()[: _read_info(src.read_bytes()).signed_length]
                tmp = self.workdir / "_content.pdf"
                tmp.write_bytes(content)
                flip_byte_pdf(tmp, tmp)
                with UnifiedSigner(self.alice.algorithm) as attacker:
                    self.mallory = attacker.generate_keypair()
                    dst.write_bytes(sign_bytes(tmp.read_bytes(), attacker))
                tmp.unlink(missing_ok=True)
                change = "changed one byte"
            self._done("forge")
            self.last_action = {
                "action": "forge",
                "detail": f"Mallory {change} and re-signed with her own "
                f"{self.alice.algorithm} key.",
                **_key_summary(self.mallory),
            }
            return self.last_action

    # ------------------------------------------------------------------ text view

    @staticmethod
    def _page_texts(path: Path) -> list[str]:
        try:
            reader = PdfReader(io.BytesIO(path.read_bytes()))
            return [page.extract_text() or "" for page in reader.pages]
        except Exception:  # noqa: BLE001 — unreadable content simply has no text view
            return []

    @_locked
    def document_text(self, role: str) -> dict:
        """Extracted page text, with tokens that differ from the original marked as changed."""
        path = self.path_for(role)
        original = self._page_texts(self.path_for("original"))
        pages = []
        for i, text in enumerate(self._page_texts(path)):
            tokens = re.findall(r"\S+|\s+", text)
            base = re.findall(r"\S+|\s+", original[i]) if i < len(original) else []
            changed = [False] * len(tokens)
            matcher = difflib.SequenceMatcher(None, base, tokens, autojunk=False)
            for op, _, _, j1, j2 in matcher.get_opcodes():
                if op in ("replace", "insert"):
                    for j in range(j1, j2):
                        changed[j] = not tokens[j].isspace()
            pages.append([{"t": t, "changed": c} for t, c in zip(tokens, changed, strict=True)])
        return {"document": role, "pages": pages}

    # ------------------------------------------------------------------ compare

    @_locked
    def compare(self) -> list[dict]:
        """Live keygen/sign/verify per core algorithm on the current contract.

        One discarded warm-up run, then the median of ``COMPARE_RUNS`` runs, so the first,
        "cold" call of a library does not distort the table.
        """
        self._require("original")
        original = self._file("original").read_bytes()
        rows = []
        for spec in core_algorithms():
            samples = {"keygen": [], "sign": [], "verify": []}
            for run in range(COMPARE_RUNS + 1):
                with UnifiedSigner(spec.name) as s:
                    t = time.perf_counter_ns()
                    kp = s.generate_keypair()
                    keygen_ms = _ms(t)
                    t = time.perf_counter_ns()
                    signed = sign_bytes(original, s)
                    sign_ms = _ms(t)
                t = time.perf_counter_ns()
                r = verify_bytes(signed, [(kp.algorithm, kp.public_key)])
                verify_ms = _ms(t)
                if run == 0:
                    continue  # warm-up
                samples["keygen"].append(keygen_ms)
                samples["sign"].append(sign_ms)
                samples["verify"].append(verify_ms)
            added = len(signed) - len(original)
            rows.append(
                {
                    "algorithm": spec.name,
                    "family": spec.family,
                    "nist_level": spec.nist_level,
                    "pk_bytes": len(kp.public_key),
                    "sig_bytes": len(r.info.signature),
                    "original_bytes": len(original),
                    "signed_bytes": len(signed),
                    "bloat_pct": round(100 * added / len(original), 2),
                    "keygen_ms": round(statistics.median(samples["keygen"]), 3),
                    "sign_ms": round(statistics.median(samples["sign"]), 3),
                    "verify_ms": round(statistics.median(samples["verify"]), 3),
                    "runs": COMPARE_RUNS,
                    "status": r.status.value,
                }
            )
        return rows
