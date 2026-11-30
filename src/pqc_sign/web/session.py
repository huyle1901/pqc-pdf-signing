"""Demo session: the sign → verify → tamper → forge story behind the web UI.

Pure Python on top of :mod:`pqc_sign.pdf_signer`; every public method returns a JSON-ready
dict so the HTTP layer stays thin. Roles: Alice signs, Bob verifies and trusts only Alice,
Mallory forges.
"""

from __future__ import annotations

import contextlib
import difflib
import functools
import io
import re
import shutil
import statistics
import tempfile
import threading
import time
from pathlib import Path

from pypdf import PdfReader
from pypdf.errors import PyPdfError

from pqc_sign.algorithms import core_algorithms, get_algorithm
from pqc_sign.crypto_wrapper import KeyPair, UnifiedSigner, fingerprint, short_fingerprint
from pqc_sign.fixtures import CONTRACT_AMOUNT, SAMPLES, make_contract_pdf
from pqc_sign.mldsa_trace import hedged_pair, trace_signing
from pqc_sign.mldsa_trace import params as mldsa_params
from pqc_sign.pdf_anatomy import segments
from pqc_sign.pdf_signer import (
    ENCODINGS,
    FaultySigner,
    SelfCheckError,
    _read_info,
    attack_resign,
    flip_byte_pdf,
    shadow_supported,
    shadow_update_bytes,
    sign_bytes,
    tamper_pdf,
    verify_bytes,
)
from pqc_sign.pki import issue_certificate
from pqc_sign.rejection import EXPECTED_ITERATIONS
from pqc_sign.slhdsa_trace import PARAMS, trace_signature
from pqc_sign.slhdsa_trace import layout as slhdsa_layout
from pqc_sign.web.recording_keys import RecordingKeys

MAX_UPLOAD_BYTES = 60 * 1024 * 1024
DERIVED_ROLES = ("tampered", "forged", "shadowed")  # documents derived from "signed"
DERIVED_STEPS = ("tamper", "forge", "shadow")  # story steps that produce DERIVED_ROLES
ROLES = ("original", "signed", *DERIVED_ROLES)
MAX_LAB_MESSAGE_BYTES = 1024
FAULT_LAB_ALGORITHM = "SLH-DSA-SHA2-128f"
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
    "shadowed": "Add the shadow update first (attack scene).",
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


def _validate_pdf(data: bytes) -> None:
    """The one gate every document (upload or sample) passes before it becomes the original."""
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
    def __init__(self, workdir: Path, recording: bool = False):
        self.workdir = Path(workdir)
        # recording: keep the CA and Alice's keys across resets and restarts
        self._keys = RecordingKeys(self.workdir / "keys") if recording else None
        self._lock = threading.RLock()
        self._lab_lock = threading.Lock()  # labs never take the story lock while computing
        self._lab_keys: dict[str, KeyPair] = {}
        self.reset()

    @contextlib.contextmanager
    def _lab_run(self):
        """Labs run one at a time; a second request is refused instead of queueing behind it."""
        if not self._lab_lock.acquire(blocking=False):
            raise StepError("a lab run is in progress; wait for it to finish")
        try:
            yield
        finally:
            self._lab_lock.release()

    # ------------------------------------------------------------------ state

    @_locked
    def reset(self) -> dict:
        self.workdir.mkdir(parents=True, exist_ok=True)
        if self._keys is not None:
            self._keys.clear_notice()
        # Bob trusts this CA, not individual keys. Loaded before anything is deleted.
        ca, _ = self._keypair_for("ca", CA_ALGORITHM)
        for child in self.workdir.iterdir():
            if self._keys is None or child != self._keys.directory:  # keys outlive "Start over"
                shutil.rmtree(child) if child.is_dir() else child.unlink()
        self.source_name: str | None = None
        self.source_sample: str | None = None
        self.alice: KeyPair | None = None
        self.alice_cert: bytes | None = None
        self.ca: KeyPair = ca
        self.mallory: KeyPair | None = None
        self.has_demo_amount = False  # the original contains CONTRACT_AMOUNT
        self.tamper_offset: int | None = None
        self.last_verify: dict | None = None
        self.last_sign: dict | None = None
        self.last_action: dict | None = None
        self.steps_done: list[str] = []
        return self.state()

    def _keypair_for(self, name: str, algorithm: str) -> tuple[KeyPair, float | None]:
        """A key pair and the time its generation took (None: the stored key was loaded).

        Without recording the key is always fresh; in recording mode it is the stored one,
        created on first use.
        """
        if self._keys is not None:
            stored = self._keys.load(name, algorithm)
            if stored is not None:
                return stored, None
        start = time.perf_counter_ns()
        with UnifiedSigner(algorithm) as s:
            kp = s.generate_keypair()
        elapsed = _ms(start)
        if self._keys is not None:
            self._keys.save(name, kp)
        return kp, elapsed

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
        if "tampered" in roles:
            self.tamper_offset = None
        if "original" in roles:
            self.source_sample = None
            self.has_demo_amount = False
        self.steps_done = [s for s in self.steps_done if s not in ("sign", "verify", *roles)]
        if "signed" in roles:
            self.steps_done = [s for s in self.steps_done if s not in DERIVED_STEPS]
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
            "source_sample": self.source_sample,
            "recording": self._keys is not None,
            "recording_notice": self._keys.notice if self._keys else None,
            "documents": documents,
            "alice": alice,
            "mallory": _key_summary(self.mallory),
            "ca": ca,
            "trusted": [ca["short"]],
            "last_verify": self.last_verify,
            "last_sign": self.last_sign,
            "last_action": self.last_action,
            "steps_done": list(self.steps_done),
            "document": {"has_demo_amount": self.has_demo_amount},
            # the shadow scene rewrites the demo amount of the signed document
            "scenes": {"shadow": self.has_demo_amount and "signed" in documents},
        }

    # ------------------------------------------------------------------ step 1

    @_locked
    def create_contract(self) -> dict:
        with self._lock:
            self._clear(*ROLES)
            make_contract_pdf(self._file("original"))
            self.has_demo_amount = self._original_has_demo_amount()
            self.source_name = "contract_demo.pdf"
            self._done("contract")
            self.last_action = {
                "action": "contract",
                "detail": f"Contract created: total value {CONTRACT_AMOUNT} VND.",
                "bytes": self._file("original").stat().st_size,
            }
            return self.last_action

    def _original_has_demo_amount(self) -> bool:
        return shadow_supported(self._file("original").read_bytes(), CONTRACT_AMOUNT)

    @_locked
    def upload(self, name: str, data: bytes) -> dict:
        return self._accept_document(
            name, data, "upload", f"Uploaded {Path(name).name or 'upload.pdf'}."
        )

    def samples(self) -> list[dict]:
        return [
            {"id": x.id, "title": x.title, "description": x.description, "kind": x.kind}
            for x in SAMPLES.values()
        ]

    @_locked
    def load_sample(self, sample_id: str) -> dict:
        spec = SAMPLES[sample_id]  # KeyError for unknown ids
        provider = (lambda name, alg: self._keypair_for(name, alg)[0]) if self._keys else None
        data = spec.build(provider)
        result = self._accept_document(
            f"{spec.id}.pdf", data, "sample", f"Loaded sample document: {spec.title}."
        )
        self.source_sample = spec.id
        return result

    def _accept_document(self, name: str, data: bytes, action: str, detail: str) -> dict:
        """Validate ``data`` and make it the original; uploads and samples share this path."""
        _validate_pdf(data)
        with self._lock:
            self._clear(*ROLES)
            self._file("original").write_bytes(data)
            self.has_demo_amount = self._original_has_demo_amount()
            self.source_name = Path(name).name or "upload.pdf"
            self._done("contract")
            self.last_action = {"action": action, "detail": detail, "bytes": len(data)}
            return self.last_action

    # ------------------------------------------------------------------ step 2

    @_locked
    def keygen(self, algorithm: str) -> dict:
        get_algorithm(algorithm)  # KeyError → 400 for unknown names
        self._require("original")
        with self._lock:
            if self.alice is None or self.alice.algorithm != algorithm:
                self._clear("signed", *DERIVED_ROLES)
            self.alice, keygen_ms = self._keypair_for("alice", algorithm)
            with UnifiedSigner(self.ca.algorithm) as ca:
                ca.load_keypair(self.ca)
                self.alice_cert = issue_certificate(
                    ca, "Alice", self.alice.algorithm, self.alice.public_key
                )
            self._done("key")
            self.last_action = {
                "action": "keygen",
                "detail": f"Alice generated a {algorithm} key pair.",
                "key_source": "stored" if keygen_ms is None else "generated",
                "keygen_ms": keygen_ms,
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
            self._clear("signed", *DERIVED_ROLES)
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
            self.tamper_offset = offset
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

    # ------------------------------------------------------------------ labs and scenes

    @_locked
    def anatomy(self, role: str) -> dict:
        data = self.path_for(role).read_bytes()
        marks = []
        if role == "tampered" and self.tamper_offset is not None:
            marks.append(
                {
                    "offset": self.tamper_offset,
                    "label": f"Tampered byte at offset {self.tamper_offset:,}",
                }
            )
        return {"role": role, "size": len(data), "segments": segments(data), "marks": marks}

    @_locked
    def shadow(self) -> dict:
        self._require("original", "key", "signed")
        signed = self._file("signed").read_bytes()
        try:
            shadowed = shadow_update_bytes(signed, CONTRACT_AMOUNT, TAMPERED_AMOUNT)
        except ValueError:
            raise ValueError(
                f"The shadow scene needs the sample contract, which contains the amount "
                f"{CONTRACT_AMOUNT} (this document does not)"
            ) from None
        self._file("shadowed").write_bytes(shadowed)
        self._done("shadow")
        self.last_action = {
            "action": "shadow",
            "detail": f"Mallory appended a revision that shows {TAMPERED_AMOUNT} VND; "
            "the signed bytes are untouched.",
            "added_bytes": len(shadowed) - len(signed),
        }
        return self.last_action

    @staticmethod
    def _lab_message(message: str) -> bytes:
        if not isinstance(message, str):
            raise ValueError("message must be a string")
        try:
            data = message.encode()
        except UnicodeEncodeError:
            raise ValueError("message must be valid Unicode text") from None
        if len(data) > MAX_LAB_MESSAGE_BYTES:
            raise ValueError(f"message too long: limit is {MAX_LAB_MESSAGE_BYTES} bytes of UTF-8")
        return data

    def lab_mldsa(self, algorithm: str, message: str) -> dict:
        data = self._lab_message(message)
        parameters = mldsa_params(algorithm)  # ValueError unless ML-DSA-44/65/87
        with self._lab_run():
            trace = trace_signing(algorithm, data)
            with UnifiedSigner(algorithm) as s:
                verified = s.verify(data, trace.signature, trace.public_key)
            first, second = hedged_pair(algorithm, data)
        labels = {
            "z": "‖z‖∞ < γ1−β",
            "r0": "‖r0‖∞ < γ2−β",
            "ct0": "‖ct0‖∞ < γ2",
            "hint": "hint weight ≤ ω",
        }
        attempts = []
        for a in trace.attempts:
            values = {
                "z": (a.z_norm, a.z_bound, a.z_norm < a.z_bound),
                "r0": (a.r0_norm, a.r0_bound, a.r0_norm < a.r0_bound),
                "ct0": (a.ct0_norm, a.ct0_bound, a.ct0_norm < a.ct0_bound),
                "hint": (a.hint_weight, a.hint_bound, a.hint_weight <= a.hint_bound),
            }
            gates = [
                {"name": n, "label": labels[n], "value": v, "bound": b, "ok": ok}
                for n, (v, b, ok) in values.items()
            ]
            attempts.append({"index": a.index, "failed_gate": a.failed_gate, "gates": gates})
        return {
            "algorithm": algorithm,
            "message_bytes": len(data),
            "params": parameters,
            "expected_iterations": EXPECTED_ITERATIONS[algorithm],
            "attempts": attempts,
            "attempt_count": len(attempts),
            "signature_bytes": len(trace.signature),
            "layout": [{"part": n, "start": a, "end": b} for n, (a, b) in trace.layout.items()],
            "liboqs_verified": verified,
            "hedged": {"differ": first != second, "signature_bytes": len(first)},
        }

    def _lab_key(self, algorithm: str) -> KeyPair:
        """The cached lab key of ``algorithm``; the caller holds ``_lab_lock``."""
        if algorithm not in self._lab_keys:
            with UnifiedSigner(algorithm) as s:
                self._lab_keys[algorithm] = s.generate_keypair()
        return self._lab_keys[algorithm]

    @staticmethod
    def _flip_part(flip: str | None, layers: int) -> str | None:
        """Validate ``flip`` and return the layout part to corrupt (None for no fault)."""
        if flip is None:
            return None
        if flip == "fors":
            return "fors"
        match = re.fullmatch(r"layer:([0-9]{1,3})", flip)
        if match is None or int(match.group(1)) >= layers:
            raise ValueError(f"flip must be 'fors' or 'layer:<0..{layers - 1}>', got {flip!r}")
        return f"layer{int(match.group(1))}"

    def lab_slhdsa(self, algorithm: str, message: str, flip: str | None = None) -> dict:
        data = self._lab_message(message)
        params = PARAMS.get(algorithm)
        if params is None:
            raise ValueError(f"{algorithm!r} is not a pure SLH-DSA parameter set")
        part = self._flip_part(flip, params.d)
        with self._lab_run():
            kp = self._lab_key(algorithm)
            with UnifiedSigner(algorithm) as s:
                s.load_keypair(kp)
                start = time.perf_counter_ns()
                genuine = s.sign(data)
                sign_ms = _ms(start)
            shown, flipped, reference = genuine, None, None
            if part is not None:
                lo, hi = slhdsa_layout(algorithm)[part]
                offset = (lo + hi) // 2
                corrupted = bytearray(genuine)
                corrupted[offset] ^= 0x01
                shown = bytes(corrupted)
                flipped = {"target": flip, "offset": offset}
                reference = genuine
            trace = trace_signature(algorithm, data, shown, kp.public_key, reference=reference)
        return {
            "algorithm": algorithm,
            "params": {
                "n": params.n,
                "h": params.h,
                "d": params.d,
                "hp": params.hp,
                "a": params.a,
                "k": params.k,
            },
            "idx_tree": str(trace.idx_tree),
            "idx_leaf": trace.idx_leaf,
            "layers": [
                {"index": x.index, "tree": str(x.tree), "leaf": x.leaf, "ok": x.ok}
                for x in trace.layers
            ],
            "fors_ok": trace.fors_ok,
            "valid": trace.valid,
            "layout": [{"part": n, "start": a, "end": b} for n, (a, b) in trace.layout.items()],
            "signature_bytes": len(genuine),
            "sign_ms": sign_ms,
            "flip": flipped,
        }

    def fault(self) -> dict:
        with self._lock:
            alice = self.alice
        with self._lab_run():
            if alice is not None and alice.algorithm in PARAMS:
                kp = alice
            else:
                kp = self._lab_key(FAULT_LAB_ALGORITHM)
            params = PARAMS[kp.algorithm]
            with UnifiedSigner(kp.algorithm) as s:
                s.load_keypair(kp)
                layer = params.d // 2
                lo, hi = slhdsa_layout(kp.algorithm)[f"layer{layer}"]
                offset = (lo + hi) // 2
                with tempfile.TemporaryDirectory() as tmp:
                    contract = make_contract_pdf(Path(tmp) / "contract.pdf").read_bytes()
                try:
                    sign_bytes(contract, FaultySigner(s, offset))
                except SelfCheckError as e:
                    reason = str(e)
                else:
                    raise AssertionError("the faulty signature was released")
        return {
            "caught": True,
            "algorithm": kp.algorithm,
            "target": f"layer:{layer}",
            "offset": offset,
            "detail": f"Simulated fault: one bit of the finished signature, in hypertree layer "
            f"{layer}, is flipped before the signer's self-check; the signer refused to release "
            "the document.",
            "reason": reason,
            "written": False,
        }
