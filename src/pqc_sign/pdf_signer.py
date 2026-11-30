"""ByteRange-style PDF signing with post-quantum (and classical/hybrid) signatures.

Model (simplified PAdES ``/ByteRange``):

1. The original file bytes ``B`` (length ``L``) are hashed with the digest bound to the
   algorithm's security level (SHA-256 / SHA-384 / SHA-512).
2. A canonical JSON payload ``{"v", "alg", "digest_alg", "signed_length", "digest",
   "key_fingerprint", "signed_at"}`` is signed, so every displayed field is authenticated.
3. The signature, public key and fields are written into ``/Info`` through a pypdf
   *incremental update*: ``B`` stays byte-for-byte at the start of the output.

Verification never trusts the embedded public key: it is used only to check the math and to
match a fingerprint against the caller's trusted keys.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from pypdf import PdfReader, PdfWriter
from pypdf.generic import DecodedStreamObject, NameObject

from pqc_sign.algorithms import get_algorithm
from pqc_sign.crypto_wrapper import KeyPair, UnifiedSigner, fingerprint, load_public_key
from pqc_sign.pki import load_certificate, verify_certificate

PAYLOAD_VERSION = "PQC-PDF-SIG-v1"
ENCODINGS = ("base64", "binary")

# pypdf warns ("Overwriting cache ...") on every incremental write; keep demo output clean.
logging.getLogger("pypdf").setLevel(logging.ERROR)


class Status(StrEnum):
    VALID = "VALID"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    UNTRUSTED_SIGNER = "UNTRUSTED_SIGNER"
    MODIFIED_AFTER_SIGNING = "MODIFIED_AFTER_SIGNING"
    NOT_SIGNED = "NOT_SIGNED"

    @property
    def exit_code(self) -> int:
        return _EXIT_CODES[self]


_EXIT_CODES = {
    Status.VALID: 0,
    Status.INVALID_SIGNATURE: 2,
    Status.UNTRUSTED_SIGNER: 3,
    Status.MODIFIED_AFTER_SIGNING: 4,
    Status.NOT_SIGNED: 5,
}


@dataclass(frozen=True)
class SignatureInfo:
    alg: str
    digest_alg: str
    signed_length: int
    signed_at: str
    key_fingerprint: str
    public_key: bytes
    signature: bytes
    encoding: str
    certificate: bytes | None = None


@dataclass(frozen=True)
class SignResult:
    output: Path | None
    original_bytes: int
    signed_bytes: int
    signature_bytes: int
    encoded_signature_bytes: int
    public_key_bytes: int


@dataclass(frozen=True)
class VerifyResult:
    status: Status
    info: SignatureInfo | None
    detail: str
    # The three independent questions behind the status (None = could not be determined):
    # content_intact (signature matches the signed bytes), no_extra_data (nothing but the
    # canonical update after them), signer_trusted (pinned key or valid CA certificate).
    checks: dict = field(default_factory=lambda: dict(_UNKNOWN_CHECKS))
    signer_name: str | None = None


_UNKNOWN_CHECKS = {"content_intact": None, "no_extra_data": None, "signer_trusted": None}


class SelfCheckError(ValueError):
    """The signer's own signature failed verification, so no document was produced."""


class _Malformed(ValueError):
    """Signature fields are present but unusable."""


# --------------------------------------------------------------------------- payload


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_payload(
    alg: str,
    digest_alg: str,
    signed_length: int,
    digest: str,
    key_fp: str,
    signed_at: str,
    certificate_sha256: str | None = None,
) -> bytes:
    doc = {
        "v": PAYLOAD_VERSION,
        "alg": alg,
        "digest_alg": digest_alg,
        "signed_length": signed_length,
        "digest": digest,
        "key_fingerprint": key_fp,
        "signed_at": signed_at,
    }
    if certificate_sha256 is not None:  # binds the embedded certificate to the signature
        doc["certificate_sha256"] = certificate_sha256
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _digest(data: bytes, digest_alg: str) -> str:
    return hashlib.new(digest_alg, data).hexdigest()


# --------------------------------------------------------------------------- signing


class _Original:
    """What the canonical update needs from the original file (its last revision)."""

    def __init__(self, original: bytes):
        reader = PdfReader(io.BytesIO(original))
        if reader.is_encrypted:
            raise ValueError("encrypted PDFs are not supported (decrypt the file first)")
        trailer = reader.trailer
        root = trailer.raw_get("/Root")
        self.size = int(trailer["/Size"])
        self.root = f"{root.idnum} {root.generation} R"
        ids = trailer.get("/ID")
        self.ids = [_id_bytes(x) for x in ids] if ids else []
        marker = original.rfind(b"startxref")  # PdfReader above guarantees the marker exists
        self.prev = int(original[marker + len(b"startxref") :].split()[0])
        self.info_entries = _copied_info_entries(trailer.get("/Info"))


_NAME = re.compile(r"^/[A-Za-z0-9_.-]{1,64}$")


def _copied_info_entries(info_ref) -> list[bytes]:
    """Text entries of the previous /Info (title, author, dates...), minus older /PQC_* fields.

    Encoded as UTF-16BE hex strings so any language round-trips; sorted, so the output is
    deterministic and the verifier rebuilds exactly the same bytes.
    """
    if info_ref is None:
        return []
    try:
        info = info_ref.get_object()
        items = sorted(info.items())
    except Exception:  # noqa: BLE001 — an unreadable old /Info is simply not copied
        return []
    out = []
    for key, value in items:
        key = str(key)
        if key.startswith("/PQC_") or not _NAME.match(key):
            continue
        value = value.get_object() if hasattr(value, "get_object") else value
        if isinstance(value, str):
            hexed = (b"\xfe\xff" + value.encode("utf-16-be")).hex().upper()
            out.append(key.encode("ascii") + b" <" + hexed.encode("ascii") + b">")
    return out


def _id_bytes(value) -> bytes:
    raw = getattr(value, "original_bytes", None)
    return bytes(raw if raw is not None else value)


def _literal(text: str) -> bytes:
    """A PDF literal string; our values are printable ASCII without backslashes/parentheses."""
    data = text.encode("ascii")
    if any(c in data for c in b"\\()") or any(b < 0x20 or b > 0x7E for b in data):
        raise ValueError(f"unsupported character in signature field: {text!r}")
    return b"(" + data + b")"


def _canonical_update(original: bytes, info: SignatureInfo) -> bytes:
    """The exact incremental update this tool appends — and the only one ``verify`` accepts.

    Deterministic in (original bytes, signature fields): the verifier rebuilds it byte for byte,
    so nothing after the signed range is unauthenticated except the signature value, which is
    checked cryptographically. It defines only a new document-information dictionary (plus the
    signature stream for the binary encoding) and leaves every original object untouched.
    """
    orig = _Original(original)
    info_num = orig.size
    stream_num = info_num + 1
    entries = orig.info_entries + [
        b"/PQC_Version " + _literal(PAYLOAD_VERSION),
        b"/PQC_Alg " + _literal(info.alg),
        b"/PQC_DigestAlg " + _literal(info.digest_alg),
        b"/PQC_SignedLength " + str(info.signed_length).encode(),
        b"/PQC_SignedAt " + _literal(info.signed_at),
        b"/PQC_KeyFingerprint " + _literal(info.key_fingerprint),
        b"/PQC_PublicKey " + _literal(base64.b64encode(info.public_key).decode("ascii")),
    ]
    if info.certificate is not None:
        entries.append(b"/PQC_Certificate " + _literal(base64.b64encode(info.certificate).decode()))
    if info.encoding == "base64":
        entries.append(b"/PQC_Signature " + _literal(base64.b64encode(info.signature).decode()))
    else:
        entries.append(b"/PQC_SignatureStream " + f"{stream_num} 0 R".encode())

    body = bytearray(b"\n")
    offsets = [len(original) + len(body)]
    body += f"{info_num} 0 obj\n<<\n".encode() + b"\n".join(entries) + b"\n>>\nendobj\n"
    if info.encoding == "binary":
        offsets.append(len(original) + len(body))
        body += f"{stream_num} 0 obj\n<< /Length {len(info.signature)} >>\nstream\n".encode()
        body += info.signature + b"\nendstream\nendobj\n"
    xref_offset = len(original) + len(body)
    body += f"xref\n{info_num} {len(offsets)}\n".encode()
    body += b"".join(f"{off:010d} 00000 n \n".encode() for off in offsets)
    trailer = (
        f"/Size {info_num + len(offsets)} /Root {orig.root} /Info {info_num} 0 R /Prev {orig.prev}"
    )
    if orig.ids:
        trailer += " /ID [" + " ".join(f"<{i.hex()}>" for i in orig.ids) + "]"
    body += f"trailer\n<< {trailer} >>\nstartxref\n{xref_offset}\n%%EOF\n".encode()
    return bytes(body)


def sign_bytes(
    original: bytes,
    signer: UnifiedSigner,
    encoding: str = "base64",
    signed_at: str | None = None,
    certificate: bytes | None = None,
) -> bytes:
    """Return ``original`` followed by the canonical incremental update carrying the signature.

    ``certificate`` (from :func:`pqc_sign.pki.issue_certificate`) is embedded and bound into the
    signed payload, so verifiers that trust the issuing CA trust this signer.
    """
    if encoding not in ENCODINGS:
        raise ValueError(f"encoding must be one of {ENCODINGS}")
    kp = signer.keypair
    if kp is None:
        raise RuntimeError("no secret key loaded")
    spec = signer.spec
    signed_at = signed_at or _now()
    key_fp = fingerprint(kp.algorithm, kp.public_key)
    cert_digest = None
    if certificate is not None:
        cert = load_certificate(certificate)
        if cert.algorithm != spec.name or cert.key_fingerprint != key_fp:
            raise ValueError("the certificate was issued for a different key than the signer's")
        cert_digest = hashlib.sha256(certificate).hexdigest()
    payload = build_payload(
        spec.name,
        spec.digest_alg,
        len(original),
        _digest(original, spec.digest_alg),
        key_fp,
        signed_at,
        cert_digest,
    )
    signature = signer.sign(payload)
    if not signer.verify(payload, signature, kp.public_key):
        raise SelfCheckError(
            "signature self-check failed (faulty signature or mismatched key); refusing to sign"
        )
    info = SignatureInfo(
        alg=spec.name,
        digest_alg=spec.digest_alg,
        signed_length=len(original),
        signed_at=signed_at,
        key_fingerprint=key_fp,
        public_key=kp.public_key,
        signature=signature,
        encoding=encoding,
        certificate=certificate,
    )
    return original + _canonical_update(original, info)


def sign_pdf(
    src: Path,
    dst: Path,
    signer: UnifiedSigner,
    encoding: str = "base64",
    signed_at: str | None = None,
    certificate: bytes | None = None,
) -> SignResult:
    original = Path(src).read_bytes()
    signed = sign_bytes(
        original, signer, encoding=encoding, signed_at=signed_at, certificate=certificate
    )
    Path(dst).parent.mkdir(parents=True, exist_ok=True)
    Path(dst).write_bytes(signed)
    info = _read_info(signed)
    if info is None:
        raise RuntimeError("internal error: the signature was not found after signing")
    encoded = len(base64.b64encode(info.signature)) if encoding == "base64" else len(info.signature)
    return SignResult(
        output=Path(dst),
        original_bytes=len(original),
        signed_bytes=len(signed),
        signature_bytes=len(info.signature),
        encoded_signature_bytes=encoded,
        public_key_bytes=len(info.public_key),
    )


# --------------------------------------------------------------------------- reading


def _read_info(data: bytes) -> SignatureInfo | None:
    """Parse the signature fields from the latest ``/Info``; ``None`` if unsigned.

    Raises ``_Malformed`` if fields exist but are unusable, and any pypdf error if the data
    is not a readable PDF.
    """
    reader = PdfReader(io.BytesIO(data))
    info_ref = reader.trailer.get("/Info")
    if info_ref is None:
        return None
    info = info_ref.get_object()
    has_b64 = "/PQC_Signature" in info
    has_stream = "/PQC_SignatureStream" in info
    if not (has_b64 or has_stream):
        return None
    try:
        if has_b64:
            signature = base64.b64decode(str(info["/PQC_Signature"]), validate=True)
            encoding = "base64"
        else:
            signature = info["/PQC_SignatureStream"].get_object().get_data()
            encoding = "binary"
        return SignatureInfo(
            alg=str(info["/PQC_Alg"]),
            digest_alg=str(info["/PQC_DigestAlg"]),
            signed_length=int(info["/PQC_SignedLength"]),
            signed_at=str(info["/PQC_SignedAt"]),
            key_fingerprint=str(info["/PQC_KeyFingerprint"]),
            public_key=base64.b64decode(str(info["/PQC_PublicKey"]), validate=True),
            signature=signature,
            encoding=encoding,
            certificate=(
                base64.b64decode(str(info["/PQC_Certificate"]), validate=True)
                if "/PQC_Certificate" in info
                else None
            ),
        )
    except (KeyError, ValueError, TypeError, AttributeError, binascii.Error) as e:
        raise _Malformed(f"malformed signature fields: {e}") from e


def inspect_pdf(path: Path) -> SignatureInfo | None:
    return _read_info(Path(path).read_bytes())


# --------------------------------------------------------------------------- verifying


def _modified_after(data: bytes, info: SignatureInfo) -> bool:
    """True unless everything after the signed range is exactly our canonical update."""
    try:
        expected = _canonical_update(data[: info.signed_length], info)
    except Exception:  # noqa: BLE001 — an unparseable signed revision cannot match
        return True
    return data[info.signed_length :] != expected


def _trust(
    info: SignatureInfo, trusted: list[tuple[str, bytes]], cas: list[tuple[str, bytes]]
) -> tuple[bool, str | None, str]:
    """(trusted?, certified subject name, explanation)."""
    if info.key_fingerprint in {fingerprint(alg, pk) for alg, pk in trusted}:
        return True, None, "signer's key is pinned as trusted"
    if info.certificate is None:
        return (
            False,
            None,
            "signature is mathematically valid, but the signer's key is neither pinned nor "
            "certified by a trusted CA",
        )
    try:
        cert = load_certificate(info.certificate)
    except ValueError as e:
        return False, None, f"the embedded certificate is unusable: {e}"
    if cert.key_fingerprint != info.key_fingerprint or cert.algorithm != info.alg:
        return False, None, "the embedded certificate belongs to a different key"
    ok, reason = verify_certificate(cert, cas, at=info.signed_at)
    if not ok:
        return False, None, f"signature is mathematically valid, but {reason}"
    return True, cert.subject, f"signer '{cert.subject}' {reason}"


def verify_bytes(
    data: bytes,
    trusted: Iterable[tuple[str, bytes]],
    cas: Iterable[tuple[str, bytes]] = (),
) -> VerifyResult:
    """Verify a signed PDF against pinned keys and/or trusted CA keys."""
    trusted, cas = list(trusted), list(cas)
    try:
        info = _read_info(data)
    except _Malformed as e:
        checks = {**_UNKNOWN_CHECKS, "content_intact": False}
        return VerifyResult(Status.INVALID_SIGNATURE, None, str(e), checks)
    except Exception as e:  # noqa: BLE001 — any parse failure means "not a usable PDF"
        return VerifyResult(Status.NOT_SIGNED, None, f"not a readable PDF: {e}")
    if info is None:
        return VerifyResult(Status.NOT_SIGNED, None, "no PQC signature found in the PDF")

    def invalid(detail: str) -> VerifyResult:
        checks = {**_UNKNOWN_CHECKS, "content_intact": False}
        return VerifyResult(Status.INVALID_SIGNATURE, info, detail, checks)

    try:
        spec = get_algorithm(info.alg)
    except KeyError:
        return invalid(f"unknown algorithm {info.alg!r}")
    if info.digest_alg != spec.digest_alg:
        return invalid(f"digest {info.digest_alg} does not match {spec.name} ({spec.digest_alg})")
    if not 0 < info.signed_length <= len(data):
        return invalid("signed length exceeds the file size")
    if fingerprint(info.alg, info.public_key) != info.key_fingerprint:
        return invalid("embedded key does not match its fingerprint")

    payload = build_payload(
        info.alg,
        info.digest_alg,
        info.signed_length,
        _digest(data[: info.signed_length], info.digest_alg),
        info.key_fingerprint,
        info.signed_at,
        hashlib.sha256(info.certificate).hexdigest() if info.certificate is not None else None,
    )
    with UnifiedSigner(info.alg) as verifier:
        content_ok = verifier.verify(payload, info.signature, info.public_key)
    no_extra = not _modified_after(data, info)
    trusted_ok, subject, trust_detail = _trust(info, trusted, cas)
    checks = {"content_intact": content_ok, "no_extra_data": no_extra, "signer_trusted": trusted_ok}
    name = subject if trusted_ok else None

    if not content_ok:
        return VerifyResult(
            Status.INVALID_SIGNATURE, info, "signature does not match the document content", checks
        )
    if not no_extra:
        return VerifyResult(
            Status.MODIFIED_AFTER_SIGNING,
            info,
            "the file was changed after signing (extra or altered data after the signed bytes)",
            checks,
            name,
        )
    if not trusted_ok:
        return VerifyResult(Status.UNTRUSTED_SIGNER, info, trust_detail, checks)
    return VerifyResult(Status.VALID, info, f"signature valid; {trust_detail}", checks, name)


def verify_pdf(
    path: Path, trusted: Iterable[tuple[str, bytes]], cas: Iterable[tuple[str, bytes]] = ()
) -> VerifyResult:
    return verify_bytes(Path(path).read_bytes(), trusted, cas)


def load_trusted_keys(
    paths: Iterable[Path] = (), store: Path | None = None
) -> list[tuple[str, bytes]]:
    """Load trusted public keys from explicit ``*.pub.json`` files and/or a directory."""
    files = [Path(p) for p in paths]
    if store is not None:
        files += sorted(Path(store).glob("*.pub.json"))
    return [load_public_key(p) for p in files]


# --------------------------------------------------------------------------- demo attacks


def _signed_range(data: bytes) -> bytes:
    """The bytes covered by the signature, or the whole file if it is unsigned/unreadable."""
    try:
        info = _read_info(data)
    except Exception:  # noqa: BLE001 — malformed or unparseable: treat the whole file as content
        info = None
    return data[: info.signed_length] if info else data


def _check_replacement(content: bytes, find: str, replace: str) -> int:
    if len(find) != len(replace):
        raise ValueError("find and replace must have the same length to keep the PDF valid")
    offset = content.find(find.encode())
    if offset < 0:
        raise ValueError(f"text {find!r} not found in the signed content")
    return offset


def tamper_pdf(src: Path, dst: Path, find: str = "1,000,000", replace: str = "9,000,000") -> int:
    """Replace ``find`` with ``replace`` inside the signed range; return the byte offset.

    The replacement has the same length, so xref offsets stay valid and the file still opens.
    """
    data = Path(src).read_bytes()
    offset = _check_replacement(_signed_range(data), find, replace)
    Path(dst).write_bytes(data[:offset] + replace.encode() + data[offset + len(find) :])
    return offset


def attack_resign(
    src: Path,
    dst: Path,
    find: str = "1,000,000",
    replace: str = "9,000,000",
    algorithm: str | None = None,
) -> KeyPair:
    """Simulate an attacker: alter the signed content, then re-sign it with a fresh key.

    Returns the attacker's key pair. The forged file verifies as mathematically valid with
    the embedded key, which is why verification must rely on a trusted key.
    """
    data = Path(src).read_bytes()
    try:
        info = _read_info(data)
    except _Malformed:
        info = None
    content = data[: info.signed_length] if info else data
    offset = _check_replacement(content, find, replace)
    forged = content[:offset] + replace.encode() + content[offset + len(find) :]
    with UnifiedSigner(algorithm or (info.alg if info else "ML-DSA-65")) as attacker:
        kp = attacker.generate_keypair()
        Path(dst).write_bytes(sign_bytes(forged, attacker))
    return kp


def flip_byte_pdf(src: Path, dst: Path, offset: int | None = None) -> int:
    """Flip one bit of one byte inside the signed range; return the offset.

    By default the byte is taken from the middle of the first non-empty stream in the signed
    range, so the PDF structure (and therefore its parsing) is unaffected — only the signed
    content changes. Used for uploaded PDFs that do not contain the demo amount.
    """
    data = bytearray(Path(src).read_bytes())
    signed_range = _signed_range(bytes(data))
    if offset is None:
        offset = len(signed_range) // 2
        # the "stream" keyword that opens a stream (never the tail of "endstream")
        for match in re.finditer(rb"(?<!end)stream\r?\n", signed_range):
            body = match.end()
            end = signed_range.find(b"endstream", body)
            if end > body + 1:
                offset = (body + end - 1) // 2
                break
    if not 0 <= offset < len(signed_range):
        raise ValueError(f"offset {offset} is outside the signed range (0..{len(signed_range)})")
    data[offset] ^= 0x01
    Path(dst).write_bytes(bytes(data))
    return offset


def shadow_update_bytes(
    signed: bytes, find: str = "1,000,000", replace: str = "9,000,000"
) -> bytes:
    """Append a real incremental update that rewrites the page text (the "shadow" attack).

    The signature fields and the signed bytes stay untouched, so a plain reader shows
    ``replace`` while verification reports ``MODIFIED_AFTER_SIGNING``: only the byte-exact
    comparison of everything after the signed range exposes the extra revision.
    """
    try:
        info = _read_info(signed)
    except Exception:  # noqa: BLE001 — unreadable input is simply "not signed"
        info = None
    if info is None:
        raise ValueError("the PDF is not signed")
    try:
        writer = PdfWriter(io.BytesIO(signed), incremental=True)
        changed = False
        for page in writer.pages:
            contents = page.get_contents()
            data = contents.get_data() if contents is not None else b""
            if find.encode() in data:
                stream = DecodedStreamObject()
                stream.set_data(data.replace(find.encode(), replace.encode()))
                page[NameObject("/Contents")] = writer._add_object(stream)  # noqa: SLF001
                changed = True
        out = io.BytesIO()
        writer.write(out)
    except Exception as e:  # noqa: BLE001 — pypdf raises many types on malformed structure
        raise ValueError(f"cannot rewrite this document: {e}") from e
    if not changed:
        raise ValueError(f"text {find!r} not found in the page content")
    return out.getvalue()


def shadow_supported(data: bytes, find: str) -> bool:
    """Whether ``find`` occurs in the decoded content of some page (cheap, never raises).

    This is the precondition of :func:`shadow_update_bytes`; unreadable documents are
    simply "not supported".
    """
    try:
        for page in PdfReader(io.BytesIO(data)).pages:
            contents = page.get_contents()
            if contents is not None and find.encode() in contents.get_data():
                return True
    except Exception:  # noqa: BLE001 — any parse failure means the scene is unavailable
        pass
    return False


class FaultySigner:
    """Demo double for a fault during signing: one bit of the finished signature is flipped.

    Models the fault attacks on SLH-DSA signing (e.g. Rowhammer, 2025): a faulty signature can
    leak forgeable material, so a signer must verify what it produced before releasing it.
    ``sign_bytes`` does exactly that and refuses to return a PDF. This is a demonstration
    double: it exposes only the attributes ``sign_bytes`` uses (``keypair``, ``spec``,
    ``sign``, ``verify``), not the full ``UnifiedSigner`` interface.
    """

    def __init__(self, signer: UnifiedSigner, layer_offset: int):
        self._signer = signer
        self.layer_offset = layer_offset
        self.keypair = signer.keypair
        self.spec = signer.spec
        self.verify = signer.verify

    def sign(self, message: bytes) -> bytes:
        sig = bytearray(self._signer.sign(message))
        if not 0 <= self.layer_offset < len(sig):
            raise ValueError(
                f"layer_offset {self.layer_offset} is outside the signature (0..{len(sig)})"
            )
        sig[self.layer_offset] ^= 0x01
        return bytes(sig)
