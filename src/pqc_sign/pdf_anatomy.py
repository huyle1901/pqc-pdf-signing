"""Byte-level anatomy of a signed PDF, for the demo's file-structure view.

The layout comes from the same helpers the signer and verifier use (``_read_info`` and
``_canonical_update``), so what is shown is exactly what verification compares.
"""

from __future__ import annotations

from pqc_sign.pdf_signer import _canonical_update, _read_info


def _seg(kind: str, start: int, end: int, label: str) -> dict:
    return {"kind": kind, "start": start, "end": end, "label": label}


def segments(data: bytes) -> list[dict]:
    """Contiguous segments covering ``data``: original, update, signature, appended."""
    if not data:
        return []
    whole = [_seg("original", 0, len(data), f"Original file ({len(data):,} B)")]
    try:
        info = _read_info(data)
        if info is None:
            return whole
        length = info.signed_length
        update = _canonical_update(data[:length], info)
    except Exception:  # noqa: BLE001 — unsigned/unparseable files are shown as a single block
        return whole

    out = [_seg("original", 0, length, f"Signed range, bytes 0–{length - 1:,} ({length:,} B)")]
    end = length + len(update)
    if data[length:end] != update:  # not our canonical update: everything after is unexplained
        return out + [_seg("appended", length, len(data), _garbled(len(data) - length))]

    if info.encoding == "base64":
        marker = b"/PQC_Signature ("
        sig_start = update.index(marker) + len(marker)
        sig_end = sig_start + (len(info.signature) + 2) // 3 * 4
    else:
        marker = b"stream\n" + info.signature
        sig_start = update.index(marker) + len(b"stream\n")
        sig_end = sig_start + len(info.signature)
    sig_start += length
    sig_end += length
    out += [
        _seg("update", length, sig_start, f"Signature update, fields ({sig_start - length:,} B)"),
        _seg(
            "signature",
            sig_start,
            sig_end,
            f"Signature value, {info.alg} ({sig_end - sig_start:,} B)",
        ),
        _seg("update", sig_end, end, f"Signature update, trailer ({end - sig_end:,} B)"),
    ]
    if end < len(data):
        out.append(_seg("appended", end, len(data), _appended(len(data) - end)))
    return out


def _appended(size: int) -> str:
    return f"Appended after the signature update ({size:,} B)"


def _garbled(size: int) -> str:
    return f"Bytes after the signed content that are not the canonical update ({size:,} B)"
