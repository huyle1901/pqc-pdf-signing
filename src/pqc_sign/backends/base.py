"""Backend protocol and the length-prefixed packing shared by composite key/signature formats.

Every backend separates *structural validation* from *cryptographic verification*:
``well_formed`` is the single place that decides whether a signature/public key pair has an
acceptable shape (exact lengths for post-quantum schemes), and ``verify_unchecked`` must only
ever be called after it returned ``True``.  ``UnifiedSigner.verify`` is the one caller that
enforces this order and maps library exceptions to ``False``.
"""

from __future__ import annotations

import struct
from typing import Protocol


def pack_parts(*parts: bytes) -> bytes:
    """Concatenate parts, each prefixed with its u32 big-endian length."""
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def packed_length(*part_lengths: int) -> int:
    """Length of ``pack_parts`` over parts of the given lengths."""
    return sum(4 + n for n in part_lengths)


def unpack_parts(data: bytes, count: int) -> tuple[bytes, ...]:
    """Inverse of :func:`pack_parts`; raises ``ValueError`` on any malformation."""
    parts, offset = [], 0
    for _ in range(count):
        if offset + 4 > len(data):
            raise ValueError("truncated length prefix")
        (length,) = struct.unpack_from(">I", data, offset)
        offset += 4
        if offset + length > len(data):
            raise ValueError("truncated part")
        parts.append(data[offset : offset + length])
        offset += length
    if offset != len(data):
        raise ValueError("trailing bytes")
    return tuple(parts)


class Backend(Protocol):
    def generate_native(self) -> None: ...

    def generate(self) -> tuple[bytes, bytes]: ...

    def load(self, public_key: bytes, secret_key: bytes) -> None: ...

    def sign(self, message: bytes) -> bytes: ...

    def well_formed(self, signature: bytes, public_key: bytes) -> bool:
        """Structural check only (lengths, framing); never touches crypto.

        Returns ``False`` for a wrong shape; a composite backend may instead let ``ValueError``
        from unparseable framing propagate. ``UnifiedSigner.verify`` is the only place that maps
        such exceptions to ``False``. Classical backends ignore ``public_key`` here (DER parsing
        happens in ``verify_unchecked``).
        """
        ...

    def verify_unchecked(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        """Cryptographic verification; callers must have checked ``well_formed`` first."""
        ...

    def close(self) -> None: ...

    def nominal_sizes(self) -> tuple[int, int, int] | None:
        """(public key, secret key, signature) sizes in bytes if fixed, else ``None``."""
        ...
