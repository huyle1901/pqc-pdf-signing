"""Signature backends: one class per algorithm family behind the ``Backend`` protocol."""

from __future__ import annotations

from pqc_sign.algorithms import AlgorithmSpec
from pqc_sign.backends.base import Backend, pack_parts, unpack_parts
from pqc_sign.backends.classical import ClassicalBackend
from pqc_sign.backends.composite import CompositeBackend
from pqc_sign.backends.hybrid import HYBRID_LABEL, HYBRID_NAME, HybridBackend
from pqc_sign.backends.oqs import OqsBackend

__all__ = [
    "HYBRID_LABEL",
    "HYBRID_NAME",
    "Backend",
    "create",
    "pack_parts",
    "unpack_parts",
]


def create(spec: AlgorithmSpec) -> Backend:
    """Instantiate the backend for ``spec`` (selected by ``spec.kind``)."""
    if spec.kind == "classical":
        return ClassicalBackend(spec)
    if spec.kind == "liboqs":
        return OqsBackend(spec)
    if spec.kind == "hybrid":
        return HybridBackend(spec)
    if spec.kind == "composite":
        return CompositeBackend(spec)
    raise ValueError(f"no backend for {spec.kind} algorithm {spec.name}")
