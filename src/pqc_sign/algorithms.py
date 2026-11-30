"""Registry of every algorithm used by the project.

``name`` is the display name used everywhere (CLI, CSV ``algorithm`` column, figures).
The tuple order is the display order for tables and charts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Family = Literal["classical", "ml-dsa", "slh-dsa", "hybrid"]
DigestAlg = Literal["sha256", "sha384", "sha512"]


# Colour-blind-checked palette in fixed order: the single source for figures and the dashboard.
FAMILY_COLORS: dict[str, str] = {
    "classical": "#2a78d6",
    "ml-dsa": "#eb6834",
    "slh-dsa": "#1baf7a",
    "hybrid": "#eda100",
}


@dataclass(frozen=True)
class AlgorithmSpec:
    name: str
    family: Family
    backend_id: str
    nist_level: int | None
    digest_alg: DigestAlg
    core: bool = True
    # True when the signature length varies (DER ECDSA part), so the registry size is an upper bound
    signature_size_is_upper_bound: bool = False

    @property
    def kind(self) -> Literal["classical", "liboqs", "hybrid", "composite"]:
        if self.backend_id.startswith("composite:"):
            return "composite"
        if self.family == "classical":
            return "classical"
        if self.family == "hybrid":
            return "hybrid"
        if self.family in ("ml-dsa", "slh-dsa"):
            return "liboqs"
        raise ValueError(f"unknown algorithm family {self.family!r}")

    @property
    def is_liboqs(self) -> bool:
        return self.kind == "liboqs"


A = AlgorithmSpec
ALGORITHMS: tuple[AlgorithmSpec, ...] = (
    A("RSA-2048", "classical", "rsa-2048-pss-sha256", None, "sha256"),
    A("RSA-3072", "classical", "rsa-3072-pss-sha256", None, "sha256"),
    A(
        "ECDSA-P256",
        "classical",
        "ecdsa-p256-sha256",
        None,
        "sha256",
        signature_size_is_upper_bound=True,
    ),
    A(
        "ECDSA-P384",
        "classical",
        "ecdsa-p384-sha384",
        None,
        "sha384",
        signature_size_is_upper_bound=True,
    ),
    A("ML-DSA-44", "ml-dsa", "ML-DSA-44", 2, "sha256"),
    A("ML-DSA-65", "ml-dsa", "ML-DSA-65", 3, "sha384"),
    A("ML-DSA-87", "ml-dsa", "ML-DSA-87", 5, "sha512"),
    A("SLH-DSA-SHA2-128s", "slh-dsa", "SLH_DSA_PURE_SHA2_128S", 1, "sha256"),
    A("SLH-DSA-SHA2-128f", "slh-dsa", "SLH_DSA_PURE_SHA2_128F", 1, "sha256"),
    A("SLH-DSA-SHAKE-128s", "slh-dsa", "SLH_DSA_PURE_SHAKE_128S", 1, "sha256"),
    A("SLH-DSA-SHAKE-128f", "slh-dsa", "SLH_DSA_PURE_SHAKE_128F", 1, "sha256"),
    A("SLH-DSA-SHA2-192f", "slh-dsa", "SLH_DSA_PURE_SHA2_192F", 3, "sha384"),
    A("SLH-DSA-SHA2-256s", "slh-dsa", "SLH_DSA_PURE_SHA2_256S", 5, "sha512"),
    A("SLH-DSA-SHA2-256f", "slh-dsa", "SLH_DSA_PURE_SHA2_256F", 5, "sha512"),
    A(
        "HashSLH-DSA-SHA2-128f",
        "slh-dsa",
        "SLH_DSA_SHA2_256_PREHASH_SHA2_128F",
        1,
        "sha256",
        core=False,
    ),
    A(
        "Hybrid-ECDSA-P256+ML-DSA-44",
        "hybrid",
        "ecdsa-p256-sha256+ML-DSA-44",
        2,
        "sha256",
        signature_size_is_upper_bound=True,
    ),
    A(
        "Composite-ML-DSA-65-ECDSA-P256",
        "hybrid",
        "composite:ML-DSA-65+ecdsa-p256-sha256",
        3,
        "sha384",
        signature_size_is_upper_bound=True,
    ),
)
del A

_BY_NAME = {a.name: a for a in ALGORITHMS}


def get_algorithm(name: str) -> AlgorithmSpec:
    try:
        return _BY_NAME[name]
    except KeyError:
        raise KeyError(f"unknown algorithm {name!r}; valid: {', '.join(_BY_NAME)}") from None


def core_algorithms() -> tuple[AlgorithmSpec, ...]:
    return tuple(a for a in ALGORITHMS if a.core)


def liboqs_ids() -> set[str]:
    ids = {a.backend_id for a in ALGORITHMS if a.is_liboqs}
    for a in ALGORITHMS:
        if a.kind == "hybrid":
            ids.add(a.backend_id.split("+")[1])
        elif a.kind == "composite":
            ids.add(a.backend_id.removeprefix("composite:").split("+")[0])
    return ids
