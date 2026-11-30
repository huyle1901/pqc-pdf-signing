"""Trim the NIST ACVP-Server sigVer files into small gzip JSON fixtures for the tests.

Usage: python scripts/extract_acvp_vectors.py MLDSA_SIGVER SLHDSA_SIGVER [out_dir]

Each input is a path or an https URL of an ``internalProjection.json`` from
https://github.com/usnistgov/ACVP-Server (gen-val/json-files/ML-DSA-sigVer-FIPS204 and
SLH-DSA-sigVer-FIPS205). The files are untrusted data and are only parsed as JSON.

Selection rule (kept small on purpose; only fields the tests need, no secret keys):
  * ML-DSA: every test of the external/pure groups of ML-DSA-44/65/87.
  * SLH-DSA: external/pure groups of the registry's seven sets: all valid tests plus one test
    per distinct invalid ``reason`` (too small, too large, each modified-signature kind,
    modified message).
  * HashSLH-DSA-SHA2-128f: external/preHash groups of SLH-DSA-SHA2-128f whose ``hashAlg`` is
    SHA2-256 (the pre-hash the registry entry uses), selected like the pure sets.
"""

from __future__ import annotations

import gzip
import json
import sys
import urllib.request
from pathlib import Path

RETRIEVED = "2026-11-29"
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
# Latest ACVP-Server commits touching each file as of RETRIEVED (pinned, not ``master``).
MLDSA_COMMIT = "a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324"
SLHDSA_COMMIT = "112690e8484dba7077709a05b1f3af58ddefdd5d"
MLDSA_URL = f"{BASE}{MLDSA_COMMIT}/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json"
SLHDSA_URL = (
    f"{BASE}{SLHDSA_COMMIT}/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json"
)
DEFAULT_OUT = Path(__file__).resolve().parents[1] / "tests/vectors"

MLDSA_SETS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SLHDSA_SETS = (
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
)
HASH_SLH = ("HashSLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", "SHA2-256")  # name, ACVP set, hashAlg
KEPT = ("tcId", "testPassed", "reason", "hashAlg", "pk", "message", "context", "signature")


def load(source: str) -> dict:
    if source.startswith("https://"):
        with urllib.request.urlopen(source, timeout=60) as resp:  # noqa: S310
            return json.loads(resp.read())
    return json.loads(Path(source).read_bytes())


def _vector(name: str, test: dict) -> dict:
    return {"algorithm": name} | {k: test[k] for k in KEPT}


def _groups(doc: dict, acvp_set: str, prehash: str):
    for g in doc["testGroups"]:
        if (
            g["parameterSet"] == acvp_set
            and g["signatureInterface"] == "external"
            and g["preHash"] == prehash
        ):
            yield g


def _valid_plus_one_per_reason(tests: list[dict]) -> list[dict]:
    chosen, seen = [], set()
    for t in tests:
        if t["testPassed"]:
            chosen.append(t)
        elif t["reason"] not in seen:
            seen.add(t["reason"])
            chosen.append(t)
    return chosen


def mldsa_vectors(doc: dict) -> list[dict]:
    return [
        _vector(name, t)
        for name in MLDSA_SETS
        for g in _groups(doc, name, "pure")
        for t in g["tests"]
    ]


def slhdsa_vectors(doc: dict) -> list[dict]:
    out = []
    for name in SLHDSA_SETS:
        tests = [t for g in _groups(doc, name, "pure") for t in g["tests"]]
        out += [_vector(name, t) for t in _valid_plus_one_per_reason(tests)]
    name, acvp_set, hash_alg = HASH_SLH
    tests = [
        t for g in _groups(doc, acvp_set, "preHash") for t in g["tests"] if t["hashAlg"] == hash_alg
    ]
    return out + [_vector(name, t) for t in _valid_plus_one_per_reason(tests)]


def write(path: Path, source_url: str, commit: str, rule: str, vectors: list[dict]) -> None:
    header = {
        "source": source_url,
        "commit": commit,
        "retrieved": RETRIEVED,
        "selection": rule,
    }
    payload = json.dumps({"header": header, "vectors": vectors}, separators=(",", ":"))
    with gzip.GzipFile(path, "wb", mtime=0) as f:  # mtime=0: reproducible bytes
        f.write(payload.encode())
    print(f"{path}: {len(vectors)} vectors, {path.stat().st_size} bytes")


def main(argv: list[str]) -> None:
    if len(argv) not in (3, 4):
        raise SystemExit(__doc__)
    out = Path(argv[3]) if len(argv) == 4 else DEFAULT_OUT
    out.mkdir(parents=True, exist_ok=True)
    write(
        out / "acvp_mldsa_sigver.json.gz",
        MLDSA_URL,
        MLDSA_COMMIT,
        "external/pure groups of ML-DSA-44/65/87, all tests",
        mldsa_vectors(load(argv[1])),
    )
    write(
        out / "acvp_slhdsa_sigver.json.gz",
        SLHDSA_URL,
        SLHDSA_COMMIT,
        "external/pure groups of the registry SLH-DSA sets: all valid tests plus one test per "
        "invalid reason; HashSLH-DSA-SHA2-128f from external/preHash SLH-DSA-SHA2-128f with "
        "hashAlg SHA2-256, selected the same way",
        slhdsa_vectors(load(argv[2])),
    )


if __name__ == "__main__":
    main(sys.argv)
