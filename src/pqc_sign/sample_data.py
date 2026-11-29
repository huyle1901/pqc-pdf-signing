"""Generate FAKE sample CSVs with the exact real schemas.

Purpose: let the evaluation team (TV3) build charts and report tables before the real
benchmark runs. Every row carries ``run_id = SAMPLE-FAKE``. Sizes of PQC objects are the
real FIPS values; timings are plausible orders of magnitude plus noise — NOT measurements.
"""

from __future__ import annotations

import math
import random
import statistics
from pathlib import Path

from pqc_sign.algorithms import AlgorithmSpec, core_algorithms, get_algorithm
from pqc_sign.csv_schema import SAMPLE_RUN_ID, write_csv

# (pk, sk, sig) bytes. PQC values are the real FIPS 204/205 sizes; classical/hybrid are
# typical DER sizes (SubjectPublicKeyInfo / PKCS#8 / DER signature).
_SIZES: dict[str, tuple[int, int, int]] = {
    "RSA-2048": (294, 1217, 256),
    "RSA-3072": (422, 1793, 384),
    "ECDSA-P256": (91, 138, 71),
    "ECDSA-P384": (120, 185, 103),
    "ML-DSA-44": (1312, 2560, 2420),
    "ML-DSA-65": (1952, 4032, 3309),
    "ML-DSA-87": (2592, 4896, 4627),
    "SLH-DSA-SHA2-128s": (32, 64, 7856),
    "SLH-DSA-SHA2-128f": (32, 64, 17088),
    "SLH-DSA-SHAKE-128s": (32, 64, 7856),
    "SLH-DSA-SHAKE-128f": (32, 64, 17088),
    "SLH-DSA-SHA2-192f": (48, 96, 35664),
    "SLH-DSA-SHA2-256s": (64, 128, 29792),
    "SLH-DSA-SHA2-256f": (64, 128, 49856),
    "HashSLH-DSA-SHA2-128f": (32, 64, 17088),
    "Hybrid-ECDSA-P256+ML-DSA-44": (1411, 2706, 2499),
    "Composite-ML-DSA-65-ECDSA-P256": (2017, 4178, 3380),
}

# (keygen, sign, verify) typical ms — fake orders of magnitude only.
_TIMES: dict[str, tuple[float, float, float]] = {
    "RSA-2048": (30.0, 0.6, 0.02),
    "RSA-3072": (150.0, 1.8, 0.04),
    "ECDSA-P256": (0.02, 0.02, 0.06),
    "ECDSA-P384": (0.3, 0.4, 0.5),
    "ML-DSA-44": (0.03, 0.08, 0.03),
    "ML-DSA-65": (0.05, 0.13, 0.05),
    "ML-DSA-87": (0.07, 0.16, 0.08),
    "SLH-DSA-SHA2-128s": (10.0, 80.0, 0.08),
    "SLH-DSA-SHA2-128f": (0.15, 3.5, 0.2),
    "SLH-DSA-SHAKE-128s": (15.0, 120.0, 0.12),
    "SLH-DSA-SHAKE-128f": (0.25, 5.0, 0.3),
    "SLH-DSA-SHA2-192f": (0.25, 6.0, 0.3),
    "SLH-DSA-SHA2-256s": (15.0, 150.0, 0.15),
    "SLH-DSA-SHA2-256f": (0.6, 13.0, 0.35),
    "Hybrid-ECDSA-P256+ML-DSA-44": (0.05, 0.1, 0.09),
    "Composite-ML-DSA-65-ECDSA-P256": (0.08, 0.16, 0.11),
}

_OPS = ("keygen", "sign", "verify")
_FILES = {"100KB": 100 * 1024, "5MB": 5 * 1024 * 1024, "50MB": 50 * 1024 * 1024}
_EXP2_CELLS = (
    ("ML-DSA-65", "pure"),
    ("ML-DSA-65", "app-prehash"),
    ("SLH-DSA-SHA2-128f", "pure"),
    ("SLH-DSA-SHA2-128f", "app-prehash"),
    ("HashSLH-DSA-SHA2-128f", "hash-slh-dsa"),
)
_MLDSA_EXPECTED_REPS = {"ML-DSA-44": 4.25, "ML-DSA-65": 5.1, "ML-DSA-87": 3.85}


def _r(x: float) -> float:
    return round(x, 6)


def _noisy(rng: random.Random, base: float) -> float:
    return _r(base * rng.lognormvariate(0, 0.08))


def _common(a: AlgorithmSpec) -> dict:
    return {"run_id": SAMPLE_RUN_ID, "algorithm": a.name}


def _exp1(rng: random.Random, n: int = 20) -> tuple[list[dict], list[dict]]:
    raw, summary = [], []
    for a in core_algorithms():
        pk, sk, sig = _SIZES[a.name]
        for op, base in zip(_OPS, _TIMES[a.name], strict=True):
            times, sigs = [], []
            for i in range(n):
                t = _noisy(rng, base)
                s = sig + rng.choice((-1, 0, 1)) if a.name.startswith("ECDSA") else sig
                times.append(t)
                sigs.append(s)
                raw.append(
                    {
                        **_common(a),
                        "family": a.family,
                        "nist_level": a.nist_level,
                        "operation": op,
                        "iteration": i,
                        "time_ms": t,
                        "sig_bytes": s if op == "sign" else None,
                    }
                )
            q = statistics.quantiles(times, n=20)
            summary.append(
                {
                    **_common(a),
                    "family": a.family,
                    "nist_level": a.nist_level,
                    "operation": op,
                    "n": n,
                    "mean_ms": _r(statistics.fmean(times)),
                    "median_ms": _r(statistics.median(times)),
                    "stdev_ms": _r(statistics.stdev(times)),
                    "p5_ms": _r(q[0]),
                    "p95_ms": _r(q[-1]),
                    "min_ms": min(times),
                    "max_ms": max(times),
                    "pk_bytes": pk,
                    "sk_bytes": sk,
                    "sig_bytes": sig if op == "sign" else None,
                    "sig_bytes_min": min(sigs) if op == "sign" else None,
                    "sig_bytes_max": max(sigs) if op == "sign" else None,
                }
            )
    return raw, summary


def _exp1_distribution(rng: random.Random, n: int = 50) -> list[dict]:
    rows = []
    for name, reps in _MLDSA_EXPECTED_REPS.items():
        per_iter = _TIMES[name][1] / reps
        p = 1 / reps
        for i in range(n):
            # geometric number of rejection-loop iterations (fake shape demo)
            k = 1 + int(math.log(1 - rng.random()) / math.log(1 - p))
            rows.append(
                {
                    "run_id": SAMPLE_RUN_ID,
                    "algorithm": name,
                    "sample": i,
                    "sign_time_ms": _noisy(rng, per_iter * k),
                }
            )
    return rows


def _exp1_rejections(rng: random.Random, n: int = 100) -> list[dict]:
    rows = []
    for name, reps in _MLDSA_EXPECTED_REPS.items():
        p = 1 / reps
        for i in range(n):
            k = 1 + int(math.log(1 - rng.random()) / math.log(1 - p))
            rows.append(
                {
                    "run_id": SAMPLE_RUN_ID,
                    "algorithm": name,
                    "sample": i,
                    "iterations": k,
                    "expected_iterations": reps,
                }
            )
    return rows


def _exp2(rng: random.Random, iterations: int = 3) -> tuple[list[dict], list[dict]]:
    timing, memory = [], []
    for label, size in _FILES.items():
        mb = size / (1024 * 1024)
        for name, mode in _EXP2_CELLS:
            a = get_algorithm(name)
            base_sign, base_verify = _TIMES.get(name, _TIMES["SLH-DSA-SHA2-128f"])[1:]
            for op, base in (("sign", base_sign), ("verify", base_verify)):
                for i in range(iterations):
                    t_read = _noisy(rng, 0.3 * mb)
                    if mode == "app-prehash":
                        t_hash, t_crypto = _noisy(rng, 0.5 * mb), _noisy(rng, base)
                    elif mode == "pure":
                        t_hash, t_crypto = 0.0, _noisy(rng, base + 2.2 * mb)
                    else:  # hash-slh-dsa: hashing happens inside the library
                        t_hash, t_crypto = 0.0, _noisy(rng, base + 0.5 * mb)
                    timing.append(
                        {
                            **_common(a),
                            "mode": mode,
                            "operation": op,
                            "file_label": label,
                            "file_bytes": size,
                            "iteration": i,
                            "t_read_ms": t_read,
                            "t_hash_ms": t_hash,
                            "t_crypto_ms": t_crypto,
                            "t_total_ms": _r(t_hash + t_crypto),
                        }
                    )
        for name, mode in (*_EXP2_CELLS, ("ML-DSA-65", "app-prehash-stream")):
            a = get_algorithm(name)
            baseline = 60_000_000 + rng.randrange(1_000_000)
            held = 1024 * 1024 if mode == "app-prehash-stream" else size
            copies = 2 if mode == "pure" else 1
            delta = held * copies + rng.randrange(500_000)
            memory.append(
                {
                    **_common(a),
                    "mode": mode,
                    "file_label": label,
                    "file_bytes": size,
                    "baseline_rss_bytes": baseline,
                    "peak_rss_bytes": baseline + delta,
                    "delta_rss_bytes": delta,
                    "wall_ms": _noisy(rng, 0.8 * mb + 5),
                }
            )
    return timing, memory


def _exp2_sha2_vs_shake(rng: random.Random, n: int = 10) -> list[dict]:
    rows = []
    for name in (
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHAKE-128f",
    ):
        a = get_algorithm(name)
        for op, base in zip(_OPS, _TIMES[name], strict=True):
            times = [_noisy(rng, base) for _ in range(n)]
            rows.append(
                {
                    **_common(a),
                    "hash_family": "SHAKE" if "SHAKE" in name else "SHA2",
                    "variant": name[-1],
                    "operation": op,
                    "n": n,
                    "mean_ms": _r(statistics.fmean(times)),
                    "median_ms": _r(statistics.median(times)),
                    "stdev_ms": _r(statistics.stdev(times)),
                }
            )
    return rows


def _exp3() -> list[dict]:
    rows = []
    for input_file, original in (("contract_demo.pdf", 1_640), ("contract_100KB.pdf", 102_400)):
        rows += _exp3_input(input_file, original)
    return rows


def _exp3_input(input_file: str, original: int) -> list[dict]:
    rows = []
    for a in core_algorithms():
        pk, _, sig = _SIZES[a.name]
        for encoding in ("base64", "binary"):
            encoded = 4 * math.ceil(sig / 3) if encoding == "base64" else sig
            pk_encoded = 4 * math.ceil(pk / 3)
            added = encoded + pk_encoded + 900  # + incremental-update overhead
            rows.append(
                {
                    "run_id": SAMPLE_RUN_ID,
                    "input_file": input_file,
                    "algorithm": a.name,
                    "encoding": encoding,
                    "original_bytes": original,
                    "signed_bytes": original + added,
                    "added_bytes": added,
                    "bloat_pct": _r(100 * added / original),
                    "sig_raw_bytes": sig,
                    "sig_encoded_bytes": encoded,
                    "pk_raw_bytes": pk,
                    "verify_status": "VALID",
                }
            )
    return rows


def write_sample_results(out_dir: Path, seed: int = 0) -> list[Path]:
    """Write one FAKE CSV per schema into ``out_dir``; returns the written paths."""
    out_dir = Path(out_dir)
    rng = random.Random(seed)
    raw, summary = _exp1(rng)
    timing, memory = _exp2(rng)
    tables = {
        "exp1_raw.csv": raw,
        "exp1_summary.csv": summary,
        "exp1_mldsa_distribution.csv": _exp1_distribution(rng),
        "exp1_mldsa_rejections.csv": _exp1_rejections(rng),
        "exp2_filesize_impact.csv": timing,
        "exp2_memory.csv": memory,
        "exp2_sha2_vs_shake.csv": _exp2_sha2_vs_shake(rng),
        "exp3_pdf_bloat.csv": _exp3(),
    }
    paths = []
    for name, rows in tables.items():
        path = out_dir / name
        write_csv(path, rows)
        paths.append(path)
    return paths
