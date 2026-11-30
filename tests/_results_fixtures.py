"""Synthetic result directories shared by the results tests (valid CSVs via write_csv)."""

import json

from pqc_sign.csv_schema import write_csv
from pqc_sign.rejection import EXPECTED_ITERATIONS

OPS = ("keygen", "sign", "verify")
ALGS = {"RSA-2048": "classical", "ML-DSA-44": "ml-dsa", "ML-DSA-65": "ml-dsa"}


def _summary(run_id, algs, sig=None):
    sig = sig or {}
    rows = []
    for i, (alg, fam) in enumerate(algs.items()):
        for j, op in enumerate(OPS):
            rows.append(
                {
                    "run_id": run_id, "algorithm": alg, "family": fam, "nist_level": None,
                    "operation": op, "n": 20 + j, "mean_ms": 1.5 + i + j, "median_ms": 1.0 + i + j,
                    "stdev_ms": 0.1, "p5_ms": 0.5 + i, "p95_ms": 2.0 + i + j, "min_ms": 0.4,
                    "max_ms": 3.0, "pk_bytes": 100 + i, "sk_bytes": 200,
                    "sig_bytes": None if op == "keygen" else 300 + i,
                    "sig_bytes_min": None, "sig_bytes_max": None,
                }
            )  # fmt: skip
            if op == "sign" and alg in sig:  # (mean, min, max) of a variable-length signature
                rows[-1].update(
                    zip(("sig_bytes", "sig_bytes_min", "sig_bytes_max"), sig[alg], strict=True)
                )
    return rows


def _rejections(run_id, counts):
    rows = []
    for alg, expected in EXPECTED_ITERATIONS.items():
        for s, c in enumerate(counts):
            rows.append(
                {"run_id": run_id, "algorithm": alg, "sample": s, "iterations": c,
                 "expected_iterations": expected}
            )  # fmt: skip
    return rows


def _filesize(run_id):
    rows = []
    for it, total in enumerate((1.0, 3.0, 2.0)):
        rows.append(
            {"run_id": run_id, "algorithm": "ML-DSA-44", "mode": "pure", "operation": "sign",
             "file_label": "100KB", "file_bytes": 102408, "iteration": it,
             "t_read_ms": 0.1 * (it + 1),
             "t_hash_ms": None, "t_crypto_ms": total - 0.1, "t_total_ms": total}
        )  # fmt: skip
    return rows


def _bloat(run_id):
    return [
        {"run_id": run_id, "input_file": "c.pdf", "algorithm": "ML-DSA-44", "encoding": enc,
         "original_bytes": 1000, "signed_bytes": 1000 + add, "added_bytes": add,
         "bloat_pct": add / 10, "sig_raw_bytes": 2420, "sig_encoded_bytes": 3228,
         "pk_raw_bytes": 1312, "verify_status": "VALID"}
        for enc, add in (("base64", 5000), ("binary", 4000))
    ]  # fmt: skip


def make_run(
    root, run_id, created="2026-11-11T01:00:00Z", complete=True, algs=None, counts=None, skip=None,
    sig=None,
):  # fmt: skip
    d = root / run_id
    d.mkdir(parents=True)
    env = {
        "run_id": run_id,
        "profile": {"name": "quick"},
        "timestamp_utc": created,
        "cpu": "X",
        "completed": True,
    }
    (d / "env.json").write_text(json.dumps(env))
    builders = {
        "exp1_summary.csv": lambda: _summary(run_id, algs or ALGS, sig),
        "exp1_mldsa_rejections.csv": lambda: _rejections(run_id, counts or [1, 2, 2, 3, 5]),
        "exp2_filesize_impact.csv": lambda: _filesize(run_id),
        "exp3_pdf_bloat.csv": lambda: _bloat(run_id),
    }
    omitted = set(skip or ()) | (set() if complete else {"exp3_pdf_bloat.csv"})
    for name, build in builders.items():
        if name not in omitted:
            write_csv(d / name, build())
    return d
