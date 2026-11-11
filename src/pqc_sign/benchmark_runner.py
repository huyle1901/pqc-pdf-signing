"""Benchmark experiments 1–3 (design spec S3). Every CSV is written via ``csv_schema``.

Measurement rules: ``time.perf_counter_ns``, ``gc`` disabled inside timed regions, warm-up
runs discarded, keys loaded once per algorithm (``UnifiedSigner`` keeps them), every produced
signature is checked outside the timed region so failed runs never produce numbers. The code
records measurements only — interpretation belongs to the report.
"""

from __future__ import annotations

import base64
import gc
import hashlib
import json
import os
import platform
import resource
import statistics
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from pqc_sign.algorithms import AlgorithmSpec, core_algorithms, get_algorithm
from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.pdf_signer import Status, sign_bytes, verify_bytes

MB = 1024 * 1024


@dataclass(frozen=True)
class Profile:
    name: str
    warmup: int
    iterations_fast: int
    iterations_slh_f128: int
    iterations_slh_slow: int
    mldsa_samples: int
    exp2_files: dict[str, int]
    exp2_iterations: int
    exp2_memory: bool
    exp2_memory_files: tuple[str, ...]
    exp3_inputs: tuple[str, ...]
    algorithms: tuple[str, ...] | None = None  # None = all core algorithms
    rejection_samples: int = 0  # experiment 1C (0 = skip)


PROFILES: dict[str, Profile] = {
    "full": Profile(
        name="full",
        warmup=10,
        iterations_fast=500,
        iterations_slh_f128=100,
        iterations_slh_slow=30,
        mldsa_samples=5000,
        exp2_files={"100KB": 100 * 1024, "5MB": 5 * MB, "50MB": 50 * MB},
        exp2_iterations=10,
        exp2_memory=True,
        exp2_memory_files=("100KB", "5MB", "50MB"),
        exp3_inputs=("contract_demo.pdf", "contract_100KB.pdf"),
        rejection_samples=2000,
    ),
    "quick": Profile(
        name="quick",
        warmup=2,
        iterations_fast=20,
        iterations_slh_f128=5,
        iterations_slh_slow=3,
        mldsa_samples=300,
        exp2_files={"100KB": 100 * 1024, "5MB": 5 * MB},
        exp2_iterations=2,
        exp2_memory=True,
        exp2_memory_files=("100KB",),
        exp3_inputs=("contract_demo.pdf", "contract_100KB.pdf"),
        rejection_samples=50,
    ),
}

EXP2_CELLS: tuple[tuple[str, str], ...] = (
    ("ML-DSA-65", "pure"),
    ("ML-DSA-65", "app-prehash"),
    ("SLH-DSA-SHA2-128f", "pure"),
    ("SLH-DSA-SHA2-128f", "app-prehash"),
    ("HashSLH-DSA-SHA2-128f", "hash-slh-dsa"),
)
MEMORY_CELLS = EXP2_CELLS + (
    ("ML-DSA-65", "app-prehash-stream"),
    ("SLH-DSA-SHA2-128f", "app-prehash-stream"),
)
SHA2_VS_SHAKE = {
    "SLH-DSA-SHA2-128s": ("SHA2", "s"),
    "SLH-DSA-SHA2-128f": ("SHA2", "f"),
    "SLH-DSA-SHAKE-128s": ("SHAKE", "s"),
    "SLH-DSA-SHAKE-128f": ("SHAKE", "f"),
}
CHUNK = MB


# --------------------------------------------------------------------------- timing helpers


def _ms(ns: int) -> float:
    return round(ns / 1e6, 6)


def timed(fn: Callable[[], object], n: int) -> list[float]:
    """Run ``fn`` ``n`` times with gc disabled; return per-call durations in ms."""
    out = []
    gc.disable()
    try:
        for _ in range(n):
            t = time.perf_counter_ns()
            fn()
            out.append(_ms(time.perf_counter_ns() - t))
    finally:
        gc.enable()
    return out


def _time_once(fn: Callable[[], object]) -> tuple[float, object]:
    gc.disable()
    try:
        t = time.perf_counter_ns()
        result = fn()
        elapsed = time.perf_counter_ns() - t
    finally:
        gc.enable()
    return _ms(elapsed), result


def iterations_for(profile: Profile, spec: AlgorithmSpec) -> int:
    if spec.family != "slh-dsa":
        return profile.iterations_fast
    if spec.name.endswith("128f"):
        return profile.iterations_slh_f128
    return profile.iterations_slh_slow


def _algorithms(profile: Profile) -> list[AlgorithmSpec]:
    if profile.algorithms is None:
        return list(core_algorithms())
    return [get_algorithm(name) for name in profile.algorithms]


def _stats(times: list[float]) -> dict:
    if len(times) >= 2:
        q = statistics.quantiles(times, n=20, method="inclusive")
        p5, p95, stdev = q[0], q[-1], statistics.stdev(times)
    else:
        p5 = p95 = times[0]
        stdev = 0.0
    return {
        "n": len(times),
        "mean_ms": round(statistics.fmean(times), 6),
        "median_ms": round(statistics.median(times), 6),
        "stdev_ms": round(stdev, 6),
        "p5_ms": round(p5, 6),
        "p95_ms": round(p95, 6),
        "min_ms": min(times),
        "max_ms": max(times),
    }


def _mean_size(sizes: list[int]) -> int | float:
    mean = statistics.fmean(sizes)
    return int(mean) if mean.is_integer() else round(mean, 2)


def _progress(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- experiment 1


def exp1(profile: Profile, run_id: str) -> tuple[list[dict], list[dict], list[dict]]:
    """Core keygen/sign/verify performance (1A) and ML-DSA signing-time distribution (1B)."""
    message = os.urandom(32)
    raw, summary, distribution = [], [], []
    for spec in _algorithms(profile):
        n = iterations_for(profile, spec)
        _progress(f"[exp1] {spec.name}: {n} iterations")
        with UnifiedSigner(spec.name) as signer:
            for _ in range(profile.warmup):
                kp = signer.generate_keypair()
                signer.verify(message, signer.sign(message), kp.public_key)

            # keygen = key generation only (no DER serialisation for RSA/ECDSA)
            keygen_times = timed(signer.generate_native, n)
            kp = signer.generate_keypair()  # one serialised pair for sizes and sign/verify

            sign_times, signatures = [], []
            for _ in range(n):
                elapsed, sig = _time_once(lambda: signer.sign(message))
                sign_times.append(elapsed)
                signatures.append(sig)
            for sig in signatures:  # sanity check outside the timed region
                if not signer.verify(message, sig, kp.public_key):
                    raise RuntimeError(f"{spec.name}: produced an invalid signature")

            sig = signatures[-1]
            verify_times = timed(lambda s=sig, pk=kp.public_key: signer.verify(message, s, pk), n)

        base = {
            "run_id": run_id,
            "algorithm": spec.name,
            "family": spec.family,
            "nist_level": spec.nist_level,
        }
        sig_lengths = [len(s) for s in signatures]
        for op, times in (("keygen", keygen_times), ("sign", sign_times), ("verify", verify_times)):
            for i, t in enumerate(times):
                raw.append(
                    {
                        **base,
                        "operation": op,
                        "iteration": i,
                        "time_ms": t,
                        "sig_bytes": sig_lengths[i] if op == "sign" else None,
                    }
                )
            is_sign = op == "sign"
            summary.append(
                {
                    **base,
                    "operation": op,
                    **_stats(times),
                    "pk_bytes": len(kp.public_key),
                    "sk_bytes": len(kp.secret_key),
                    "sig_bytes": _mean_size(sig_lengths) if is_sign else None,
                    "sig_bytes_min": min(sig_lengths) if is_sign else None,
                    "sig_bytes_max": max(sig_lengths) if is_sign else None,
                }
            )

        if spec.family == "ml-dsa":
            distribution += _mldsa_distribution(profile, run_id, spec)
    return raw, summary, distribution


def _mldsa_distribution(profile: Profile, run_id: str, spec: AlgorithmSpec) -> list[dict]:
    _progress(f"[exp1] {spec.name}: {profile.mldsa_samples} distribution samples")
    rows = []
    with UnifiedSigner(spec.name) as signer:
        kp = signer.generate_keypair()
        for _ in range(profile.warmup):
            signer.sign(os.urandom(32))
        for i in range(profile.mldsa_samples):
            msg = os.urandom(32)  # distinct message per sample
            elapsed, sig = _time_once(lambda m=msg: signer.sign(m))
            if not signer.verify(msg, sig, kp.public_key):
                raise RuntimeError(f"{spec.name}: produced an invalid signature")
            rows.append(
                {"run_id": run_id, "algorithm": spec.name, "sample": i, "sign_time_ms": elapsed}
            )
    return rows


def exp1c(profile: Profile, run_id: str) -> list[dict]:
    """ML-DSA rejection-sampling iterations per signature (reference implementation counts)."""
    from pqc_sign.rejection import EXPECTED_ITERATIONS, signing_iterations

    rows = []
    for algorithm, expected in EXPECTED_ITERATIONS.items():
        _progress(f"[exp1c] {algorithm}: {profile.rejection_samples} signatures")
        for i, count in enumerate(signing_iterations(algorithm, profile.rejection_samples)):
            rows.append(
                {
                    "run_id": run_id,
                    "algorithm": algorithm,
                    "sample": i,
                    "iterations": count,
                    "expected_iterations": expected,
                }
            )
    return rows


# --------------------------------------------------------------------------- experiment 2


@dataclass
class _Exp2Cell:
    """One (algorithm, mode, file) measurement cell: timed sign/verify with optional pre-hash."""

    signer: UnifiedSigner
    public_key: bytes
    mode: str
    digest_alg: str
    data: bytes

    def _message(self) -> tuple[float, bytes]:
        if self.mode == "app-prehash":
            return _time_once(lambda: hashlib.new(self.digest_alg, self.data).digest())
        return 0.0, self.data

    def sign(self) -> tuple[float, float, bytes]:
        t_hash, message = self._message()
        t_crypto, sig = _time_once(lambda: self.signer.sign(message))
        return t_hash, t_crypto, sig

    def verify(self, sig: bytes) -> tuple[float, float, bool]:
        t_hash, message = self._message()
        t_crypto, ok = _time_once(lambda: self.signer.verify(message, sig, self.public_key))
        return t_hash, t_crypto, ok


def exp2_timing(profile: Profile, run_id: str, files: dict[str, Path]) -> list[dict]:
    """Pure vs application pre-hash vs HashSLH-DSA on 100 KB / 5 MB / 50 MB files."""
    rows = []
    for label, path in files.items():
        data = Path(path).read_bytes()
        for alg, mode in EXP2_CELLS:
            _progress(f"[exp2] {label} {alg} {mode}")
            spec = get_algorithm(alg)
            with UnifiedSigner(alg) as signer:
                kp = signer.generate_keypair()

                cell = _Exp2Cell(signer, kp.public_key, mode, spec.digest_alg, data)
                sign_message, verify_message = cell.sign, cell.verify
                for _ in range(min(profile.warmup, 2)):
                    verify_message(sign_message()[2])

                for op in ("sign", "verify"):
                    for i in range(profile.exp2_iterations):
                        t_read, _ = _time_once(Path(path).read_bytes)
                        if op == "sign":
                            t_hash, t_crypto, sig = sign_message()
                            if not verify_message(sig)[2]:
                                raise RuntimeError(f"{alg}/{mode}: invalid signature")
                        else:
                            sig = sign_message()[2]
                            t_hash, t_crypto, ok = verify_message(sig)
                            if not ok:
                                raise RuntimeError(f"{alg}/{mode}: verification failed")
                        rows.append(
                            {
                                "run_id": run_id,
                                "algorithm": alg,
                                "mode": mode,
                                "operation": op,
                                "file_label": label,
                                "file_bytes": len(data),
                                "iteration": i,
                                "t_read_ms": t_read,
                                "t_hash_ms": t_hash,
                                "t_crypto_ms": t_crypto,
                                "t_total_ms": round(t_hash + t_crypto, 6),
                            }
                        )
    return rows


def parse_vmhwm(status: str) -> int | None:
    """Peak resident set size in bytes from the text of Linux ``/proc/<pid>/status``."""
    for line in status.splitlines():
        if line.startswith("VmHWM:"):
            value, unit = line.split()[1:3]
            if unit.lower() != "kb":
                raise ValueError(f"unexpected VmHWM unit {unit!r}")
            return int(value) * 1024
    return None


def _maxrss_bytes() -> int:
    """Peak RSS of *this* process image so far, in bytes.

    On Linux ``ru_maxrss`` survives ``exec``, so a freshly started child would report its
    parent's (e.g. pytest's) peak; ``VmHWM`` belongs to the new address space and starts from
    zero at ``exec``. macOS reports ``ru_maxrss`` per process, in bytes.
    """
    status = Path("/proc/self/status")
    if platform.system() == "Linux" and status.exists():
        peak = parse_vmhwm(status.read_text())
        if peak is not None:
            return peak
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return rss if platform.system() == "Darwin" else rss * 1024


def memory_cell(algorithm: str, mode: str, path: Path) -> dict:
    """Child-process body: sign one file from disk and report peak memory growth."""
    spec = get_algorithm(algorithm)
    with UnifiedSigner(algorithm) as signer:
        signer.generate_keypair()
        signer.sign(b"warm-up")
        baseline = _maxrss_bytes()
        t = time.perf_counter_ns()
        if mode == "app-prehash-stream":
            h = hashlib.new(spec.digest_alg)
            with open(path, "rb") as f:
                while chunk := f.read(CHUNK):
                    h.update(chunk)
            signer.sign(h.digest())
        else:
            data = Path(path).read_bytes()
            if mode == "app-prehash":
                signer.sign(hashlib.new(spec.digest_alg, data).digest())
            elif mode in ("pure", "hash-slh-dsa"):
                signer.sign(data)
            else:
                raise ValueError(f"unknown mode {mode!r}")
        wall = _ms(time.perf_counter_ns() - t)
        peak = _maxrss_bytes()
    return {
        "baseline_rss_bytes": baseline,
        "peak_rss_bytes": peak,
        "delta_rss_bytes": peak - baseline,
        "wall_ms": wall,
    }


def exp2_memory(profile: Profile, run_id: str, files: dict[str, Path]) -> list[dict]:
    rows = []
    for label in profile.exp2_memory_files:
        path = files[label]
        for alg, mode in MEMORY_CELLS:
            _progress(f"[exp2-mem] {label} {alg} {mode}")
            out = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pqc_sign.benchmark_runner",
                    "--memory-cell",
                    alg,
                    mode,
                    str(path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            cell = json.loads(out.stdout)
            rows.append(
                {
                    "run_id": run_id,
                    "algorithm": alg,
                    "mode": mode,
                    "file_label": label,
                    "file_bytes": Path(path).stat().st_size,
                    **cell,
                }
            )
    return rows


def exp2_sha2_vs_shake(summary: Iterable[dict], run_id: str) -> list[dict]:
    """SHA-2 vs SHAKE rows, derived from the experiment 1 measurements (same data, no re-run)."""
    rows = []
    for s in summary:
        if s["algorithm"] in SHA2_VS_SHAKE:
            family, variant = SHA2_VS_SHAKE[s["algorithm"]]
            rows.append(
                {
                    "run_id": run_id,
                    "algorithm": s["algorithm"],
                    "hash_family": family,
                    "variant": variant,
                    "operation": s["operation"],
                    "n": s["n"],
                    "mean_ms": s["mean_ms"],
                    "median_ms": s["median_ms"],
                    "stdev_ms": s["stdev_ms"],
                }
            )
    return rows


# --------------------------------------------------------------------------- experiment 3


def exp3(profile: Profile, run_id: str, inputs: dict[str, Path]) -> list[dict]:
    """PDF bloat: sign real PDFs with every algorithm and both signature encodings."""
    rows = []
    for name, path in inputs.items():
        original = Path(path).read_bytes()
        for spec in _algorithms(profile):
            _progress(f"[exp3] {name} {spec.name}")
            with UnifiedSigner(spec.name) as signer:
                kp = signer.generate_keypair()
                for encoding in ("base64", "binary"):
                    signed = sign_bytes(original, signer, encoding=encoding)
                    result = verify_bytes(signed, [(kp.algorithm, kp.public_key)])
                    if result.status is not Status.VALID:
                        raise RuntimeError(f"{spec.name}/{encoding}: {result.status}")
                    sig = result.info.signature
                    encoded = len(base64.b64encode(sig)) if encoding == "base64" else len(sig)
                    added = len(signed) - len(original)
                    rows.append(
                        {
                            "run_id": run_id,
                            "input_file": name,
                            "algorithm": spec.name,
                            "encoding": encoding,
                            "original_bytes": len(original),
                            "signed_bytes": len(signed),
                            "added_bytes": added,
                            "bloat_pct": round(100 * added / len(original), 4),
                            "sig_raw_bytes": len(sig),
                            "sig_encoded_bytes": encoded,
                            "pk_raw_bytes": len(kp.public_key),
                            "verify_status": result.status.value,
                        }
                    )
    return rows


# --------------------------------------------------------------------------- orchestration

EXPERIMENTS = ("exp1", "exp2", "exp3")


def _timestamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def _new_run_dir(out_root: Path) -> Path:
    from pqc_sign.envinfo import machine_slug

    base = f"{_timestamp()}-{machine_slug()}"
    candidate, n = Path(out_root) / base, 1
    while candidate.exists():
        n += 1
        candidate = Path(out_root) / f"{base}-{n}"
    candidate.mkdir(parents=True)
    return candidate


def _fixtures(profile: Profile, data_dir: Path) -> tuple[dict[str, Path], dict[str, Path]]:
    from pqc_sign.fixtures import make_contract_pdf, make_synthetic_pdf

    data_dir = Path(data_dir)
    exp2_files = {}
    for label, size in profile.exp2_files.items():
        path = data_dir / f"synthetic_{label}.pdf"
        if not path.exists():
            _progress(f"[fixtures] generating {path}")
            make_synthetic_pdf(path, size)
        exp2_files[label] = path
    exp3_inputs = {}
    for name in profile.exp3_inputs:
        path = data_dir / name
        if not path.exists():
            _progress(f"[fixtures] generating {path}")
            make_contract_pdf(path, min_bytes=100 * 1024 if "100KB" in name else 0)
        exp3_inputs[name] = path
    return exp2_files, exp3_inputs


def _write_env(run_dir: Path, env: dict) -> None:
    (run_dir / "env.json").write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")


def run(
    profile: Profile,
    out_root: Path = Path("results"),
    data_dir: Path = Path("data"),
    only: set[str] | None = None,
) -> Path:
    """Run the selected experiments; return the result directory.

    ``env.json`` is written first and each experiment's CSVs as soon as it finishes, so an
    interrupted run keeps everything completed so far.
    """
    from dataclasses import asdict

    from pqc_sign.csv_schema import write_csv
    from pqc_sign.envinfo import collect

    selected = set(EXPERIMENTS) if not only else set(only)
    unknown = selected - set(EXPERIMENTS)
    if unknown:
        raise ValueError(f"unknown experiments: {sorted(unknown)}")
    exp2_files, exp3_inputs = _fixtures(profile, data_dir)
    run_dir = _new_run_dir(out_root)
    run_id = run_dir.name
    env = {
        "run_id": run_id,
        "profile": asdict(profile),
        "experiments": sorted(selected),
        "completed": False,
        **collect(),
    }
    _write_env(run_dir, env)
    started = time.perf_counter()

    if "exp1" in selected:
        raw, summary, dist = exp1(profile, run_id)
        write_csv(run_dir / "exp1_raw.csv", raw)
        write_csv(run_dir / "exp1_summary.csv", summary)
        write_csv(run_dir / "exp1_mldsa_distribution.csv", dist)
        write_csv(run_dir / "exp2_sha2_vs_shake.csv", exp2_sha2_vs_shake(summary, run_id))
        if profile.rejection_samples:
            write_csv(run_dir / "exp1_mldsa_rejections.csv", exp1c(profile, run_id))
    if "exp2" in selected:
        write_csv(run_dir / "exp2_filesize_impact.csv", exp2_timing(profile, run_id, exp2_files))
        if profile.exp2_memory:
            write_csv(run_dir / "exp2_memory.csv", exp2_memory(profile, run_id, exp2_files))
    if "exp3" in selected:
        write_csv(run_dir / "exp3_pdf_bloat.csv", exp3(profile, run_id, exp3_inputs))

    env["completed"] = True
    env["duration_s"] = round(time.perf_counter() - started, 1)
    _write_env(run_dir, env)
    _progress(f"[done] {run_dir} ({env['duration_s']} s)")
    return run_dir


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--memory-cell":
        print(json.dumps(memory_cell(sys.argv[2], sys.argv[3], Path(sys.argv[4]))))
    else:
        sys.exit("usage: python -m pqc_sign.benchmark_runner --memory-cell ALG MODE PATH")
