"""Measurement environment capture for benchmark runs (written as ``env.json``).

Deliberately excludes the hostname and absolute home-directory paths: results are committed and
shared with the team, and hostnames often contain a person's name.
"""

from __future__ import annotations

import os
import platform
import re
import subprocess
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

from pqc_sign.oqs_loader import REPO_ROOT, liboqs_info

_PACKAGES = ("cryptography", "pypdf", "liboqs-python", "dilithium-py", "fastapi", "matplotlib")


def _run(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _sysctl(name: str) -> str:
    return _run("sysctl", "-n", name) if platform.system() == "Darwin" else ""


def machine_model() -> str:
    if platform.system() == "Darwin":
        return _sysctl("hw.model") or platform.machine()
    product = Path("/sys/devices/virtual/dmi/id/product_name")
    if product.exists():
        return product.read_text().strip() or platform.machine()
    return f"linux-{platform.machine()}"


def machine_slug() -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", machine_model().lower()).strip("-")
    return slug or "machine"


def _cpu() -> str:
    if platform.system() == "Darwin":
        return _sysctl("machdep.cpu.brand_string") or platform.processor()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text().splitlines():
            if line.lower().startswith(("model name", "hardware", "cpu model")):
                return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def _memory_bytes() -> int | None:
    if platform.system() == "Darwin":
        value = _sysctl("hw.memsize")
        return int(value) if value.isdigit() else None
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError):
        return None


def _power_source() -> str:
    if platform.system() == "Darwin":
        first = _run("pmset", "-g", "batt").splitlines()[:1]
        match = re.search(r"'([^']+)'", first[0]) if first else None
        return match.group(1) if match else "unknown"
    return "unknown"


def _git() -> dict:
    commit = _run("git", "-C", str(REPO_ROOT), "rev-parse", "HEAD")
    dirty = bool(_run("git", "-C", str(REPO_ROOT), "status", "--porcelain", "--untracked-files=no"))
    return {"commit": commit or None, "dirty": dirty}


def _relativize(value):
    """Rewrite absolute paths inside the repo as repo-relative; drop other home paths."""
    if isinstance(value, dict):
        return {k: _relativize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_relativize(v) for v in value]
    if isinstance(value, str) and value.startswith("/"):
        p = Path(value)
        if p.is_relative_to(REPO_ROOT):
            return str(p.relative_to(REPO_ROOT))
        if p.is_relative_to(Path.home()):
            return "~/" + str(p.relative_to(Path.home()))
    return value


def _packages() -> dict:
    out = {}
    for name in _PACKAGES:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    return out


def collect() -> dict:
    return _relativize(
        {
            "timestamp_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "machine_model": machine_model(),
            "cpu": _cpu(),
            "cores": os.cpu_count(),
            "memory_bytes": _memory_bytes(),
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python": platform.python_version(),
            "packages": _packages(),
            "liboqs": liboqs_info(),
            "power_source": _power_source(),
            "git": _git(),
        }
    )
