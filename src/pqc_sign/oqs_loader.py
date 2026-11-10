"""Guarded loader for liboqs-python.

liboqs-python silently downloads and builds *some* liboqs into ``~/_oqs`` when it
cannot find one. That would make benchmark numbers come from an unknown build, so
every module in this package must obtain ``oqs`` through :func:`load_oqs`, which
pins the library to our own source build (``scripts/build_liboqs.sh``).
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import platform
import types
from functools import cache
from pathlib import Path

EXPECTED_VERSION = "0.16.0"
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INSTALL_DIR = REPO_ROOT / "third_party" / "liboqs-install"
_LIB_NAMES = ("liboqs.dylib", "liboqs.so")
# Must match scripts/build_liboqs.sh (and the Dockerfile, which runs that script).
EXPECTED_FLAGS = (
    "-DBUILD_SHARED_LIBS=ON",
    "-DOQS_USE_OPENSSL=ON",
    "-DOQS_USE_SHA2_OPENSSL=ON",
    "-DOQS_USE_SHA3_OPENSSL=OFF",
    "-DOQS_DIST_BUILD=ON",
    "-DOQS_BUILD_ONLY_LIB=ON",
    "-DCMAKE_BUILD_TYPE=Release",
)
_REBUILD = "run: bash scripts/build_liboqs.sh --clean"


class LiboqsNotFoundError(RuntimeError):
    """The pinned liboqs build is missing or the wrong library was loaded."""


def install_dir() -> Path:
    env = os.environ.get("OQS_INSTALL_PATH")
    return Path(env) if env else DEFAULT_INSTALL_DIR


def _find_library(root: Path) -> Path | None:
    for sub in ("lib", "lib64"):
        for name in _LIB_NAMES:
            candidate = root / sub / name
            if candidate.exists():
                return candidate
    return None


@cache
def load_oqs() -> types.ModuleType:
    root = install_dir()
    lib = _find_library(root)
    if lib is None:
        raise LiboqsNotFoundError(
            f"liboqs {EXPECTED_VERSION} not found in {root}; run: bash scripts/build_liboqs.sh"
        )
    # Load the pinned library ourselves first: if dlopen fails, liboqs-python would otherwise
    # start its own clone-and-build installer with different flags.
    try:
        ctypes.CDLL(str(lib))
    except OSError as e:
        raise LiboqsNotFoundError(f"liboqs at {lib} cannot be loaded ({e}); {_REBUILD}") from e
    build_info = root / "BUILD_INFO.json"
    flags = (
        tuple(json.loads(build_info.read_text()).get("cmake_flags", ()))
        if build_info.exists()
        else ()
    )
    if flags != EXPECTED_FLAGS:
        raise LiboqsNotFoundError(
            f"liboqs in {root} was not built with the pinned build flags; {_REBUILD}"
        )
    os.environ["OQS_INSTALL_PATH"] = str(root)
    # liboqs-python logs INFO chatter to *stdout* on import; keep CLI/CSV output clean.
    logging.getLogger("oqs.oqs").addFilter(lambda rec: rec.levelno >= logging.WARNING)

    import oqs  # noqa: PLC0415 — must happen after OQS_INSTALL_PATH is set

    version = oqs.oqs_version()
    if version != EXPECTED_VERSION:
        raise LiboqsNotFoundError(f"loaded liboqs {version}, expected {EXPECTED_VERSION}")
    loaded = Path(oqs.native()._name).resolve()
    if not loaded.is_relative_to(root.resolve()):
        raise LiboqsNotFoundError(f"loaded liboqs from {loaded}, expected inside {root}")
    return oqs


def liboqs_info() -> dict:
    oqs = load_oqs()
    root = install_dir()
    build_info_path = root / "BUILD_INFO.json"
    build_info = json.loads(build_info_path.read_text()) if build_info_path.exists() else {}
    return {
        "version": oqs.oqs_version(),
        "python_binding_version": oqs.oqs_python_version(),
        "library_path": str(Path(oqs.native()._name).resolve()),
        "install_dir": str(root),
        "build_info": build_info,
        "machine": platform.machine(),
    }
