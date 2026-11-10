import json
import os
import subprocess
import sys
from pathlib import Path

from pqc_sign.oqs_loader import install_dir, liboqs_info


def _env_without_oqs_path() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k != "OQS_INSTALL_PATH"}


def test_loads_pinned_liboqs_from_repo_build():
    info = liboqs_info()
    assert info["version"] == "0.16.0"
    assert Path(info["library_path"]).resolve().is_relative_to(install_dir().resolve())
    assert "-DOQS_USE_SHA2_OPENSSL=ON" in info["build_info"]["cmake_flags"]


def test_missing_build_raises_clear_error(tmp_path):
    env = {**os.environ, "OQS_INSTALL_PATH": str(tmp_path)}
    r = subprocess.run(
        [sys.executable, "-c", "from pqc_sign.oqs_loader import load_oqs; load_oqs()"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r.returncode != 0
    assert "LiboqsNotFoundError" in r.stderr
    assert "build_liboqs.sh" in r.stderr
    # liboqs-python must never have started its own auto-install
    assert "Installing" not in r.stderr and "Cloning" not in r.stderr


def test_works_from_other_cwd(tmp_path):
    r = subprocess.run(
        [
            sys.executable,
            "-c",
            "from pqc_sign.oqs_loader import liboqs_info; print(liboqs_info()['version'])",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env=_env_without_oqs_path(),
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "0.16.0"


def test_unloadable_library_refused_without_auto_install(tmp_path):
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "liboqs.dylib").write_bytes(b"not a shared library")
    (lib / "liboqs.so").write_bytes(b"not a shared library")
    env = {**os.environ, "OQS_INSTALL_PATH": str(tmp_path)}
    r = subprocess.run(
        [sys.executable, "-c", "from pqc_sign.oqs_loader import load_oqs; load_oqs()"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    out = r.stdout + r.stderr
    assert r.returncode != 0
    assert "LiboqsNotFoundError" in out and "cannot be loaded" in out
    assert "Installing" not in out and "Cloning" not in out
    assert not (tmp_path / "liboqs").exists()


def test_build_flags_are_checked(tmp_path):
    import shutil

    from pqc_sign.oqs_loader import DEFAULT_INSTALL_DIR

    fake = tmp_path / "install"
    shutil.copytree(DEFAULT_INSTALL_DIR, fake, symlinks=True)
    info = json.loads((fake / "BUILD_INFO.json").read_text())
    info["cmake_flags"] = [f for f in info["cmake_flags"] if "DIST_BUILD" not in f]
    (fake / "BUILD_INFO.json").write_text(json.dumps(info))
    env = {**os.environ, "OQS_INSTALL_PATH": str(fake)}
    r = subprocess.run(
        [sys.executable, "-c", "from pqc_sign.oqs_loader import load_oqs; load_oqs()"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert r.returncode != 0 and "build flags" in r.stderr
