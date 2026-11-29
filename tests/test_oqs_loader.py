import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from pqc_sign import oqs_loader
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


# ------------------------------------------------ in-process failure branches (cache bypassed)


@pytest.fixture()
def fresh_load(monkeypatch):
    """Call the undecorated loader; restore OQS_INSTALL_PATH, which a successful gate sets."""
    monkeypatch.setenv("OQS_INSTALL_PATH", str(oqs_loader.DEFAULT_INSTALL_DIR))
    return oqs_loader.load_oqs.__wrapped__


def _point_at(monkeypatch, root: Path) -> None:
    monkeypatch.setattr(oqs_loader, "install_dir", lambda: root)


def _fake_install(tmp_path: Path) -> Path:
    """An install dir whose library is a symlink to the real one (cheap, still loadable)."""
    real = oqs_loader.DEFAULT_INSTALL_DIR
    root = tmp_path / "install"
    (root / "lib").mkdir(parents=True)
    lib = oqs_loader._find_library(real)
    (root / "lib" / lib.name).symlink_to(lib)
    shutil.copy(real / "BUILD_INFO.json", root / "BUILD_INFO.json")
    return root


def test_missing_install_raises_not_found(fresh_load, monkeypatch, tmp_path):
    _point_at(monkeypatch, tmp_path)
    with pytest.raises(oqs_loader.LiboqsNotFoundError, match="build_liboqs.sh"):
        fresh_load()


def test_find_library_prefers_lib_then_lib64(tmp_path):
    assert oqs_loader._find_library(tmp_path) is None
    (tmp_path / "lib64").mkdir()
    (tmp_path / "lib64" / "liboqs.so").write_bytes(b"")
    assert oqs_loader._find_library(tmp_path) == tmp_path / "lib64" / "liboqs.so"
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "liboqs.so").write_bytes(b"")
    assert oqs_loader._find_library(tmp_path) == tmp_path / "lib" / "liboqs.so"


def test_unloadable_library_is_refused(fresh_load, monkeypatch, tmp_path):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "liboqs.dylib").write_bytes(b"not a shared library")
    (tmp_path / "lib" / "liboqs.so").write_bytes(b"not a shared library")
    _point_at(monkeypatch, tmp_path)
    with pytest.raises(oqs_loader.LiboqsNotFoundError, match="cannot be loaded"):
        fresh_load()


def test_missing_build_info_counts_as_wrong_flags(fresh_load, monkeypatch, tmp_path):
    root = _fake_install(tmp_path)
    (root / "BUILD_INFO.json").unlink()
    _point_at(monkeypatch, root)
    with pytest.raises(oqs_loader.LiboqsNotFoundError, match="pinned build flags"):
        fresh_load()


def test_wrong_flags_are_refused(fresh_load, monkeypatch, tmp_path):
    root = _fake_install(tmp_path)
    info = json.loads((root / "BUILD_INFO.json").read_text())
    info["cmake_flags"] = [f for f in info["cmake_flags"] if "DIST_BUILD" not in f]
    (root / "BUILD_INFO.json").write_text(json.dumps(info))
    _point_at(monkeypatch, root)
    with pytest.raises(oqs_loader.LiboqsNotFoundError, match="pinned build flags"):
        fresh_load()


def test_wrong_version_is_refused(fresh_load, monkeypatch):
    oqs = oqs_loader.load_oqs()
    monkeypatch.setattr(oqs, "oqs_version", lambda: "0.15.0")
    with pytest.raises(oqs_loader.LiboqsNotFoundError, match="expected 0.16.0"):
        fresh_load()


def test_library_loaded_from_outside_install_dir_is_refused(fresh_load, monkeypatch, tmp_path):
    # flags and version are right, but the library oqs actually loaded is not under this root
    root = _fake_install(tmp_path)
    _point_at(monkeypatch, root)
    oqs = oqs_loader.load_oqs()
    monkeypatch.setattr(oqs.native(), "_name", "/usr/lib/libsomething-else.so")
    with pytest.raises(oqs_loader.LiboqsNotFoundError, match="expected inside"):
        fresh_load()


def test_install_dir_honours_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("OQS_INSTALL_PATH", str(tmp_path))
    assert oqs_loader.install_dir() == tmp_path
    monkeypatch.delenv("OQS_INSTALL_PATH")
    assert oqs_loader.install_dir() == oqs_loader.DEFAULT_INSTALL_DIR


def test_liboqs_info_without_build_info(monkeypatch, tmp_path):
    monkeypatch.setattr(oqs_loader, "install_dir", lambda: tmp_path)
    info = oqs_loader.liboqs_info()
    assert info["build_info"] == {} and info["install_dir"] == str(tmp_path)
    assert info["version"] == "0.16.0"
