import json
import platform
import re
from pathlib import Path

import pytest

from pqc_sign import envinfo
from pqc_sign.envinfo import collect, machine_slug


def test_collect_has_required_keys():
    env = collect()
    for key in (
        "timestamp_utc",
        "machine_model",
        "cpu",
        "cores",
        "memory_bytes",
        "os",
        "python",
        "packages",
        "liboqs",
        "power_source",
        "git",
    ):
        assert key in env, key
    assert env["python"].startswith("3.12")
    assert {"cryptography", "pypdf", "liboqs-python"} <= set(env["packages"])
    assert set(env["git"]) == {"commit", "dirty"}


def test_liboqs_build_recorded():
    env = collect()
    assert env["liboqs"]["version"] == "0.16.0"
    assert "-DOQS_DIST_BUILD=ON" in env["liboqs"]["build_info"]["cmake_flags"]


def test_machine_slug_charset():
    slug = machine_slug()
    assert slug and re.fullmatch(r"[a-z0-9-]+", slug)


def test_no_hostname_leaks():
    host = platform.node()
    env_text = json.dumps(collect())
    if host and host.lower() not in machine_slug():
        assert host not in env_text


def test_no_absolute_home_paths():
    assert str(Path.home()) not in json.dumps(collect())


# ----------------------------------------------------------------- platform branches (faked)


def _fake_system(monkeypatch, name: str) -> None:
    monkeypatch.setattr(envinfo.platform, "system", lambda: name)


def _redirect_paths(monkeypatch, mapping: dict[str, Path]) -> None:
    """Make envinfo read ``mapping[path]`` instead of the real /proc and /sys files."""
    real = Path
    monkeypatch.setattr(envinfo, "Path", lambda p: mapping.get(str(p), real(p)))


def test_run_returns_empty_string_for_missing_command():
    assert envinfo._run("definitely-not-a-real-command-xyz") == ""


def test_run_returns_stripped_stdout():
    assert envinfo._run("echo", "hello") == "hello"


def test_sysctl_is_empty_off_darwin(monkeypatch):
    _fake_system(monkeypatch, "Linux")
    assert envinfo._sysctl("hw.model") == ""


def test_machine_model_darwin_uses_sysctl_then_machine(monkeypatch):
    _fake_system(monkeypatch, "Darwin")
    monkeypatch.setattr(envinfo, "_sysctl", lambda name: "Mac17,9")
    assert envinfo.machine_model() == "Mac17,9"
    monkeypatch.setattr(envinfo, "_sysctl", lambda name: "")
    monkeypatch.setattr(envinfo.platform, "machine", lambda: "arm64")
    assert envinfo.machine_model() == "arm64"


def test_machine_model_linux_branches(monkeypatch, tmp_path):
    _fake_system(monkeypatch, "Linux")
    monkeypatch.setattr(envinfo.platform, "machine", lambda: "x86_64")
    product = tmp_path / "product_name"
    key = "/sys/devices/virtual/dmi/id/product_name"
    _redirect_paths(monkeypatch, {key: product})
    assert envinfo.machine_model() == "linux-x86_64"  # file missing
    product.write_text("  Latitude 7440\n")
    assert envinfo.machine_model() == "Latitude 7440"
    product.write_text("\n")
    assert envinfo.machine_model() == "x86_64"  # empty file falls back to the architecture


def test_machine_slug_normalises_and_never_empty(monkeypatch):
    monkeypatch.setattr(envinfo, "machine_model", lambda: "  MacBook Pro (17,1)!  ")
    assert envinfo.machine_slug() == "macbook-pro-17-1"
    monkeypatch.setattr(envinfo, "machine_model", lambda: "!!!")
    assert envinfo.machine_slug() == "machine"


def test_cpu_darwin(monkeypatch):
    _fake_system(monkeypatch, "Darwin")
    monkeypatch.setattr(envinfo, "_sysctl", lambda name: "Apple M5 Pro")
    assert envinfo._cpu() == "Apple M5 Pro"
    monkeypatch.setattr(envinfo, "_sysctl", lambda name: "")
    monkeypatch.setattr(envinfo.platform, "processor", lambda: "arm")
    assert envinfo._cpu() == "arm"


@pytest.mark.parametrize(
    ("cpuinfo", "expected"),
    [
        ("processor\t: 0\nmodel name\t: Intel(R) Xeon(R) @ 2.2GHz\n", "Intel(R) Xeon(R) @ 2.2GHz"),
        ("processor : 0\nHardware : BCM2711\n", "BCM2711"),
        ("processor : 0\nbogomips : 1.0\n", "generic-cpu"),  # no known key: platform fallback
    ],
)
def test_cpu_linux_reads_proc_cpuinfo(monkeypatch, tmp_path, cpuinfo, expected):
    _fake_system(monkeypatch, "Linux")
    monkeypatch.setattr(envinfo.platform, "processor", lambda: "generic-cpu")
    f = tmp_path / "cpuinfo"
    f.write_text(cpuinfo)
    _redirect_paths(monkeypatch, {"/proc/cpuinfo": f})
    assert envinfo._cpu() == expected


def test_cpu_linux_without_cpuinfo_falls_back(monkeypatch, tmp_path):
    _fake_system(monkeypatch, "Linux")
    _redirect_paths(monkeypatch, {"/proc/cpuinfo": tmp_path / "absent"})
    monkeypatch.setattr(envinfo.platform, "processor", lambda: "")
    monkeypatch.setattr(envinfo.platform, "machine", lambda: "aarch64")
    assert envinfo._cpu() == "aarch64"


def test_memory_bytes_darwin(monkeypatch):
    _fake_system(monkeypatch, "Darwin")
    monkeypatch.setattr(envinfo, "_sysctl", lambda name: "25769803776")
    assert envinfo._memory_bytes() == 25769803776
    monkeypatch.setattr(envinfo, "_sysctl", lambda name: "")
    assert envinfo._memory_bytes() is None


def test_memory_bytes_linux_uses_sysconf(monkeypatch):
    _fake_system(monkeypatch, "Linux")
    values = {"SC_PAGE_SIZE": 4096, "SC_PHYS_PAGES": 1000}
    monkeypatch.setattr(envinfo.os, "sysconf", lambda name: values[name])
    assert envinfo._memory_bytes() == 4_096_000

    def boom(name):
        raise ValueError(name)

    monkeypatch.setattr(envinfo.os, "sysconf", boom)
    assert envinfo._memory_bytes() is None


def test_power_source_parsing(monkeypatch):
    _fake_system(monkeypatch, "Darwin")
    monkeypatch.setattr(
        envinfo, "_run", lambda *cmd: "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)"
    )
    assert envinfo._power_source() == "AC Power"
    monkeypatch.setattr(envinfo, "_run", lambda *cmd: "unparsable output")
    assert envinfo._power_source() == "unknown"
    monkeypatch.setattr(envinfo, "_run", lambda *cmd: "")
    assert envinfo._power_source() == "unknown"
    _fake_system(monkeypatch, "Linux")
    assert envinfo._power_source() == "unknown"


def test_git_without_repository(monkeypatch):
    monkeypatch.setattr(envinfo, "_run", lambda *cmd: "")
    assert envinfo._git() == {"commit": None, "dirty": False}


def test_git_dirty_flag(monkeypatch):
    out = {"rev-parse": "abc123", "status": " M file.py"}
    monkeypatch.setattr(
        envinfo, "_run", lambda *cmd: out["rev-parse" if "rev-parse" in cmd else "status"]
    )
    assert envinfo._git() == {"commit": "abc123", "dirty": True}


def test_relativize_rewrites_repo_and_home_paths_only():
    home = Path.home()
    value = {
        "in_repo": str(envinfo.REPO_ROOT / "third_party" / "x"),
        "in_home": str(home / "elsewhere" / "y"),
        "other": "/usr/lib/z",
        "plain": "not/a/path",
        "nested": [str(home / "a"), 3],
    }
    out = envinfo._relativize(value)
    assert out["in_repo"] == "third_party/x"
    assert out["in_home"] == "~/elsewhere/y"
    assert out["other"] == "/usr/lib/z" and out["plain"] == "not/a/path"
    assert out["nested"] == ["~/a", 3]


def test_packages_missing_distribution_is_none(monkeypatch):
    def fake_version(name):
        if name == "pypdf":
            raise envinfo.metadata.PackageNotFoundError(name)
        return "1.0"

    monkeypatch.setattr(envinfo.metadata, "version", fake_version)
    pkgs = envinfo._packages()
    assert pkgs["pypdf"] is None and pkgs["cryptography"] == "1.0"
