import json
import platform
import re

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
    from pathlib import Path

    assert str(Path.home()) not in json.dumps(collect())
