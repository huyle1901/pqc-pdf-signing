"""Shared fixtures for the browser tests: a live demo server and a headless Chromium.

The tests are skipped automatically when Playwright's Chromium is not installed
(install with: uv run playwright install chromium).
"""

from __future__ import annotations

import socket
import threading
import time

import pytest
import uvicorn

from pqc_sign.web.app import create_app


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    port = _free_port()
    config = uvicorn.Config(
        create_app(tmp_path_factory.mktemp("ui")), host="127.0.0.1", port=port, log_level="error"
    )
    srv = uvicorn.Server(config)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while not srv.started:
        if time.time() > deadline:
            pytest.fail("demo server did not start")
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/"
    srv.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def browser():
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch(headless=True)
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"Playwright Chromium not available: {e}")
        yield b
        b.close()
