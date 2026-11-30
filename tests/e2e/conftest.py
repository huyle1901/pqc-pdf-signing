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


def _start(app):
    """Run ``app`` on a free local port in a thread; returns (base URL, stop function)."""
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while not srv.started:
        if time.time() > deadline:
            pytest.fail("demo server did not start")
        time.sleep(0.05)

    def stop() -> None:
        srv.should_exit = True
        thread.join(timeout=5)

    return f"http://127.0.0.1:{port}/", stop


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    url, stop = _start(create_app(tmp_path_factory.mktemp("ui")))
    yield url
    stop()


@pytest.fixture
def results_server(tmp_path_factory):
    """Start a demo server that reads benchmark results from a given directory."""
    stops = []

    def serve(results_dir) -> str:
        url, stop = _start(create_app(tmp_path_factory.mktemp("ui"), results_dir=results_dir))
        stops.append(stop)
        return url

    yield serve
    for stop in stops:
        stop()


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
