"""End-to-end test of the demo UI in a real (headless) Chromium via Playwright.

Skipped automatically when Playwright's Chromium is not installed
(install with: uv run playwright install chromium).
"""

from __future__ import annotations

import socket
import threading
import time
from urllib.parse import urlparse

import pytest
import uvicorn

from pqc_sign.web.app import create_app

playwright = pytest.importorskip("playwright.sync_api")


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
    with playwright.sync_playwright() as p:
        try:
            b = p.chromium.launch(headless=True)
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"Playwright Chromium not available: {e}")
        yield b
        b.close()


def _idle(page) -> None:
    page.wait_for_function("document.body.getAttribute('aria-busy') === 'false'")


def _click(page, name: str) -> None:
    page.get_by_role("button", name=name).click()
    _idle(page)


def test_full_story(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    console_errors: list[str] = []
    foreign_requests: list[str] = []
    page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
    page.on(
        "request",
        lambda r: (
            foreign_requests.append(r.url)
            if urlparse(r.url).hostname not in ("127.0.0.1", None) and not r.url.startswith("data:")
            else None
        ),
    )

    page.goto(server)
    page.wait_for_load_state("networkidle")
    # nothing is possible before a contract exists
    assert page.get_by_role("button", name="Sign as Alice").is_disabled()
    assert page.get_by_role("button", name="Verify as Bob").is_disabled()

    _click(page, "Create sample contract")
    page.wait_for_selector("#page-text .page")
    assert "1,000,000" in page.inner_text("#page-text")

    page.select_option("#algorithm", "ML-DSA-65")
    _click(page, "Generate Alice's key")
    assert "certified by the CA" in page.inner_text("#trust-list")

    _click(page, "Sign as Alice")
    assert page.get_attribute('[data-doc="signed"]', "aria-selected") == "true"
    assert "3,309 B" in page.inner_text("#sign-facts")

    _click(page, "Verify as Bob")
    assert page.inner_text("#seal-label") == "VALID"
    assert page.get_attribute("#seal", "data-status") == "VALID"
    assert page.locator("#verify-checks li.pass").count() == 3
    assert "Alice (certified)" in page.inner_text("#verify-facts")
    assert "Notary CA" in page.inner_text("#trust-list")

    # buttons are disabled while a request is in flight
    page.get_by_role("button", name="Change 1,000,000 to 9,000,000").click()
    _idle(page)
    page.wait_for_selector("#page-text mark.changed")
    assert page.inner_text("#page-text mark.changed") == "9,000,000"

    _click(page, "Verify as Bob")
    assert page.inner_text("#seal-label") == "INVALID SIGNATURE"
    assert page.locator("#verify-checks li.fail").count() == 1
    assert "Content unchanged" in page.inner_text("#verify-checks li.fail")

    _click(page, "Forge and re-sign as Mallory")
    _click(page, "Verify as Bob")
    assert page.inner_text("#seal-label") == "UNTRUSTED SIGNER"
    assert "no certificate" in page.inner_text("#trust-list")
    assert "Signer trusted" in page.inner_text("#verify-checks li.fail")

    # switching back to the signed document hides the seal of another document
    page.click('[data-doc="signed"]')
    assert page.is_hidden("#seal")

    page.get_by_role("button", name="Compare algorithms").click()
    _click(page, "Run comparison")
    rows = page.locator("#compare-table tbody tr")
    assert rows.count() == 15
    assert "49,856 B" in page.inner_text("#compare-table")

    assert console_errors == []
    assert foreign_requests == []
    page.close()


def test_buttons_disabled_while_busy(server, browser):
    page = browser.new_page()
    page.goto(server)
    page.wait_for_load_state("networkidle")
    # Delay every API call inside the page (never block Playwright itself), then read the
    # busy state in the same tick as the click, so the check cannot race the response.
    page.evaluate(
        """() => {
            const original = window.fetch;
            window.fetch = (...args) =>
                new Promise((resolve) => setTimeout(() => resolve(original(...args)), 800));
        }"""
    )
    page.get_by_role("button", name="Create sample contract").click()
    busy, disabled = page.evaluate(
        """() => [document.body.getAttribute('aria-busy'),
                  document.querySelector('[data-action=contract]').disabled]"""
    )
    assert busy == "true" and disabled is True
    _idle(page)
    assert page.get_by_role("button", name="Create sample contract").is_enabled()
    page.close()


def test_out_of_order_error_is_shown_inline(server, browser):
    page = browser.new_page()
    page.goto(server)
    page.wait_for_load_state("networkidle")
    _click(page, "Start over")
    # Upload a non-PDF: the error must appear under step 1, not as a crash
    page.set_input_files(
        "#upload", files=[{"name": "notes.pdf", "mimeType": "application/pdf", "buffer": b"hi"}]
    )
    _idle(page)
    page.wait_for_function(
        "document.querySelector('.step[data-step=contract] .error').textContent.length > 0"
    )
    assert "not a PDF" in page.inner_text('.step[data-step="contract"] .error')
    page.close()
