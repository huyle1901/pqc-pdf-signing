"""End-to-end test of the demo story in a real (headless) Chromium via Playwright.

Fixtures live in conftest.py; skipped automatically when Chromium is not installed.
"""

from __future__ import annotations

import pytest

from ._helpers import click as _click
from ._helpers import idle as _idle
from ._helpers import open_demo, watch

pytest.importorskip("playwright.sync_api")


def test_full_story(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    console_errors, foreign_requests = watch(page)

    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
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
    assert rows.count() == 16
    assert "49,856 B" in page.inner_text("#compare-table")

    assert console_errors == []
    assert foreign_requests == []
    page.close()


def test_buttons_disabled_while_busy(server, browser):
    page = browser.new_page()
    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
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
    open_demo(page)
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


def test_ecdsa_size_is_the_same_number_everywhere(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
    picker = page.locator("#algorithm option[value='ECDSA-P256']").inner_text()
    assert "≤ 72 B" in picker

    _click(page, "Create sample contract")
    page.select_option("#algorithm", "ML-DSA-65")
    _click(page, "Generate Alice's key")
    _click(page, "Sign as Alice")
    _click(page, "Verify as Bob")
    card = page.inner_text("#size-compare")
    assert "ECDSA-P256" in card and "≤ 72 B" in card
    page.close()


def test_story_labels_follow_the_document(server, browser, tmp_path):
    from pqc_sign.fixtures import make_synthetic_pdf

    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
    page.get_by_role("button", name="Create sample contract").click()
    _idle(page)
    assert page.get_by_role("button", name="Change 1,000,000 to 9,000,000").count() == 1
    assert "edits the amount" in page.inner_text("[data-step=forge]")

    pdf = make_synthetic_pdf(tmp_path / "u.pdf", 20_000)
    page.set_input_files("#upload", str(pdf))
    _idle(page)
    assert page.get_by_role("button", name="Flip one byte of the signed content").count() == 1
    assert page.get_by_role("button", name="Change 1,000,000 to 9,000,000").count() == 0
    forge = page.inner_text("[data-step=forge]")
    assert "changes a byte of the signed content" in forge and "amount" not in forge
    assert "1,000,000" not in page.inner_text("[data-step=tamper]")
    page.locator("[data-view=compare]").click()
    assert page.inner_text("#compare-title") == "Every algorithm on this document"
