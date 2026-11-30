"""Browser test of the sample-document picker (story step 1)."""

from __future__ import annotations

import pytest

from ._helpers import idle, watch

pytest.importorskip("playwright.sync_api")


def test_sample_picker_story(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    console_errors, foreign_requests = watch(page)
    page.goto(server)
    page.wait_for_load_state("networkidle")
    assert page.get_by_text("Sample data", exact=True).is_visible()
    assert page.locator("#recording-badge").is_hidden()

    page.select_option("#sample", "report")
    idle(page)
    page.wait_for_selector("#page-text .page")
    assert page.inner_text("#doc-meta").startswith("Sample: ")
    assert "Quarterly" in page.inner_text("#doc-meta")

    page.select_option("#sample", "signed")
    idle(page)
    page.get_by_role("button", name="Verify as Bob").click()
    idle(page)
    assert page.inner_text("#seal-label") != "VALID"

    page.select_option("#sample", "not-a-pdf")
    idle(page)
    assert "not a PDF" in page.inner_text("[data-step=contract] .error")
    assert page.input_value("#sample") == ""  # picker returns to its prompt

    assert console_errors == [] or all("400" in e for e in console_errors)
    assert foreign_requests == []
    page.close()
