"""Drive the demo UI through the whole story and save screenshots for visual review.

Usage:
    uv run pqc-pdf ui --no-open --port 8799 &
    uv run python scripts/ui_screenshots.py --url http://127.0.0.1:8799/
Covers Why now, the whole story, stage mode, Compare, the three Inside tabs and the Results view
(top, scrolled to the charts and to the standards table, and in stage mode) at three viewports.
Screenshots go to results/ui-screenshots/ (gitignored).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.e2e._helpers import settle  # noqa: E402  one shared "no animation running" wait

OUT = Path(__file__).resolve().parents[1] / "results" / "ui-screenshots"
VIEWPORTS = {"1280x720": (1280, 720), "1920x1080": (1920, 1080), "390x844": (390, 844)}


def click(page: Page, text: str) -> None:
    page.get_by_role("button", name=text).click()
    page.wait_for_function("document.body.getAttribute('aria-busy') === 'false'")


def verdict_done(page: Page) -> None:
    """Wait for the verdict motion: the class is set on the demo view, then removed again."""
    page.wait_for_selector("#view-demo.stamp", state="attached")
    page.wait_for_selector("#view-demo:not(.stamp)", state="attached")
    settle(page)


def lab_idle(page: Page, panel: str) -> None:
    page.wait_for_function(
        f"document.getElementById('{panel}').getAttribute('aria-busy') === 'false'"
    )


def story(page: Page, url: str, tag: str, algorithm: str) -> list[str]:
    seals = []
    page.request.post(url + "api/reset")
    page.goto(url)
    page.wait_for_load_state("networkidle")
    page.evaluate("localStorage.removeItem('pqc-notary-stage')")
    settle(page)
    page.screenshot(path=OUT / f"{tag}-00-whynow.png", full_page=True)
    page.get_by_role("button", name="Start the demo").click()
    page.screenshot(path=OUT / f"{tag}-0-empty.png", full_page=True)
    click(page, "Create sample contract")
    page.select_option("#algorithm", algorithm)
    click(page, "Generate Alice's key")
    click(page, "Sign as Alice")
    click(page, "Verify as Bob")
    seals.append(page.inner_text("#seal-label"))
    verdict_done(page)
    page.screenshot(path=OUT / f"{tag}-1-valid.png", full_page=True)
    stage(page, tag)
    click(page, "Change 1,000,000 to 9,000,000")
    click(page, "Verify as Bob")
    seals.append(page.inner_text("#seal-label"))
    verdict_done(page)
    page.screenshot(path=OUT / f"{tag}-2-invalid.png", full_page=True)
    click(page, "Forge and re-sign as Mallory")
    click(page, "Verify as Bob")
    seals.append(page.inner_text("#seal-label"))
    verdict_done(page)
    page.screenshot(path=OUT / f"{tag}-3-untrusted.png", full_page=True)
    click(page, "Shadow update as Mallory")
    click(page, "Verify as Bob")
    seals.append(page.inner_text("#seal-label"))
    verdict_done(page)
    page.screenshot(path=OUT / f"{tag}-4-shadow.png", full_page=True)
    click(page, "Inject a signing fault")
    page.locator("#fault-result").scroll_into_view_if_needed()
    page.screenshot(path=OUT / f"{tag}-5-fault.png", full_page=True)
    page.get_by_role("button", name="Compare algorithms").click()
    click(page, "Run comparison")
    page.screenshot(path=OUT / f"{tag}-6-compare.png", full_page=True)
    inside(page, tag)
    return seals


def stage(page: Page, tag: str) -> None:
    """Stage mode (presenting) on the VALID verdict, with and without the report drawer."""
    page.keyboard.press("s")
    settle(page)
    page.screenshot(path=OUT / f"{tag}-1s-stage.png")
    page.get_by_role("button", name="Show report").click()
    page.screenshot(path=OUT / f"{tag}-1s-stage-report.png")
    page.get_by_role("button", name="Close report").click()
    page.keyboard.press("s")


def inside(page: Page, tag: str) -> None:
    """The three tabs of the Inside view, with real runs (the hypertree after its animation)."""
    page.get_by_role("button", name="Inside the algorithm").click()
    page.select_option("#mldsa-alg", "ML-DSA-44")
    page.get_by_role("button", name="Sign with the reference implementation").click()
    lab_idle(page, "panel-mldsa")
    settle(page)
    page.screenshot(path=OUT / f"{tag}-7-mldsa.png", full_page=True)

    page.get_by_role("tab", name="SLH-DSA lab").click()
    for name, alg, flip in (
        ("8-slhdsa-128f", "SLH-DSA-SHA2-128f", ""),
        ("9-slhdsa-flip", "SLH-DSA-SHA2-128f", "layer:5"),
        ("10-slhdsa-128s", "SLH-DSA-SHA2-128s", ""),
    ):
        page.select_option("#slhdsa-alg", alg)
        page.select_option("#slhdsa-flip", flip)
        page.get_by_role("button", name="Sign with liboqs and trace").click()
        lab_idle(page, "panel-slhdsa")
        page.wait_for_selector("#slhdsa-result svg.hypertree.drawn")
        settle(page)
        page.screenshot(path=OUT / f"{tag}-{name}.png", full_page=True)

    page.get_by_role("tab", name="PDF anatomy").click()
    lab_idle(page, "panel-anatomy")
    page.select_option("#anatomy-doc", "shadowed")
    lab_idle(page, "panel-anatomy")
    page.locator("#anatomy-result .seg.k-appended").focus()
    settle(page)
    page.screenshot(path=OUT / f"{tag}-11-anatomy.png", full_page=True)


def results(page: Page, url: str, tag: str) -> None:
    """The Results view of the default run: its top, two scrolled positions and stage mode."""
    page.goto(url + "#results")
    page.wait_for_load_state("networkidle")
    page.wait_for_function(
        "document.querySelector('#view-results').getAttribute('aria-busy') === 'false'"
        " && document.querySelector('#view-results').dataset.run"
    )
    settle(page)
    page.screenshot(path=OUT / f"{tag}-12-results-top.png")
    page.locator("#chart-size-speed .mark").nth(4).focus()
    page.locator("#chart-size-speed").scroll_into_view_if_needed()
    page.screenshot(path=OUT / f"{tag}-13-results-scatter.png")
    page.locator("#chart-rejections").evaluate("e => e.scrollIntoView({block: 'start'})")
    page.screenshot(path=OUT / f"{tag}-14-results-scrolled.png")
    page.locator("#chart-filesize .table-toggle").click()
    page.locator("#chart-filesize").evaluate("e => e.scrollIntoView({block: 'start'})")
    page.screenshot(path=OUT / f"{tag}-15-results-filesize.png")
    page.locator("#standards").evaluate("e => e.scrollIntoView({block: 'start'})")
    page.screenshot(path=OUT / f"{tag}-16-results-standards.png")
    page.keyboard.press("s")
    page.evaluate("scrollTo(0, 0)")
    settle(page)
    page.screenshot(path=OUT / f"{tag}-17-results-stage.png")
    page.keyboard.press("s")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8765/")
    parser.add_argument("--algorithm", default="ML-DSA-65")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        for tag, (w, h) in VIEWPORTS.items():
            page = browser.new_page(viewport={"width": w, "height": h})
            errors: list[str] = []
            page.on("console", lambda m, e=errors: e.append(m.text) if m.type == "error" else None)
            seals = story(page, args.url, tag, args.algorithm)
            results(page, args.url, tag)
            print(f"{tag}: seals={seals} console_errors={errors}")
            page.close()
        browser.close()
    print(f"screenshots in {OUT}")


if __name__ == "__main__":
    main()
