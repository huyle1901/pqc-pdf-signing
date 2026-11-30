"""Small page helpers shared by the browser tests."""

from __future__ import annotations

from urllib.parse import urlparse


def idle(page) -> None:
    """Wait until the demo story has no request in flight."""
    page.wait_for_function("document.body.getAttribute('aria-busy') === 'false'")


def settle(page) -> None:
    """Wait until no CSS animation runs (fade-ins distort measured colours and screenshots)."""
    page.wait_for_function(
        "document.getAnimations().every(a => a.playState !== 'running')", timeout=10_000
    )


def open_demo(page) -> None:
    """The page opens on "Why now": switch to the live demo story."""
    page.get_by_role("button", name="Live demo").click()


def click(page, name: str) -> None:
    page.get_by_role("button", name=name).click()
    idle(page)


def watch(page) -> tuple[list[str], list[str]]:
    """Collect console errors and requests to any host other than the local demo server."""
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
    return console_errors, foreign_requests
