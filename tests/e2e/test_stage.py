"""End-to-end tests of stage mode and the keyboard shortcuts."""

from __future__ import annotations

import pytest

from ._helpers import idle, open_demo, watch

pytest.importorskip("playwright.sync_api")


def _load(browser, server, size=(1280, 720)):
    page = browser.new_page(viewport={"width": size[0], "height": size[1]})
    errors, foreign = watch(page)
    page.request.post(server + "api/reset")  # every test starts from a clean story
    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
    page.wait_for_function("ui.state && ui.state.steps_done.length === 0")
    return page, errors, foreign


def _sign_state(page) -> str:
    return page.evaluate("ui.state.steps_done.join(',')")


def _to_valid(page) -> None:
    for _ in range(3):
        page.keyboard.press("Space")
        idle(page)
    page.keyboard.press("v")
    idle(page)
    page.wait_for_function("document.querySelector('#seal-label').textContent === 'VALID'")


def test_shortcuts_drive_story(server, browser):
    page, errors, foreign = _load(browser, server)
    page.keyboard.press("Space")
    idle(page)
    assert _sign_state(page) == "contract"
    page.keyboard.press("ArrowRight")
    idle(page)
    assert _sign_state(page) == "contract,key"
    page.keyboard.press("Space")
    idle(page)
    assert page.get_attribute('[data-doc="signed"]', "aria-selected") == "true"
    page.keyboard.press("v")
    idle(page)
    assert page.inner_text("#seal-label") == "VALID"
    page.keyboard.press("1")
    assert page.get_attribute('[data-doc="original"]', "aria-selected") == "true"
    page.keyboard.press("2")
    assert page.get_attribute('[data-doc="signed"]', "aria-selected") == "true"
    page.keyboard.press("ArrowLeft")
    assert page.get_attribute('[data-doc="original"]', "aria-selected") == "true"
    # tabs that do not exist yet are ignored
    page.keyboard.press("5")
    assert page.get_attribute('[data-doc="original"]', "aria-selected") == "true"
    page.keyboard.press("Space")  # tamper
    idle(page)
    page.keyboard.press("Space")  # forge
    idle(page)
    page.keyboard.press("Space")  # shadow
    idle(page)
    for key, doc in zip("34", ("tampered", "forged"), strict=True):
        page.keyboard.press(key)
        assert page.get_attribute(f'[data-doc="{doc}"]', "aria-selected") == "true"
    page.keyboard.press("5")
    assert page.get_attribute('[data-doc="shadowed"]', "aria-selected") == "true"
    page.keyboard.press("c")
    assert page.locator("#view-compare").is_visible()
    page.keyboard.press("i")
    assert page.locator("#view-inside").is_visible()
    page.keyboard.press("w")
    assert page.locator("#view-whynow").is_visible()
    page.keyboard.press("Space")  # not on the live demo view: nothing happens
    idle(page)
    assert page.locator("#view-whynow").is_visible()
    assert errors == [] and foreign == []
    page.close()


def test_shortcuts_ignored_in_inputs(server, browser):
    page, _, _ = _load(browser, server)
    before = _sign_state(page)
    page.keyboard.press("i")
    page.fill("#mldsa-msg", "")
    page.focus("#mldsa-msg")
    page.keyboard.type("v r s 1 c w")
    assert page.input_value("#mldsa-msg") == "v r s 1 c w"
    assert page.locator("#view-inside").is_visible()
    assert not page.evaluate("document.body.classList.contains('stage')")
    page.keyboard.press("w")  # focus leaves the field only by blur: still ignored
    assert page.locator("#view-inside").is_visible()
    page.get_by_role("button", name="Live demo").click()
    assert _sign_state(page) == before
    page.close()


def test_modifier_keys_ignored(server, browser):
    page, _, _ = _load(browser, server)
    for combo in ("Control+s", "Meta+s", "Alt+s", "Control+c", "Control+w", "Alt+1"):
        page.keyboard.press(combo)
    assert not page.evaluate("document.body.classList.contains('stage')")
    assert _sign_state(page) == ""
    assert page.locator("#view-demo").is_visible()
    page.close()


def test_overlay_lists_every_action(server, browser):
    page, errors, _ = _load(browser, server)
    page.keyboard.press("Shift+?")
    dialog = page.locator("dialog#shortcuts")
    assert dialog.is_visible()
    table = page.evaluate("KEY_ACTIONS.map(a => a.id)")
    rows = page.locator("dialog#shortcuts [data-action-id]")
    assert rows.evaluate_all("els => els.map(e => e.dataset.actionId)") == table
    assert len(table) == len(set(table)) >= 10
    for label in page.evaluate("KEY_ACTIONS.map(a => a.label)"):
        assert label in dialog.inner_text()
    # focus is trapped inside the dialog and Escape closes it and returns focus
    for _ in range(4):
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.closest('dialog') !== null")
    page.keyboard.press("Escape")
    assert not dialog.is_visible()
    assert page.evaluate("document.activeElement.closest('dialog')") is None
    # keyboard hints live in the overlay only
    assert page.locator("kbd").evaluate_all("els => els.every(e => e.closest('dialog'))")
    assert errors == []
    page.close()


def test_stage_mode_layout_1280x720(server, browser):
    page, errors, foreign = _load(browser, server)
    page.keyboard.press("s")
    assert page.evaluate("document.body.classList.contains('stage')")
    assert page.get_attribute("#stage-toggle", "aria-pressed") == "true"
    _to_valid(page)
    box = page.evaluate(
        """() => {
          const r = (s) => document.querySelector(s).getBoundingClientRect();
          const b = document.querySelector('.step.current button:not(:disabled)')
            .getBoundingClientRect();
          const s = r('#seal');
          return {w: innerWidth, h: innerHeight, b: [b.top, b.bottom, b.left, b.right],
                  s: [s.top, s.bottom, s.left, s.right],
                  scroll: document.documentElement.scrollHeight};
        }"""
    )
    for top, bottom, left, right in (box["b"], box["s"]):
        assert top >= 0 and bottom <= box["h"] and left >= 0 and right <= box["w"]
    assert box["scroll"] <= box["h"]
    assert page.locator(".report").is_hidden()
    page.get_by_role("button", name="Show report").click()
    assert page.locator(".report").is_visible()
    page.keyboard.press("Escape")
    assert not page.evaluate("document.body.classList.contains('stage')")
    assert errors == [] and foreign == []
    page.close()


def test_reset_needs_confirmation(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("Space")
    idle(page)
    assert _sign_state(page) == "contract"
    page.keyboard.press("r")
    assert "Press R again to start over" in page.inner_text("#toast")
    assert _sign_state(page) == "contract"
    page.wait_for_selector("#toast", state="hidden", timeout=6000)
    page.keyboard.press("r")  # the confirmation expired: this is a first press again
    assert _sign_state(page) == "contract"
    page.keyboard.press("r")
    page.wait_for_function("ui.state.steps_done.length === 0")
    assert page.locator("#toast").is_hidden()
    page.close()


def test_stage_persists_across_reload(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("s")
    page.reload()
    page.wait_for_load_state("networkidle")
    assert page.evaluate("document.body.classList.contains('stage')")
    assert page.get_attribute("#stage-toggle", "aria-pressed") == "true"
    page.keyboard.press("s")
    page.reload()
    page.wait_for_load_state("networkidle")
    assert not page.evaluate("document.body.classList.contains('stage')")
    page.close()


def test_space_does_not_scroll(server, browser):
    page, _, _ = _load(browser, server, size=(1000, 500))
    page.evaluate("window.scrollTo(0, 0)")
    page.keyboard.press("Space")
    idle(page)
    assert _sign_state(page) == "contract"
    assert page.evaluate("window.scrollY") == 0
    page.close()
