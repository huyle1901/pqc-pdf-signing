"""End-to-end tests of stage mode and the keyboard shortcuts."""

from __future__ import annotations

import pytest

from ._helpers import idle, open_demo, watch

pytest.importorskip("playwright.sync_api")


def _load(browser, server, size=(1280, 720), clock=False):
    page = browser.new_page(viewport={"width": size[0], "height": size[1]})
    errors, foreign = watch(page)
    if clock:
        page.clock.install()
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


def _assert_in_viewport(page) -> None:
    box = page.evaluate(
        """() => {
          const rect = (n) => {
            const r = n.getBoundingClientRect();
            return [r.top, r.bottom, r.left, r.right];
          };
          const buttons = [...document.querySelectorAll('.step.current button:not(:disabled)')];
          return {w: innerWidth, h: innerHeight, buttons: buttons.map(rect),
                  seal: rect(document.querySelector('#seal')),
                  scroll: document.documentElement.scrollHeight};
        }"""
    )
    assert box["buttons"]
    for top, bottom, left, right in [*box["buttons"], box["seal"]]:
        assert top >= 0 and bottom <= box["h"] and left >= 0 and right <= box["w"]
    assert box["scroll"] <= box["h"]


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
    _assert_in_viewport(page)
    # the two-button "attacks" step is the tallest: it must fit as well
    for _ in range(2):
        page.keyboard.press("Space")  # tamper, forge
        idle(page)
    page.keyboard.press("2")  # back to the signed document: its VALID seal shows
    assert page.evaluate("document.querySelector('.step.current').dataset.step") == "scenes"
    _assert_in_viewport(page)
    assert page.locator(".report").is_hidden()
    page.get_by_role("button", name="Show report").click()
    assert page.locator(".report").is_visible()
    page.keyboard.press("Escape")
    assert not page.evaluate("document.body.classList.contains('stage')")
    assert errors == [] and foreign == []
    page.close()


def test_reset_needs_confirmation(server, browser):
    page, _, _ = _load(browser, server, clock=True)
    page.keyboard.press("Space")
    idle(page)
    assert _sign_state(page) == "contract"
    page.keyboard.press("r")
    assert "Press R again to start over" in page.inner_text("#toast")
    assert _sign_state(page) == "contract"
    page.clock.fast_forward(3500)
    assert page.locator("#toast").is_hidden()
    page.keyboard.press("r")  # the confirmation expired: this is a first press again
    assert _sign_state(page) == "contract"
    page.keyboard.press("r")
    page.wait_for_function("ui.state.steps_done.length === 0")
    assert page.locator("#toast").is_hidden()
    page.close()


def test_reset_confirmation_is_cancelled_by_other_actions(server, browser):
    page, _, _ = _load(browser, server, clock=True)
    page.keyboard.press("Space")
    idle(page)
    page.keyboard.press("r")
    page.keyboard.press("w")  # leaving the view cancels the pending confirmation
    assert page.locator("#toast").is_hidden()
    page.get_by_role("button", name="Live demo").click()
    page.keyboard.press("r")  # a new first press, not a confirmation
    assert _sign_state(page) == "contract"
    page.keyboard.press("1")  # another handled key cancels it too
    assert page.locator("#toast").is_hidden()
    page.keyboard.press("r")
    assert _sign_state(page) == "contract"
    page.get_by_role("button", name="Start over").click()  # the button cancels and resets
    page.wait_for_function("ui.state.steps_done.length === 0")
    assert page.locator("#toast").is_hidden()
    page.keyboard.press("r")
    page.keyboard.press("r")
    page.wait_for_function("ui.state.steps_done.length === 0")
    page.close()


def test_reset_ignored_while_busy(server, browser):
    page, _, _ = _load(browser, server)
    page.evaluate("ui.busy = true")
    page.keyboard.press("r")
    assert page.locator("#toast").is_hidden()
    page.evaluate("ui.busy = false")
    page.close()


def test_space_after_mouse_click_advances_the_story(server, browser):
    page, _, _ = _load(browser, server)
    page.get_by_role("button", name="Stage", exact=True).click()
    page.keyboard.press("Space")
    idle(page)
    assert page.evaluate("document.body.classList.contains('stage')")
    assert _sign_state(page) == "contract"
    page.get_by_role("button", name="Shortcuts").click()
    page.get_by_role("button", name="Close").click()
    page.keyboard.press("Space")
    idle(page)
    assert page.locator("dialog#shortcuts").is_hidden()
    assert _sign_state(page) == "contract,key"
    page.click('[data-doc="original"]')
    page.keyboard.press("Space")
    idle(page)
    assert _sign_state(page) == "contract,key,sign"
    page.close()


def test_space_activates_a_keyboard_focused_button(server, browser):
    page, _, _ = _load(browser, server)
    for _ in range(40):
        page.keyboard.press("Tab")
        if page.evaluate("document.activeElement.id") == "stage-toggle":
            break
    assert page.evaluate("document.activeElement.id") == "stage-toggle"
    page.keyboard.press("Space")
    assert page.evaluate("document.body.classList.contains('stage')")
    assert _sign_state(page) == ""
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


def test_stage_shows_errors_from_any_step(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("s")
    page.select_option("#sample", "not-a-pdf")
    page.get_by_role("button", name="Load sample").click()
    idle(page)
    banner = page.locator("#stage-error")
    page.wait_for_function("document.querySelector('#stage-error').textContent.length > 0")
    assert banner.is_visible()
    assert "not a PDF" in banner.inner_text()
    # the same message is not shown twice
    assert page.locator("[data-step=contract] .error").is_hidden()
    # an error from a step that is no longer the current one is visible too
    page.evaluate("showError('sign', 'Sign first, please.')")
    assert banner.is_visible() and "Sign first" in banner.inner_text()
    page.keyboard.press("s")  # leaving stage mode: inline errors take over
    assert banner.is_hidden()
    page.close()


def test_stage_explains_the_disabled_shadow_button(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("s")
    page.select_option("#sample", "report")
    page.get_by_role("button", name="Load sample").click()
    idle(page)
    page.keyboard.press("Space")  # key
    idle(page)
    page.keyboard.press("Space")  # sign
    idle(page)
    page.keyboard.press("v")
    idle(page)
    for _ in range(2):
        page.keyboard.press("Space")  # tamper, forge
        idle(page)
    assert page.locator("#shadow-hint").is_visible()
    page.close()


def test_a_held_key_acts_once(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.down("Space")
    page.keyboard.down("Space")  # auto-repeat of the held key
    page.keyboard.down("Space")
    page.keyboard.up("Space")
    idle(page)
    assert _sign_state(page) == "contract"
    page.keyboard.down("r")
    page.keyboard.down("r")  # holding R must not confirm the reset
    page.keyboard.up("r")
    assert "Press R again" in page.inner_text("#toast")
    assert _sign_state(page) == "contract"
    page.close()


def test_focus_follows_the_view_in_stage_mode(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("s")
    for key, title in (
        ("w", "whynow-title"),
        ("d", "demo-title"),
        ("c", "compare-title"),
        ("i", "inside-title"),
        ("b", "results-title"),
    ):
        page.keyboard.press(key)
        assert page.evaluate("document.activeElement.id") == title
        reachable = page.evaluate(
            """() => {
              const n = document.activeElement, s = getComputedStyle(n);
              return s.display !== 'none' && s.visibility !== 'hidden'
                && n.getClientRects().length > 0 && n.closest('[hidden]') === null;
            }"""
        )
        assert reachable
    page.close()


def _tab_to(page, selector: str) -> None:
    """Move focus with the Tab key (so Space and arrows behave as for a keyboard user)."""
    for _ in range(60):
        page.keyboard.press("Tab")
        if page.evaluate(f"document.activeElement.matches('{selector}')"):
            return
    raise AssertionError(f"could not Tab to {selector}")


def test_space_scrolls_a_keyboard_focused_text_region(server, browser):
    page, _, _ = _load(browser, server, size=(1280, 720))
    page.select_option("#sample", "report")  # six pages: the text region overflows
    page.get_by_role("button", name="Load sample").click()
    idle(page)
    page.wait_for_selector("#page-text .page")
    _tab_to(page, "#page-text")
    assert page.evaluate("document.querySelector('#page-text').scrollTop") == 0
    page.keyboard.press("Space")  # native: scrolls the region, the story stays
    page.wait_for_function("document.querySelector('#page-text').scrollTop > 0")  # may ease in
    assert _sign_state(page) == "contract"
    page.click("body", position={"x": 5, "y": 400})  # focus leaves: Space is a story key again
    page.keyboard.press("Space")
    idle(page)
    assert _sign_state(page) == "contract,key"
    page.close()


def test_space_leaves_a_focused_attempts_table_to_the_browser(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("i")
    page.get_by_role("button", name="Sign with the reference implementation").click()
    page.wait_for_selector("#mldsa-result .table-scroll")
    page.wait_for_function(
        "document.getElementById('panel-mldsa').getAttribute('aria-busy') === 'false'"
    )
    _tab_to(page, ".table-scroll")
    # a listener added after the shortcut handler sees whether it claimed the key
    page.evaluate(
        "window.__claimed = null;"
        "document.addEventListener('keydown', (e) => { window.__claimed = e.defaultPrevented; });"
    )
    page.keyboard.press("Space")
    assert page.evaluate("window.__claimed") is False
    page.close()


def test_arrows_move_between_document_tabs(server, browser):
    page, _, _ = _load(browser, server)
    for _ in range(3):
        page.keyboard.press("Space")  # contract, key, sign
        idle(page)
    assert _sign_state(page) == "contract,key,sign"
    _tab_to(page, '[data-doc="signed"]')
    page.keyboard.press("ArrowLeft")
    assert page.evaluate("document.activeElement.dataset.doc") == "original"
    assert page.get_attribute('[data-doc="original"]', "aria-selected") == "true"
    page.keyboard.press("ArrowRight")  # the next tab, not the next story step
    assert page.evaluate("document.activeElement.dataset.doc") == "signed"
    assert _sign_state(page) == "contract,key,sign"
    page.close()


def test_leaving_fullscreen_keeps_stage_mode(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("s")
    page.wait_for_function("document.fullscreenElement !== null", timeout=3000)
    page.evaluate(  # what Esc does in a real browser; wait until the change event was handled
        """new Promise((done) => {
          const settle = () => setTimeout(done, 100);
          document.addEventListener("fullscreenchange", settle, { once: true });
          document.exitFullscreen();
        })"""
    )
    assert page.evaluate("document.fullscreenElement === null")
    assert page.evaluate("document.body.classList.contains('stage')")
    page.keyboard.press("s")
    assert not page.evaluate("document.body.classList.contains('stage')")
    page.close()


def test_escape_with_the_overlay_open_closes_only_the_overlay(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("s")
    page.keyboard.press("?")
    assert page.locator("dialog#shortcuts").is_visible()
    page.keyboard.press("Escape")
    assert not page.locator("dialog#shortcuts").is_visible()
    assert page.evaluate("document.body.classList.contains('stage')")
    page.close()


def test_space_skips_the_unavailable_shadow_scene(server, browser):
    page, _, _ = _load(browser, server)
    page.select_option("#sample", "report")
    page.get_by_role("button", name="Load sample").click()
    idle(page)
    for _ in range(2):
        page.keyboard.press("Space")  # key, sign
        idle(page)
    page.keyboard.press("v")
    idle(page)
    for _ in range(2):
        page.keyboard.press("Space")  # tamper, forge
        idle(page)
    page.keyboard.press("2")
    assert page.evaluate("document.querySelector('.step.current').dataset.step") == "scenes"
    assert page.locator("[data-action=shadow]").is_disabled()
    page.keyboard.press("Space")  # the shadow scene is not available: the fault runs instead
    idle(page)
    assert page.locator("#fault-result").is_visible()
    page.close()


def test_toast_stays_rendered_so_screen_readers_announce_it(server, browser):
    page, _, _ = _load(browser, server, clock=True)
    assert page.evaluate(
        "(() => { const t = document.querySelector('#toast'); "
        "return !t.hidden && getComputedStyle(t).display !== 'none' && t.textContent === ''; })()"
    )
    assert page.locator("#toast").is_hidden()  # empty: nothing to see
    page.keyboard.press("r")
    page.wait_for_function("document.querySelector('#toast').textContent !== ''")
    assert page.locator("#toast").is_visible()
    page.close()


def test_own_hash_update_does_not_cancel_the_reset_confirm(server, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    page.goto(server)
    page.wait_for_load_state("networkidle")
    page.get_by_role("button", name="Live demo").click()
    page.keyboard.press("r")
    confirm = "Press R again to start over"
    assert page.locator("#toast").text_content() == confirm
    # A hashchange for the view already shown (what goToView's own hash update causes) is a
    # no-op; dispatching it here makes the ordering deterministic instead of timing-dependent.
    page.evaluate("window.dispatchEvent(new HashChangeEvent('hashchange'))")
    assert page.locator("#toast").text_content() == confirm
    page.get_by_role("button", name="Compare algorithms").click()  # a real view change cancels
    assert page.locator("#toast").text_content() == ""
    page.close()


def test_back_navigation_cancels_a_pending_reset_confirm(server, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    page.goto(server)
    page.wait_for_load_state("networkidle")
    page.get_by_role("button", name="Live demo").click()
    page.keyboard.press("r")
    assert page.locator("#toast").text_content() == "Press R again to start over"
    page.go_back()
    page.wait_for_function("document.querySelector('#toast').textContent === ''")
    page.close()


def test_long_recording_notice_cannot_push_the_controls_off_screen(server, browser):
    page, _, _ = _load(browser, server, size=(1280, 720))
    page.keyboard.press("s")
    notice = "; ".join(f"regenerated alice-ML-DSA-{n} (file was unreadable)" for n in range(8))
    page.evaluate(
        "(n) => { ui.state.recording = true; ui.state.recording_notice = n; render(); }", notice
    )
    badge = page.locator("#recording-badge")
    assert badge.is_visible()
    assert badge.get_attribute("title") == f"Recording keys: {notice}"
    for name in ("Stage", "Shortcuts", "Start over"):
        box = page.get_by_role("button", name=name, exact=True).bounding_box()
        assert box is not None and box["x"] >= 0 and box["x"] + box["width"] <= 1280
    assert page.evaluate("document.documentElement.scrollWidth") <= 1280
    page.close()


def test_stage_error_clears_on_view_switch_and_stage_toggle(server, browser):
    page, _, _ = _load(browser, server)
    page.keyboard.press("s")
    page.evaluate("showError('sign', 'Sign first, please.')")
    assert page.locator("#stage-error").is_visible()
    page.keyboard.press("c")
    assert page.inner_text("#stage-error") == ""
    page.keyboard.press("d")
    page.evaluate("showError('sign', 'Sign first, please.')")
    page.keyboard.press("s")
    assert page.inner_text("#stage-error") == ""
    page.close()
