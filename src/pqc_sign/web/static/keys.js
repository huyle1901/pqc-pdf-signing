// PQC Notary — keyboard shortcuts and stage mode. Plain script, loaded after app.js.
// KEY_ACTIONS is the only list of shortcuts: the key handler and the "?" overlay both read it.
"use strict";

const STAGE_KEY = "pqc-notary-stage";
const RESET_CONFIRM_MS = 3000;

const onDemo = () => currentView === "demo" && !isBusy();
const docKeys = ["1", "2", "3", "4", "5"];

function isBusy() {
  return ui.busy || document.body.getAttribute("aria-busy") === "true";
}

function adjacentDoc(step, from = ui.currentDoc) {
  const at = DOC_ORDER.indexOf(from);
  for (let i = at + step; i >= 0 && i < DOC_ORDER.length; i += step) {
    if (docAvailable(DOC_ORDER[i])) return DOC_ORDER[i];
  }
  return null;
}

const KEY_ACTIONS = [
  {
    id: "next", keys: [" ", "ArrowRight"], shown: ["Space", "→"], group: "Story",
    label: "Next story step",
    enabled: () => onDemo() && nextStoryAction() !== null,
    run: () => runAction(nextStoryAction()),
  },
  {
    id: "verify", keys: ["v"], shown: ["V"], group: "Story",
    label: "Verify the shown document",
    enabled: () => onDemo() && stepState("verify", ui.state).enabled,
    run: () => runAction("verify"),
  },
  {
    id: "reset", keys: ["r"], shown: ["R"], group: "Story",
    label: "Start over (press twice)",
    enabled: onDemo,
    run: requestReset,
  },
  {
    id: "docs", keys: docKeys, shown: ["1–5"], group: "Documents",
    label: "Show a document tab",
    enabled: (key) => onDemo() && docAvailable(DOC_ORDER[docKeys.indexOf(key)]),
    run: (key) => showDocument(DOC_ORDER[docKeys.indexOf(key)]),
  },
  {
    id: "prev-doc", keys: ["ArrowLeft"], shown: ["←"], group: "Documents",
    label: "Previous document tab",
    enabled: () => onDemo() && adjacentDoc(-1) !== null,
    run: () => showDocument(adjacentDoc(-1)),
  },
  {
    id: "demo", keys: ["d"], shown: ["D"], group: "Views",
    label: "Live demo",
    enabled: () => !isBusy(),
    run: () => goToView("demo"),
  },
  {
    id: "compare", keys: ["c"], shown: ["C"], group: "Views",
    label: "Compare algorithms",
    enabled: () => !isBusy(),
    run: () => goToView("compare"),
  },
  {
    id: "inside", keys: ["i"], shown: ["I"], group: "Views",
    label: "Inside the algorithm",
    enabled: () => !isBusy(),
    run: () => goToView("inside"),
  },
  {
    id: "results", keys: ["b"], shown: ["B"], group: "Views",
    label: "Benchmark results",
    enabled: () => !isBusy(),
    run: () => goToView("results"),
  },
  {
    id: "whynow", keys: ["w"], shown: ["W"], group: "Views",
    label: "Why now",
    enabled: () => !isBusy(),
    run: () => goToView("whynow"),
  },
  {
    id: "stage", keys: ["s"], shown: ["S"], group: "Display",
    label: "Stage mode on or off",
    enabled: () => true,
    run: () => setStage(!stageOn()),
  },
  {
    id: "help", keys: ["?"], shown: ["?"], group: "Display",
    label: "This list of shortcuts",
    enabled: () => true,
    run: () => (overlay().open ? closeOverlay() : openOverlay()),
  },
  {
    id: "escape", keys: ["Escape"], shown: ["Esc"], group: "Display",
    label: "Close this list, or leave stage mode",
    enabled: () => overlay().open || stageOn(),
    run: () => (overlay().open ? closeOverlay() : setStage(false)),
  },
];

// ------------------------------------------------------------------ reset with inline confirm

let resetTimer = null;

function toast(message) {
  $("#toast").textContent = message; // always rendered, so a screen reader announces the change
}

function cancelReset() {
  if (resetTimer === null) return;
  clearTimeout(resetTimer);
  resetTimer = null;
  toast("");
}

onViewChange(cancelReset);

function requestReset() {
  if (resetTimer !== null) {
    cancelReset();
    reset();
    return;
  }
  toast("Press R again to start over");
  resetTimer = setTimeout(() => {
    resetTimer = null;
    toast("");
  }, RESET_CONFIRM_MS);
}

// ------------------------------------------------------------------ overlay

const overlay = () => $("#shortcuts");
let overlayOpener = null;

function openOverlay() {
  const body = $("#shortcuts-body");
  body.replaceChildren();
  let group = null;
  let list = null;
  for (const a of KEY_ACTIONS) {
    if (a.group !== group) {
      group = a.group;
      list = el("ul", { class: "shortcut-list" });
      body.append(el("div", {}, el("h3", { text: group }), list));
    }
    const keys = el("span", { class: "shortcut-keys" });
    a.shown.forEach((k, i) => {
      if (i) keys.append(" or ");
      keys.append(el("kbd", { text: k }));
    });
    const row = el("li", { "data-action-id": a.id }, keys, el("span", { text: a.label }));
    if (!a.enabled(a.keys[0])) row.classList.add("off");
    list.append(row);
  }
  overlayOpener = document.activeElement;
  overlay().showModal();
}

function closeOverlay() {
  overlay().close();
  if (overlayOpener && overlayOpener.isConnected && overlayOpener !== document.body) {
    overlayOpener.focus({ preventScroll: true });
  }
}

// Keep Tab and Shift+Tab inside the open dialog (the browser may otherwise leave the page).
function trapTab(e) {
  if (e.key !== "Tab") return;
  const items = $$("button, [href], input, select, textarea", overlay()).filter((n) => !n.disabled);
  if (!items.length) return;
  const first = items[0];
  const last = items[items.length - 1];
  const active = document.activeElement;
  const outside = !overlay().contains(active);
  if (e.shiftKey && (active === first || outside)) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && (active === last || outside)) {
    e.preventDefault();
    first.focus();
  }
}

// ------------------------------------------------------------------ stage mode

const stageOn = () => document.body.classList.contains("stage");

function setStage(on) {
  document.body.classList.toggle("stage", on);
  clearStageError();
  const toggle = $("#stage-toggle");
  toggle.setAttribute("aria-pressed", String(on));
  if (!on) $(".report").classList.remove("open");
  syncReportToggle();
  try {
    localStorage.setItem(STAGE_KEY, on ? "1" : "0");
  } catch (_) { /* storage may be blocked: stage mode still works for this page */ }
  try {
    // Leaving fullscreen by the browser (Esc) keeps stage mode; only the S key or Esc on the page ends it.
    if (on && document.fullscreenEnabled && !document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else if (!on && document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
  } catch (_) { /* no Fullscreen API: silent fallback */ }
}

function syncReportToggle() {
  const open = $(".report").classList.contains("open");
  const toggle = $("#report-toggle");
  toggle.setAttribute("aria-expanded", String(open));
  toggle.textContent = open ? "Hide report" : "Show report";
}

// ------------------------------------------------------------------ key handling

function typingTarget(t) {
  return Boolean(t && (t.isContentEditable || (t.closest && t.closest("input, select, textarea, [contenteditable]"))));
}

// Focus moved by Tab (not by a click) makes Space activate the focused control natively, or
// scroll the focused region (a tabindex="0" box such as the page text or the attempts table).
// :focus-visible cannot tell: it turns true on any key press, including the Space itself.
let focusByKeyboard = false;

function isKeyboardFocusedControl(t) {
  return focusByKeyboard && Boolean(t.closest && t.closest("button, a, summary, [role=tab], [tabindex='0']"));
}

// ArrowLeft/ArrowRight on a focused tab move between the tabs of its tab list (ARIA tabs pattern).
function onTabArrow(e) {
  const tab = e.target.closest && e.target.closest("[role=tab]");
  if (!tab || (e.key !== "ArrowLeft" && e.key !== "ArrowRight")) return false;
  const role = tab.dataset.doc;
  if (role) {
    const next = adjacentDoc(e.key === "ArrowRight" ? 1 : -1, role);
    if (next !== null) {
      e.preventDefault();
      showDocument(next);
      $(`.doc-tabs [data-doc="${next}"]`).focus({ preventScroll: true });
    }
  }
  return true; // the lab tabs handle their own arrows (lab.js)
}

function onKeydown(e) {
  if (e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented || e.isComposing) return;
  if (typingTarget(e.target)) return;
  if (onTabArrow(e)) return;
  const key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
  // Space activates a control the keyboard focused; a control left focused by a mouse click does not.
  if (key === " " && isKeyboardFocusedControl(e.target)) return;
  const action = KEY_ACTIONS.find((a) => a.keys.includes(key));
  if (!action) return;
  if (overlay().open && action.id !== "help" && action.id !== "escape") return;
  if (!action.enabled(key)) return;
  e.preventDefault();
  if (e.repeat) return; // a held key acts once (and still must not scroll the page)
  if (action.id !== "reset") cancelReset();
  action.run(key);
}

function initKeys() {
  document.addEventListener("pointerdown", () => { focusByKeyboard = false; }, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Tab") focusByKeyboard = true; }, true);
  document.addEventListener("keydown", onKeydown);
  $("#reset").addEventListener("click", cancelReset);
  $("#stage-toggle").addEventListener("click", () => setStage(!stageOn()));
  $("#shortcuts-button").addEventListener("click", openOverlay);
  $("#shortcuts-close").addEventListener("click", closeOverlay);
  overlay().addEventListener("cancel", (e) => {
    e.preventDefault();
    closeOverlay();
  });
  overlay().addEventListener("keydown", trapTab);
  $("#report-toggle").addEventListener("click", () => {
    const open = $(".report").classList.toggle("open");
    syncReportToggle();
    if (open) $("#report-close").focus({ preventScroll: true });
  });
  // The open drawer covers the toggle, so it carries its own close button.
  $("#report-close").addEventListener("click", () => {
    $(".report").classList.remove("open");
    syncReportToggle();
    $("#report-toggle").focus({ preventScroll: true });
  });
  let stored = null;
  try {
    stored = localStorage.getItem(STAGE_KEY);
  } catch (_) { /* ignore */ }
  if (stored === "1") {
    document.body.classList.add("stage");
    $("#stage-toggle").setAttribute("aria-pressed", "true");
    syncReportToggle();
  }
}

initKeys();
