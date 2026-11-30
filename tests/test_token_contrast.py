"""WCAG 2.x contrast of the colour tokens in the demo UI stylesheet.

Every text colour token is checked against the surfaces it is drawn on (4.5:1, AA for body
text), and control outlines and the focus ring against their surroundings (3:1, non-text
contrast). Decorative and inactive-only tokens (--rule, --rule-strong, --seg-*) are not listed.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import pqc_sign.web as web

CSS = (Path(web.__file__).parent / "static" / "styles.css").read_text(encoding="utf-8")

TEXT = 4.5
UI = 3.0

# (foreground, background, minimum ratio, where the pair is used)
PAIRS = [
    ("ink", "desk", TEXT, "body text"),
    ("ink", "paper", TEXT, "text on cards and documents"),
    ("muted", "desk", TEXT, "secondary text"),
    ("muted", "paper", TEXT, "secondary text on cards"),
    ("muted", "track", TEXT, "secondary text on the current run row"),
    ("ink", "track", TEXT, "current run row"),
    ("paper", "ink", TEXT, "primary buttons, pressed tabs, toast, tooltips"),
    ("ink", "seg-4", TEXT, "size value inside the reference bar"),
    ("valid", "desk", TEXT, "VALID verdict and matching facts in the report"),
    ("valid", "paper", TEXT, "passing checks and the VALID seal"),
    ("valid", "valid-tint", TEXT, "accepted signing attempt"),
    ("invalid", "desk", TEXT, "errors and INVALID verdict"),
    ("invalid", "paper", TEXT, "danger buttons and failing checks"),
    ("invalid", "invalid-tint", TEXT, "failing gate value"),
    ("invalid", "changed-tint", TEXT, "edited amount in the page text"),
    ("muted", "invalid-tint", TEXT, "gate bound in a failing cell"),
    ("untrusted", "desk", TEXT, "UNTRUSTED verdict"),
    ("untrusted", "paper", TEXT, "secondary-source tag and the UNTRUSTED seal"),
    ("modified", "desk", TEXT, "MODIFIED verdict and the anatomy note"),
    ("modified", "paper", TEXT, "appended bytes in the anatomy list"),
    ("modified", "modified-tint", TEXT, "modified tint panels"),
    ("unsigned", "desk", TEXT, "NOT SIGNED verdict"),
    ("unsigned", "paper", TEXT, "NOT SIGNED seal"),
    ("paper", "valid", TEXT, "check-mark glyphs"),
    ("paper", "invalid", TEXT, "cross glyphs"),
    ("paper", "unsigned", TEXT, "unknown-check glyphs"),
    ("paper", "modified", TEXT, "seal badge of MODIFIED"),
    ("paper", "untrusted", TEXT, "seal badge of UNTRUSTED"),
    ("focus", "desk", UI, "focus ring on the desk"),
    ("focus", "paper", UI, "focus ring on cards"),
    ("control", "desk", UI, "input and quiet-button outlines on the desk"),
    ("control", "paper", UI, "input outlines on cards"),
]


def _tokens(css: str) -> dict[str, str]:
    root = re.search(r":root\s*\{(.*?)\n\}", css, re.S)
    assert root, "no :root block in styles.css"
    return {m[0]: m[1].lower() for m in re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})\s*;", root[1])}


def _luminance(hex_colour: str) -> float:
    channels = [int(hex_colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_contrast_formula_matches_wcag_reference_values():
    assert contrast("#000000", "#ffffff") == pytest.approx(21.0)
    assert contrast("#ffffff", "#ffffff") == pytest.approx(1.0)
    assert contrast("#767676", "#ffffff") == pytest.approx(4.54, abs=0.01)


@pytest.mark.parametrize(
    ("fg", "bg", "minimum", "use"), PAIRS, ids=[f"{p[0]}-on-{p[1]}" for p in PAIRS]
)
def test_token_contrast_ratios(fg, bg, minimum, use):
    tokens = _tokens(CSS)
    assert fg in tokens and bg in tokens, f"missing token for {use}"
    ratio = contrast(tokens[fg], tokens[bg])
    assert ratio >= minimum, f"--{fg} on --{bg} ({use}): {ratio:.2f} < {minimum}"
