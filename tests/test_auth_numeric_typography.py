"""Auth release: the RC3 numerical typography standard (zoey-numeric: the TradingView system-font stack with
tabular, lining digits) on every number the release added -- code inputs, countdowns, "6-digit", "10 minutes" --
plus the sign-up phone number and dialling codes. Font family and numeral features only.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APPROVED_TOKEN = ":root{ --zoey-font-numeric: -apple-system, BlinkMacSystemFont, 'Trebuchet MS', Roboto, Ubuntu, sans-serif; }"


def _t(name):
    return (ROOT / name).read_text(encoding="utf-8")


def _core(page):
    s = page.index("/* zoey-numeric:start */")
    return page[s:page.index("  /* numeric-only components:", s)]


def test_signup_reuses_the_approved_block_byte_for_byte():
    assert _core(_t("signup.html")) == _core(_t("forgot-password.html")) == _core(_t("login.html"))
    assert APPROVED_TOKEN in _t("signup.html")
    assert _t("signup.html").count("/* zoey-numeric:start */") == 1 and _t("signup.html").count("/* zoey-numeric:end */") == 1


@pytest.mark.parametrize("page,input_id,cls", [("signup.html", "suCode", "su-code-input"),
                                                ("forgot-password.html", "fprCode", "fpr-code-input")])
def test_code_inputs_use_the_numeric_standard_not_a_substitute_font(page, input_id, cls):
    t = _t(page)
    tag = re.search(rf'<input[^>]*id="{input_id}"[^>]*>', t).group(0)
    assert "zoey-numeric" in tag.split('class="')[1].split('"')[0]
    rule = re.search(rf"\.{cls}\{{[^}}]*\}}", t).group(0)
    assert "font-family" not in rule                    # size/spacing kept; the family comes only from zoey-numeric


def test_phone_and_dialling_codes_use_the_numeric_standard():
    t = _t("signup.html")
    block = t[t.index("/* zoey-numeric:start */"):t.index("/* zoey-numeric:end */")]
    for sel in ("#suPhone", "#suCountryDial", ".zw-country-option-dial"):
        assert sel in block, sel
    assert block.count("font-family: var(--zoey-font-numeric) !important;") == 2
    assert "font-size" not in block and "font-weight" not in block and "letter-spacing" not in block


@pytest.mark.parametrize("page", ["signup.html", "forgot-password.html"])
def test_countdown_digits_are_rendered_in_a_numeric_span(page):
    t = _t(page)
    assert "clock.className = 'zoey-numeric';" in t
    assert "'Send a new code in 0:'" not in t


class _Digits(HTMLParser):
    """Collects visible text digits that are NOT inside an element carrying class zoey-numeric."""

    def __init__(self):
        super().__init__()
        self.stack, self.bad = [], []

    def handle_starttag(self, tag, attrs):
        if tag in ("input", "br", "img", "path", "circle", "meta", "link"):
            return
        self.stack.append("zoey-numeric" in (dict(attrs).get("class") or "") or tag in ("svg", "script", "style"))

    def handle_endtag(self, tag):
        if tag in ("input", "br", "img", "path", "circle", "meta", "link"):
            return
        if self.stack:
            self.stack.pop()

    def handle_data(self, data):
        if re.search(r"\d", data) and not any(self.stack):
            self.bad.append(data.strip())


@pytest.mark.parametrize("page,ids", [("signup.html", ["suVerifyState"]),
                                      ("forgot-password.html", ["fprCodeState", "fprPasswordState"])])
def test_every_digit_in_the_new_steps_is_numeric_typography(page, ids):
    t = _t(page)
    for div_id in ids:
        start = t.index(f'<div id="{div_id}"')
        depth, i = 0, start
        for m in re.finditer(r"<(/?)div\b", t[start:]):
            depth += -1 if m.group(1) else 1
            if depth == 0:
                end = start + m.end()
                break
        p = _Digits()
        p.feed(t[start:end])
        assert p.bad == [], (div_id, p.bad)


def test_code_email_uses_the_same_stack_and_digit_features():
    src = _t("backend/email_sender.py")
    assert "font-family:-apple-system, BlinkMacSystemFont, 'Trebuchet MS', Roboto, Ubuntu, sans-serif; " \
           "font-variant-numeric:lining-nums tabular-nums; font-feature-settings:'tnum' 1, 'lnum' 1;" in src
    assert "Menlo" not in src
