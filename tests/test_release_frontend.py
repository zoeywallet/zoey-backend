"""Release frontend acceptance (new tests; no existing test or fingerprint changed).

Proves, fail-closed, that every public page of this release is exactly the owner-approved frontend:

* each page's complete bytes equal its release pin (any edit anywhere fails);
* undoing the documented preview-to-site conversions (tools/release/release_frontend.py) gives back the exact
  bytes approved at the frontend freeze 8abf4cc (tag frontend-freeze-2026-12-14), so nothing else changed;
* login.html differs from the freeze only by production's three existing email-verification messages (the
  unreleased Phase 3D wording needs a backend this release does not ship);
* the Trusted By block and the Sign Up page are the approved preview bytes; logo and artwork files are the
  official / design-kit files;
* no preview-server or synthetic-market-data artefact reaches a public page; the floating cards read only the
  real /api/markets/ticker endpoint;
* registration entry points lead to /signup, the modal fallback is intact, and vercel.json gains only /signup.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "release"))
import release_frontend as R  # noqa: E402
import auth_release_frontend as A  # noqa: E402

# Auth release (Option B): signup.html, login.html and forgot-password.html carry the authorised 6-digit-code
# edits recorded in tools/release/auth_release_edits.json. Each test below that checks those pages against an
# earlier approved state first undoes exactly those edits (A.revert_auth_release, fail-closed), so the RC3
# design protections stay in force byte for byte. RC3_PRODUCTION_PINS are the pins of the live frontend
# (dpl_3rzgrLKtog77HMVcXPvaGFsL88qh, release tree 304d189d) that the undo must reproduce.
RC3_PRODUCTION_PINS = {
    "login.html": "44e8e8f737b06732e88bc191bf9bb886d04e9e0bc91b730696374c6ef9a40195",
    "forgot-password.html": "2a160209087c32471109a0a84454a1d7b8e709e8dcd44e2abeaf8b5a3c3b70b7",
    "signup.html": "3183d5115c62f6defa49a300c504dfdb5321dc0a48efc23dc53c0917f8e1fca4",
}

# exact release bytes (release candidate rc3: signup.html and vercel.json changed from rc1; index.html = rc1)
RELEASE_PINS = {
    "index.html": "4005d60c0c4a46bfc3e39442f8a35b1bb1c433f491a0723b523b948917c7ef80",   # RC3: = RC1 (attribution line removed)
    "login.html": "cc6c3d30a853e080d658d24f4b3dfb0359d261929ba7c5e2d5f3c61ac8ac68fc",   # auth release
    "legal.html": "dddb2a22880572ee8fc02502efa3704d71469d5121a492cbda6c3e77ad23de9c",
    "contact.html": "dd09c92c6f681a725672a422077ffd46fc21035229c5a66ea699e93c2b8d1653",
    "forgot-password.html": "8dc1a9d69c338efef64fa58a60e64f479281a1785462a3030682cbcd505493c2",   # auth release
    "reset-password.html": "2f1d343eb26a7c4f44ecc67f156eb9e283da2ea765702a166dc6d9bff1f22062",
    # owner decision 2026-12-23: the visible illustration note removed (was 82c531a7...6523888, the auth release)
    "signup.html": "5728eb792c77dbc8833a60390954357f94323f41032558d28575e12e8ffa5324",
    "contact.js": "f997741f2a45b673e6dce7bb671e15a64ca8b3159a4e4eb6f6b01e8d8003bbc9",
    "vercel.json": "0762e7c5c801b82ce09b57a2cf5d9841c1de6b0bd1b5e4c9b2a9ad3ce0986b64",
}
# rc1 bytes (9019bf5): undoing the RC2 edits (tools/release/release_frontend.py) must give exactly these
RC1_PINS = {
    "index.html": "4005d60c0c4a46bfc3e39442f8a35b1bb1c433f491a0723b523b948917c7ef80",
    "signup.html": "ab4c96ab77203d9b7a9c9a50c52d526c123f76173ec98b9eea81bb6fc420729a",
}
# the owner-approved frontend-freeze bytes (8abf4cc)
FREEZE_PINS = {
    "index.html": "da7b49695dbd84688cbc908d5c0935e0dacfda7b1b2ba932ee1947c05b2ec1d4",
    "login.html": "c44cee555008877025bfc73a7cfa30458df553e874e53e452103436a7db969db",
    "legal.html": "8acfd86c0d5c65f816a1d7e018cbe274d6b1998b0b8c25f5c0d31f072248fe93",
    "contact.html": "2d2a9c3ce0b04ad1e833f775518375f167be90a6716c48dee32012792a61a4b6",
    "forgot-password.html": "2a160209087c32471109a0a84454a1d7b8e709e8dcd44e2abeaf8b5a3c3b70b7",
    "reset-password.html": "2f1d343eb26a7c4f44ecc67f156eb9e283da2ea765702a166dc6d9bff1f22062",
}
# production's existing email-verification messages (03efe96) -> the freeze's unreleased Phase 3D wording
LOGIN_PRODUCTION_MESSAGES = [
    ("text = 'Your email is verified. Log in below.';",
     "text = 'Almost done: log in below in this browser to confirm your email.';"),
    ("text = 'Your verification link has expired. Log in, then request a new one from your dashboard.';",
     "text = 'This verification link has expired. Use \\u201cForgot password?\\u201d below to get a new link and set your password.';"),
    ("text = 'Your email is already verified.';",
     "text = 'This link has already been used or replaced. Log in below, or use \\u201cForgot password?\\u201d if you can\\u2019t.';"),
]
PUBLIC_PAGES = ("index.html", "login.html", "legal.html", "contact.html", "forgot-password.html",
                "reset-password.html", "signup.html")
SIGNUP_LINKS = {"index.html": 6, "login.html": 1, "legal.html": 2, "contact.html": 3}


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# Owner decision 2026-12-23: the visible note under the signup artwork is removed (its alt-text disclosure stays).
# Comparisons with EARLIER approved states first put that one line back (fail-closed), so their pins stay unchanged.
SIGNUP_NOTE_REMOVED = '    <p class="su-art-note">Illustration only \u2014 not real account data or prices.</p>\n'
SIGNUP_NOTE_ANCHOR = ("      </div>\n    </div>\n", "    </div>\n  </aside>\n")


def _restore_removed_signup_note(text: str) -> str:
    joined = SIGNUP_NOTE_ANCHOR[0] + SIGNUP_NOTE_ANCHOR[1]
    assert text.count(joined) == 1 and SIGNUP_NOTE_REMOVED not in text, "signup note anchor not found exactly once"
    return text.replace(joined, SIGNUP_NOTE_ANCHOR[0] + SIGNUP_NOTE_REMOVED + SIGNUP_NOTE_ANCHOR[1], 1)


def _rc3(rel: str) -> str:
    """The page with the authorised auth-release edits undone (identity for every other page)."""
    text = _text(rel)
    if rel == "signup.html":
        text = _restore_removed_signup_note(text)
    return A.revert_auth_release(text, rel)


def _sha(data) -> str:
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


@pytest.mark.parametrize("rel", sorted(RELEASE_PINS))
def test_release_bytes_are_pinned(rel):
    assert _sha((ROOT / rel).read_bytes()) == RELEASE_PINS[rel], rel


def test_rc2_pages_are_rc1_plus_only_the_authorised_rc2_edits():
    assert _sha(R.normalise_rc2_index(_text("index.html"))) == RC1_PINS["index.html"]
    assert _sha(R.normalise_rc2_signup(_rc3("signup.html"))) == RC1_PINS["signup.html"]


def test_index_is_the_freeze_page_plus_only_the_documented_conversions():
    assert _sha(R.normalise_index(R.normalise_rc2_index(_text("index.html")))) == FREEZE_PINS["index.html"]


@pytest.mark.parametrize("rel", ["legal.html", "contact.html"])
def test_legal_and_contact_are_the_freeze_pages_plus_only_signup_links(rel):
    assert _sha(R.normalise_nav(_text(rel), rel)) == FREEZE_PINS[rel]


@pytest.mark.parametrize("rel", ["forgot-password.html", "reset-password.html"])
def test_recovery_pages_are_the_freeze_pages(rel):
    assert _sha(_rc3(rel)) == FREEZE_PINS[rel]


def test_login_is_the_freeze_page_with_phase3_verification_messages_and_signup_link():
    """Auth release: the Phase 3 backend ships now, so login.html carries the freeze's Phase 3D
    verification messages (not production's three older ones) -- i.e. it is exactly the freeze page plus the
    /signup link, once the auth-release edits are undone."""
    text = R.normalise_nav(_rc3("login.html"), "login.html")
    for production, phase3 in LOGIN_PRODUCTION_MESSAGES:
        assert text.count(production) == 0 and text.count(phase3) == 1, phase3
    assert _sha(text) == FREEZE_PINS["login.html"]


@pytest.mark.parametrize("rel", sorted(RC3_PRODUCTION_PINS))
def test_auth_release_pages_are_rc3_production_plus_only_authorised_edits(rel):
    text = _rc3(rel)
    if rel == "login.html":          # Phase 3 baseline messages -> production's, to compare with the live bytes
        for production, phase3 in LOGIN_PRODUCTION_MESSAGES:
            text = text.replace(phase3, production, 1)
    assert _sha(text) == RC3_PRODUCTION_PINS[rel]


def test_auth_release_edit_list_covers_only_the_three_pages():
    assert set(A.AUTH_RELEASE_FILES) == {"signup.html", "login.html", "forgot-password.html"}
    assert A.EDITS["rc3_tree"] == "304d189da27fac49380125e6599ab4c6b44e91af"


def test_hero_headline_exact_wording():
    page = _text("index.html")
    assert page.count(R.HERO_NEW) == 1 and R.HERO_OLD not in page
    assert R.HERO_NEW == ('<h1>Global markets<br><span class="h1-frac-line">Fractional Shares</span>'
                          '<br>Built Just for you.</h1>')


def test_trusted_by_is_the_approved_block_with_official_logo_files():
    page = _text("index.html")
    assert _sha(R.trusted_by_block(page)) == R.TB_APPROVED_SHA256
    assert page.count(R.TB_START) == 1 and page.count(R.TB_STYLE_START) == 1
    # the section sits in the About view, directly before 01 / AFRICA'S GATEWAY
    assert page.index(R.TB_START) < page.index(R.TB_ANCHOR) and page.index('id="page-about"') < page.index(R.TB_START)
    for rel_name in ("Alpaca", "Fireblocks", "TradingView", "Twelve Data"):
        assert f'alt="{rel_name}"' in page
    for desc in ("Official Brokerage Partner", "Official Digital Assets Partner", "Financial Charting",
                 "Market Data Provider"):
        assert page.count(desc) == 1
    files = sorted(p.name for p in (ROOT / R.TB_ASSET_DIR).iterdir())
    assert files == sorted(R.TB_LOGOS)
    for name, sha in R.TB_LOGOS.items():
        assert _sha((ROOT / R.TB_ASSET_DIR / name).read_bytes()) == sha, name
        assert page.count(f'src="{R.TB_ASSET_DIR}/{name}"') == 1


def test_signup_page_is_the_approved_page_with_its_design_kit_artwork():
    page = _text("signup.html")
    assert _sha(R.normalise_signup(R.normalise_rc2_signup(_rc3("signup.html")))) == R.SIGNUP_APPROVED_SHA256
    files = sorted(p.name for p in (ROOT / R.SIGNUP_ASSET_DIR).iterdir())
    assert files == sorted(R.SIGNUP_ARTWORK)
    for name, sha in R.SIGNUP_ARTWORK.items():
        assert _sha((ROOT / R.SIGNUP_ASSET_DIR / name).read_bytes()) == sha
        assert page.count(f"/{R.SIGNUP_ASSET_DIR}/{name}") == 1
    # the illustrative-data disclosure stays in the artwork's alt text
    img = re.search(r'<img src="/assets/signup/zoey-signup-hero-artwork\.png"[^>]*>', page, re.S)
    assert img and re.search(r'alt="Illustrative artwork:[^"]*Not real account data or prices\."', img.group(0))
    # the same existing endpoints as the homepage modal
    for ep in ("fetch('/api/auth/signup'", "fetch('/api/auth/google'", "fetch('/api/auth/config')"):
        assert ep in page


@pytest.mark.parametrize("rel", PUBLIC_PAGES)
def test_no_preview_or_synthetic_artefact_in_a_public_page(rel):
    page = _text(rel)
    for marker in R.PREVIEW_ARTIFACTS:
        assert marker not in page, (rel, marker)


def test_floating_cards_read_only_the_real_market_endpoint():
    page = _text("index.html")
    assert page.count("fetch('/api/markets/ticker'") == 1
    assert "window.fetch=" not in page and "window.fetch =" not in page   # no fetch wrapper (the preview's was one)
    assert 'Nothing here fabricates a price' in page


@pytest.mark.parametrize("rel,count", sorted(SIGNUP_LINKS.items()))
def test_registration_entry_points_lead_to_signup(rel, count):
    page = _text(rel)
    assert page.count('href="/signup"') == count
    assert not re.search(r'class="[^"]*\bjs-open-register\b', page)
    assert "index.html#cta" not in page and 'href="/#cta"' not in page


def test_registration_modal_remains_as_fallback():
    page = _text("index.html")
    for marker in R.MODAL_MARKERS:
        assert page.count(marker) == 1, marker


def test_vercel_json_adds_only_the_signup_rewrite_and_the_rc2_exposure_redirect():
    cfg = json.loads(_text("vercel.json"))   # the redirect itself: tests/test_source_exposure.py
    assert cfg["framework"] is None and len(cfg["redirects"]) == 1
    assert cfg["rewrites"] == [
        {"source": "/login", "destination": "/login.html"},
        R.SIGNUP_REWRITE,
        {"source": "/dashboard", "destination": "/dashboard.html"},
        {"source": "/api/:path*", "destination": "/api/index"},
    ]
    assert set(cfg) == {"framework", "redirects", "rewrites"}


def test_every_asset_referenced_by_a_public_page_exists():
    missing = []
    for rel in PUBLIC_PAGES:
        page = _text(rel)
        refs = set(re.findall(r'''(?:src|href)="(/?assets/[^"#?$]+)"''', page))
        refs |= set(re.findall(r"url\('(/?assets/[^')$]+)'\)", page))
        missing += [(rel, r) for r in refs if not (ROOT / r.lstrip("/")).is_file()]
    assert not missing, missing


# ---- RC2 ----
def test_rc3_no_attribution_line_and_original_spacing_under_the_cards():
    # owner decision after the RC2 visual review (2026-12-15): the "Data provided by Twelve Data" line under the
    # floating cards is removed and the original spacing restored, i.e. index.html is RC1's exact bytes again.
    # Production attribution requirements are documented in RC3-RELEASE-REPORT.md (open release blocker).
    page = _text("index.html")
    assert _sha(page) == RC1_PINS["index.html"]
    assert "Data provided by" not in page and "ticker-source" not in page and "tickerStatus" not in page


def test_signup_artwork_visible_note_removed_by_owner_decision_2026_12_23():
    page = _text("signup.html")
    assert '<p class="su-art-note">' not in page and "Illustration only" not in page
    # restoring exactly that one line gives back the previous release bytes (nothing else changed)
    assert _sha(_restore_removed_signup_note(page)) == "82c531a7cb7a327cc60c75fcfecc3f0b6b4428f3b251a0921884582b16523888"
    # its stylesheet rule is left in place (now unused), so no other byte of the page changes
    assert ".su-art-note{ position:absolute;" in page
