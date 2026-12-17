"""Zoey Wallet -- release frontend: how the approved preview-only refinements became site page changes.

The frontend freeze (8abf4cc, tag frontend-freeze-2026-12-14) showed four refinements through an isolated preview
server only. In this release they are ordinary page changes:

  1. Hero headline          index.html     "Global markets / Fractional Shares / Built Just for you."
  2. Trusted By             index.html     About-view section + its style block; logo files in assets/trusted-by/
  3. Registration routing   index.html, login.html, legal.html, contact.html
                                           Sign Up / Start Investing / Get Started lead to /signup
  4. Sign Up page           signup.html    served at /signup (vercel.json rewrite); artwork in assets/signup/

The page bytes are exactly the approved preview output, with three kinds of non-rendering edits so production
pages carry no preview references: the Trusted By comment markers and <style> id, the Trusted By CSS comment,
and the Sign Up page's header comment. Asset URLs move from the preview server's /__preview-assets/... to the
site's assets/ folder.

normalise_*() undo every one of these edits exactly. tests/test_release_frontend.py proves that undoing them
gives back the approved bytes (pinned SHA-256), so nothing else can have changed.
"""
from __future__ import annotations

# ---- 1. hero headline (owner wording, 2026-12-14) ----
HERO_OLD = '<h1>Global markets.<br><span class="h1-frac-line">Fractional Shares.</span><br>Built for Africans</h1>'
HERO_NEW = '<h1>Global markets<br><span class="h1-frac-line">Fractional Shares</span><br>Built Just for you.</h1>'

# ---- 2. Trusted By ----
TB_ASSET_DIR = "assets/trusted-by"
TB_ANCHOR = "  <!-- ============ 01 / AFRICA'S GATEWAY ============ -->\n"
TB_RENAMES = [  # (approved preview bytes, release bytes) -- none of these affect rendering
    ('src="/__preview-assets/trusted-by/', f'src="{TB_ASSET_DIR}/'),
    ('<style id="zoeyTrustedByPreview">', '<style id="zoeyTrustedBy">'),
    ("/* ZOEY TRUSTED-BY PREVIEW ONLY -- not part of the site (see preview/trusted_by/trusted_by.py). */",
     "/* Trusted By (About view). Release frontend: see tools/release/release_frontend.py. */"),
    ("</style><!-- zoey-trusted-by-preview:style -->", "</style><!-- zoey-trusted-by:style -->"),
    ("<!-- zoey-trusted-by-preview:start -->", "<!-- zoey-trusted-by:start -->"),
    ("<!-- zoey-trusted-by-preview:end -->", "<!-- zoey-trusted-by:end -->"),
]
TB_STYLE_START, TB_STYLE_END = '<style id="zoeyTrustedBy">', "</style><!-- zoey-trusted-by:style -->"
TB_START, TB_END = "<!-- zoey-trusted-by:start -->", "<!-- zoey-trusted-by:end -->"
# SHA-256 of the approved preview style + section (preview/trusted_by/trusted_by.py at 8abf4cc)
TB_APPROVED_SHA256 = "5dd308eb3781b75d39606ca520c8e9bfc09cacda895906f399051f776d0f1da6"
TB_LOGOS = {  # official files, byte for byte (preview/trusted_by/inventory.json at 8abf4cc)
    "alpaca-logo-charcoal.svg": "09156abe953445dc4b44707764f0caacfcbe98735ed5eee78029f3bf463ce8c9",
    "fireblocks-lockup-network-navy.svg": "ffb5fe62ae3fe59150d59e6347c4ce2985352fabebdfd9e0b19529c9b553ceee",
    "tradingview-full-logo-black.svg": "e872550932cc2c49d7212dea4366e5597b09c5cb98d118463c558aa3deedd2f2",
    "twelvedata-wordmark-graphite.svg": "fd03610c088711f970e7d35f0d5236c9d57a56dfbd1273bdffa2e1f5e7dd1758",
}

# ---- 3. registration routing (preview/signup/signup_nav.py at 8abf4cc) ----
SIGNUP = "/signup"


def _reg(old_attrs: str, label: str, new_attrs: str) -> tuple[str, str]:
    return f'<a href="#" {old_attrs}>{label}</a>', f'<a href="{SIGNUP}" {new_attrs}>{label}</a>'


NAV_REWRITES = {
    "index.html": [
        _reg('class="btn btn-cobalt btn-sm js-open-register"', "Sign Up", 'class="btn btn-cobalt btn-sm"'),
        _reg('class="btn btn-cobalt js-open-register" style="margin-top:12px; text-align:center;"', "Sign Up",
             'class="btn btn-cobalt" style="margin-top:12px; text-align:center;"'),
        _reg('class="btn btn-outline js-open-register"', "Start Investing", 'class="btn btn-outline"'),
        _reg('class="btn btn-primary js-open-register"', "Start Investing", 'class="btn btn-primary"'),
        _reg('class="btn btn-primary js-open-register" id="zwOpenBtn"', "Get Started", 'class="btn btn-primary" id="zwOpenBtn"'),
        _reg('class="btn btn-primary js-open-register"', "Get Started", 'class="btn btn-primary"'),
    ],
    "login.html": [('<a href="/#cta">Sign Up</a>', f'<a href="{SIGNUP}">Sign Up</a>')],
    "legal.html": [
        ('<a href="index.html#cta" class="btn btn-cobalt btn-sm">Sign Up</a>', f'<a href="{SIGNUP}" class="btn btn-cobalt btn-sm">Sign Up</a>'),
        ('<a href="index.html#cta" class="btn btn-cobalt" style="margin-top:12px; text-align:center;">Sign Up</a>',
         f'<a href="{SIGNUP}" class="btn btn-cobalt" style="margin-top:12px; text-align:center;">Sign Up</a>'),
    ],
    "contact.html": [
        ('<a href="index.html#cta" class="btn btn-cobalt btn-sm">Sign Up</a>', f'<a href="{SIGNUP}" class="btn btn-cobalt btn-sm">Sign Up</a>'),
        ('<a href="index.html#cta" class="btn btn-cobalt" style="margin-top:12px; text-align:center;">Sign Up</a>',
         f'<a href="{SIGNUP}" class="btn btn-cobalt" style="margin-top:12px; text-align:center;">Sign Up</a>'),
        ('<a href="index.html#cta" class="btn btn-cobalt">Get Started</a>', f'<a href="{SIGNUP}" class="btn btn-cobalt">Get Started</a>'),
    ],
}
# the registration modal stays in index.html unchanged, as a recoverable fallback (no button opens it any more)
MODAL_MARKERS = ('<div class="zw-modal-overlay" id="zwOverlay"', '<form class="zw-form" id="zwForm" novalidate>',
                 "const openBtns = document.querySelectorAll('.js-open-register');",
                 "fetch(`${ZOEY_LEADS_API_BASE}/api/auth/signup`")

# ---- 4. Sign Up page ----
SIGNUP_ASSET_DIR = "assets/signup"
SIGNUP_ARTWORK = {  # the design kit's SHA-256 (preview/signup/signup_preview.py at 8abf4cc)
    "zoey-signup-hero-artwork.png": "ecc92a0ad109f75a0df1e7ac7131391e469760d6a6c92c1b85d4806dbf90b4be",
}
SIGNUP_REWRITE = {"source": "/signup", "destination": "/signup.html"}
# SHA-256 of the approved preview page (preview/signup/signup.html at 8abf4cc)
SIGNUP_APPROVED_SHA256 = "2f9da083df31b3a26476ac823d2c2361195deea3190e4d9169e288b0680399b4"
SIGNUP_COMMENT_PREVIEW = """<!--
  ZOEY WALLET — INDEPENDENT SIGN UP PAGE (PREVIEW ONLY, NOT A SITE PAGE YET)
  Served only by the isolated preview at /signup (preview/typography/typo_preview_server.py). The homepage's
  "Create your Zoey account" modal, /login, Google sign-in and every production route are unchanged.
  It uses the SAME existing endpoints and rules as that modal: GET /api/auth/config, POST /api/auth/signup
  (account created unverified; no session until the emailed link is used and the person logs in) and
  POST /api/auth/google. The country list is the modal's own ZW_COUNTRIES dataset, copied unchanged.
  The right-hand artwork is an ILLUSTRATIVE design-kit asset (AI-generated, not a product screenshot,
  not real account data or prices). In this private preview it carries no visible badge (owner decision,
  2026-12-14); the disclosure is kept in its alt text and in the preview documentation. Before any public release
  the artwork must not present simulated balances or prices as real results or live market data: resolve this
  with an approved disclosure or approved artwork.
-->"""
SIGNUP_COMMENT_RELEASE = """<!--
  ZOEY WALLET — INDEPENDENT SIGN UP PAGE (site page, served at /signup through vercel.json).
  Registration entry points on index.html, login.html, legal.html and contact.html lead here. The homepage's
  "Create your Zoey account" modal stays in index.html unchanged as a fallback; /login and Google sign-in unchanged.
  It uses the SAME existing endpoints and rules as that modal: GET /api/auth/config, POST /api/auth/signup
  (account created unverified; no session until the emailed link is used and the person logs in) and
  POST /api/auth/google. The country list is the modal's own ZW_COUNTRIES dataset, copied unchanged.
  The right-hand artwork is an ILLUSTRATIVE design-kit asset (AI-generated, not a product screenshot,
  not real account data or prices). It carries no visible badge (owner decision, 2026-12-14); the disclosure is
  kept in its alt text. OPEN BEFORE PUBLIC RELEASE: the artwork must not present simulated balances or prices as
  real results or live market data: resolve this with an approved disclosure or approved artwork.
-->"""
SIGNUP_ASSET_URL_PREVIEW, SIGNUP_ASSET_URL_RELEASE = "/__preview-assets/signup/", f"/{SIGNUP_ASSET_DIR}/"

# Strings that must never appear in a public page of this release (preview server, synthetic card values, label)
PREVIEW_ARTIFACTS = ("__preview", "ZOEY TYPOGRAPHY PREVIEW ONLY", "zoeyPreviewLabel", "SYNTHETIC", "synthetic values",
                     "typo_preview_server", "PREVIEW ONLY", "trusted-by-preview", "zoeyTrustedByPreview")

class ReleaseError(Exception):
    pass


def signup_to_release(page: str) -> str:
    """Approved preview Sign Up page -> site page (header comment and the artwork URL only)."""
    for old in (SIGNUP_COMMENT_PREVIEW, SIGNUP_ASSET_URL_PREVIEW):
        if page.count(old) != 1:
            raise ReleaseError(f"expected exactly one {old[:60]!r}")
    return page.replace(SIGNUP_COMMENT_PREVIEW, SIGNUP_COMMENT_RELEASE, 1).replace(
        SIGNUP_ASSET_URL_PREVIEW, SIGNUP_ASSET_URL_RELEASE, 1)


def normalise_signup(page: str) -> str:
    """Site page -> the approved preview bytes."""
    return page.replace(SIGNUP_COMMENT_RELEASE, SIGNUP_COMMENT_PREVIEW, 1).replace(
        SIGNUP_ASSET_URL_RELEASE, SIGNUP_ASSET_URL_PREVIEW, 1)


def trusted_by_block(page: str) -> str:
    """The Trusted By style + section of index.html, renamed back to the approved preview bytes."""
    try:
        st = page[page.index(TB_STYLE_START):page.index(TB_STYLE_END) + len(TB_STYLE_END)]
        a = page.index("  " + TB_START)
        sec = page[a:page.index(TB_END, a) + len(TB_END) + 1]
    except ValueError as exc:
        raise ReleaseError("Trusted By block not found") from exc
    out = st + sec
    for old, new in reversed(TB_RENAMES):
        out = out.replace(new, old)
    return out


def normalise_nav(text: str, page: str) -> str:
    for old, new in reversed(NAV_REWRITES[page]):
        text = text.replace(new, old, 1)
    return text


def normalise_index(page: str) -> str:
    """Release index.html -> the frontend-freeze index.html (registration links, Trusted By, headline undone)."""
    text = normalise_nav(page, "index.html")
    try:
        st = text[text.index(TB_STYLE_START):text.index(TB_STYLE_END) + len(TB_STYLE_END)]
        a = text.index("  " + TB_START)
        sec = text[a:text.index(TB_END, a) + len(TB_END) + 1]
    except ValueError as exc:
        raise ReleaseError("Trusted By block not found") from exc
    text = text.replace(st, "", 1).replace(sec, "", 1)
    return text.replace(HERO_NEW, HERO_OLD, 1)


# =====================================================================================================================
# RC2 (2026-12-15, owner-authorised): Twelve Data attribution and honest data-status line under the floating cards;
# visible illustrative-data note on the Sign Up artwork. Each edit is an exact (RC1 bytes, RC2 bytes) pair, so
# normalise_rc2_*() gives back the RC1 page byte for byte (tests/test_release_frontend.py).
# =====================================================================================================================
TWELVE_DATA_URL = "https://twelvedata.com"
ATTRIBUTION_TEXT = "Data provided by Twelve Data"

# RC3 (2026-12-15, owner decision after the RC2 visual review): these index.html edits are WITHDRAWN -- the
# attribution/status line is removed and the original spacing restored (index.html is RC1's bytes). They are kept
# here so normalise_rc2_index() stays a documented no-op on RC3 and RC2 remains reproducible.
RC2_INDEX_EDITS = [
    (  # 1. style: one quiet line, the page's own mono label style and text tokens (AA contrast on off-white)
        "  @media (prefers-reduced-motion: reduce){ .ticker-track{ animation:none; } }\n",
        "  @media (prefers-reduced-motion: reduce){ .ticker-track{ animation:none; } }\n"
        "  /* RC2: Twelve Data attribution (required wherever the public sees its data) and the data-status line. */\n"
        "  .ticker-source{ margin:4px 0 0; padding:0 16px; text-align:center; font-family: var(--font-mono); font-size:11px;"
        " line-height:1.5; letter-spacing:0.4px; color: var(--ink-soft); }\n"
        "  .ticker-source a{ color: var(--ink); text-decoration:none; border-bottom:1px solid var(--border); }\n"
        "  .ticker-source a:hover{ border-bottom-color: var(--ink-soft); }\n",
    ),
    (  # 2. markup: directly under the strip of cards
        '      <div class="ticker-track" id="tickerTrack"></div>\n    </div>\n  </section>\n',
        '      <div class="ticker-track" id="tickerTrack"></div>\n    </div>\n'
        f'    <p class="ticker-source">Data provided by <a href="{TWELVE_DATA_URL}" target="_blank" rel="noopener">Twelve Data</a>'
        '<span class="ticker-status" id="tickerStatus"></span></p>\n  </section>\n',
    ),
    (  # 3. script: the status wording, from the API's own fields (no extra request)
        "  const tickerTrackEl = document.getElementById('tickerTrack');\n",
        "  const tickerTrackEl = document.getElementById('tickerTrack');\n"
        "  // RC2: never call cached or delayed prices live. \"as_of\" is when Zoey last fetched each quote from Twelve\n"
        "  // Data; \"market\" is the US regular-session status (backend/services/market_hours.py). The OLDEST as_of of the\n"
        "  // cards shown is used, so the line never makes the data look fresher than it is.\n"
        "  const tickerStatusEl = document.getElementById('tickerStatus');\n"
        "  function tickerStatusText(items, market){\n"
        "    const times = items.filter(t => t.status === 'ok' && t.as_of).map(t => Date.parse(t.as_of)).filter(n => !isNaN(n));\n"
        "    if (!times.length || !market) return '';\n"
        "    const oldest = Math.min.apply(null, times);\n"
        "    const tz = { timeZone: 'America/New_York' };\n"
        "    const day = (ms) => new Date(ms).toLocaleDateString('en-US', Object.assign({ weekday: 'short', month: 'short', day: 'numeric' }, tz));\n"
        "    const clock = (ms) => new Date(ms).toLocaleTimeString('en-US', Object.assign({ hour: 'numeric', minute: '2-digit' }, tz)) + ' ET';\n"
        "    if (market.status === 'open') return ' \\u00b7 Prices may be delayed \\u00b7 As of ' + clock(oldest);\n"
        "    const lastClose = Date.parse(market.last_close);\n"
        "    if (!isNaN(lastClose) && oldest >= lastClose) return ' \\u00b7 US markets closed \\u00b7 Last prices from the ' + day(lastClose) + ' session';\n"
        "    return ' \\u00b7 US markets closed \\u00b7 As of ' + day(oldest) + ', ' + clock(oldest);\n"
        "  }\n",
    ),
    (  # 4. script: write the line after each successful load (the 5-minute refresh included)
        "      tickerTrackEl.innerHTML = html + html;\n",
        "      tickerTrackEl.innerHTML = html + html;\n"
        "      if (tickerStatusEl) tickerStatusEl.textContent = tickerStatusText(items, data.market);\n",
    ),
]

RC2_SIGNUP_EDITS = [
    (  # 1. style: a small caption anchored to the bottom of the navy panel; it takes no space in the composition
        "  .su-visual-headline{\n",
        "  /* RC2: visible illustrative-data note, anchored to the bottom of the panel (outside the centred composition) */\n"
        "  .su-art-note{ position:absolute; left:0; right:0; bottom:22px; margin:0; padding:0 24px; text-align:center;\n"
        "    font-family: var(--font-mono); font-size:11px; letter-spacing:0.4px; color: rgba(247,246,243,0.62); }\n"
        "  .su-visual-headline{\n",
    ),
    (  # 2. markup: inside the sticky panel, after the centred content
        "      </div>\n    </div>\n    </div>\n  </aside>\n",
        "      </div>\n    </div>\n"
        "    <p class=\"su-art-note\">Illustration only — not real account data or prices.</p>\n"
        "    </div>\n  </aside>\n",
    ),
]


def _apply_pairs(text: str, pairs) -> str:
    for old, new in pairs:
        if text.count(old) != 1:
            raise ReleaseError(f"expected exactly one {old[:60]!r}")
        text = text.replace(old, new, 1)
    return text


def rc2_index(rc1_page: str) -> str:
    return _apply_pairs(rc1_page, RC2_INDEX_EDITS)


def rc2_signup(rc1_page: str) -> str:
    return _apply_pairs(rc1_page, RC2_SIGNUP_EDITS)


def normalise_rc2_index(page: str) -> str:
    """RC2 index.html -> RC1 index.html bytes."""
    for old, new in reversed(RC2_INDEX_EDITS):
        page = page.replace(new, old, 1)
    return page


def normalise_rc2_signup(page: str) -> str:
    """RC2 signup.html -> RC1 signup.html bytes."""
    for old, new in reversed(RC2_SIGNUP_EDITS):
        page = page.replace(new, old, 1)
    return page
