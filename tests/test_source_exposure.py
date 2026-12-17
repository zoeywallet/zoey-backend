"""RC2 (owner-authorised, 2026-12-15): zoeywallet.co must not serve non-public repository files.

Vercel serves the project root as static files and the filesystem wins over rewrites, so on production today
backend/*.py, tests/*.py, the build scripts and requirements*.txt are downloadable. vercel.json "redirects" are
evaluated BEFORE the filesystem. RC2 adds ONE fail-closed redirect: every path that is NOT on the public allowlist
goes to /404 (a page that does not exist). Anything added to the repository later is therefore blocked by default
until it is deliberately put on the allowlist. Nothing is moved, renamed or removed from the upload, so the Python
function still bundles backend/ exactly as before.

These tests apply the same pattern in Python (path-to-regexp patterns of this form are ordinary regular
expressions) and prove: every public page, asset and API path stays reachable, every other repository file is
blocked, and every same-origin URL the public pages use is allowed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_FILES = {"index.html", "login.html", "signup.html", "legal.html", "contact.html", "dashboard.html",
                "forgot-password.html", "reset-password.html", "contact.js", "favicon.ico", "favicon.svg",
                "apple-touch-icon.png"}
PUBLIC_URLS = ["/", "/login", "/signup", "/dashboard", "/index.html", "/api/healthz", "/api/markets/ticker",
               "/api/auth/config", "/api/auth/signup", "/api/auth/google", "/api/login", "/api/logout", "/api/me",
               "/api/dashboard", "/api/auth/verify-email", "/api/auth/request-password-reset", "/api/auth/reset-password",
               "/api/auth/resend-verification", "/api/leads", "/_vercel/insights/script.js", "/404"]
MUST_BLOCK = ["/backend/auth.py", "/backend/services/market_data.py", "/backend/services/market_hours.py",
              "/tests/test_api.py", "/tools/release/release_frontend.py", "/requirements.txt", "/requirements-dev.txt",
              "/build_login_page.py", "/build_dashboard_page.py", "/README.md", "/vercel.json", "/.env", "/.env.example",
              "/.gitignore", "/api", "/migrations/x.sql", "/preview/typography/typo_preview_server.py",
              "/backend%2Fauth.py", "/some-future-file.py", "/new-folder/notes.md", "/login/"]


def _cfg() -> dict:
    return json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))


def _rule():
    (rd,) = _cfg()["redirects"]
    return rd


def _blocked(path: str) -> bool:
    # path-to-regexp: the whole pathname must match, with an optional trailing slash
    return re.fullmatch(_rule()["source"] + "/?", path) is not None


def test_exactly_one_fail_closed_redirect_to_a_page_that_does_not_exist():
    rd = _rule()
    assert rd["destination"] == "/404" and rd["permanent"] is False
    assert not (ROOT / "404").exists() and not (ROOT / "404.html").exists()


def test_pattern_uses_no_capturing_group_inside_the_custom_pattern():
    # path-to-regexp rejects capturing groups inside a custom pattern; only (?: and (?! are used
    inner = _rule()["source"][2:-1]
    assert all(inner[i + 1] == "?" for i, ch in enumerate(inner) if ch == "(")


def test_rewrites_and_framework_unchanged():
    cfg = _cfg()
    assert cfg["framework"] is None and set(cfg) == {"framework", "redirects", "rewrites"}
    assert cfg["rewrites"] == [
        {"source": "/login", "destination": "/login.html"},
        {"source": "/signup", "destination": "/signup.html"},
        {"source": "/dashboard", "destination": "/dashboard.html"},
        {"source": "/api/:path*", "destination": "/api/index"},
    ]


@pytest.mark.parametrize("url", PUBLIC_URLS)
def test_public_and_api_paths_are_reachable(url):
    assert not _blocked(url), url


@pytest.mark.parametrize("url", MUST_BLOCK)
def test_non_public_paths_are_blocked(url):
    assert _blocked(url), url


def test_every_repository_file_is_either_public_or_blocked():
    allowed = set()
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT).as_posix()
        if not p.is_file() or rel.startswith(".git/") or "__pycache__" in rel:
            continue
        if not _blocked("/" + rel):
            allowed.add(rel)
    # the only reachable repository files: the public pages, the assets, and api/ (served only as the function)
    extra = {r for r in allowed if r not in PUBLIC_FILES and not r.startswith(("assets/", "api/"))}
    assert not extra, extra
    assert PUBLIC_FILES <= allowed


def test_every_same_origin_url_used_by_a_public_page_is_allowed():
    bad = []
    for name in PUBLIC_FILES:
        if not name.endswith((".html", ".js")):
            continue
        text = (ROOT / name).read_text(encoding="utf-8")
        refs = re.findall(r'''(?:src|href|action)=["']([^"'#?]+)''', text)
        refs += re.findall(r"""url\(['"]?([^'")#?]+)""", text)
        refs += re.findall(r"""fetch\(['"`](/[^'"`?$]+)""", text)
        for ref in refs:
            if ref.startswith(("http:", "https:", "mailto:", "tel:", "data:", "javascript:", "//", "${")) or not ref.strip():
                continue
            path = ref if ref.startswith("/") else "/" + ref
            if _blocked(path):
                bad.append((name, ref))
    assert not bad, bad
