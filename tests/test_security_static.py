"""
Static security checks over the real source files (no FastAPI import needed).

These read api/index.py, backend/routes/*.py and the shipped HTML with the
`ast` module / plain text, so they run anywhere -- including environments
where FastAPI can't be installed -- and fail the moment someone adds an
unprotected private route, puts a token in a JSON body, weakens the session
cookie, or reintroduces an obsolete endpoint.

    pytest tests/test_security_static.py      or      python tests/test_security_static.py
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Routes that are public by design. Everything else must require a session.
PUBLIC_ROUTES = {
    ("GET", "/api/healthz"), ("GET", "/api/markets/ticker"), ("POST", "/api/leads"),
    ("GET", "/api/auth/config"), ("POST", "/api/auth/signup"), ("GET", "/api/auth/verify-email"),
    ("POST", "/api/auth/resend-verification"), ("POST", "/api/auth/request-password-reset"),
    ("POST", "/api/auth/reset-password"), ("POST", "/api/auth/google"), ("POST", "/api/login"),
    ("POST", "/api/logout"),
    # Auth release (Option B): the one-time code endpoints are pre-authentication
    # by design (they are how a person becomes signed in or recovers access);
    # each is rate limited per IP and per address -- see
    # tests/test_auth_codes_release.py.
    ("POST", "/api/auth/resend-verification-code"), ("POST", "/api/auth/verify-email-code"),
    ("POST", "/api/auth/verify-reset-code"), ("POST", "/api/auth/reset-password-with-code"),
    # public pages
    ("GET", "/"), ("GET", "/login"), ("GET", "/forgot-password.html"), ("GET", "/reset-password.html"),
}
CLAIMS_DEPS = {"get_current_claims", "_get_current_claims"}


def _routes(path: Path, prefix: str = ""):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    src = path.read_text(encoding="utf-8")
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):   # async routes too
            continue
        for dec in node.decorator_list:
            if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                    and dec.func.attr in {"get", "post", "put", "patch", "delete"}
                    and dec.args and isinstance(dec.args[0], ast.Constant)):
                yield dec.func.attr.upper(), prefix + dec.args[0].value, node, ast.get_source_segment(src, node)


def _all_routes():
    yield from _routes(ROOT / "api" / "index.py")
    for f in sorted((ROOT / "backend" / "routes").glob("*.py")):
        text = f.read_text(encoding="utf-8")
        m = re.search(r'APIRouter\(\s*prefix\s*=\s*"([^"]+)"', text)
        yield from _routes(f, m.group(1) if m else "")


def _depends_on_claims(fn) -> bool:
    for default in fn.args.defaults + fn.args.kw_defaults:
        if (isinstance(default, ast.Call) and getattr(default.func, "id", "") == "Depends"
                and default.args and getattr(default.args[0], "id", "") in CLAIMS_DEPS):
            return True
    return False


def test_every_private_route_requires_a_session():
    checked, offenders = [], []
    for method, path, fn, body in _all_routes():
        if (method, path) in PUBLIC_ROUTES:
            continue
        checked.append(f"{method} {path}")
        gated = _depends_on_claims(fn) and (
            "claims is None" in body or "_require_signed_in_user_id(claims)" in body)
        if not gated:
            offenders.append(f"{method} {path}")
    assert not offenders, f"private routes without a session check: {offenders}"
    # sanity: the routes this phase cares about were actually inspected
    for must in ("GET /api/me", "GET /api/dashboard", "GET /dashboard", "GET /app"):
        assert must in checked, must


def test_protected_pages_redirect_to_login_when_signed_out():
    for method, path, fn, body in _all_routes():
        if path in ("/dashboard", "/app"):
            assert "claims is None" in body and '"Location": "/login"' in body, path


def test_session_cookie_is_httponly_lax_and_secure_by_default():
    src = (ROOT / "api" / "index.py").read_text(encoding="utf-8")
    fn = re.search(r"def _set_session_cookie\(.*?\n(?=\n\S|\ndef )", src, re.S).group(0)
    assert "httponly=True" in fn
    assert 'samesite="lax"' in fn
    assert 'secure=os.environ.get("COOKIE_SECURE", "true").lower() != "false"' in fn
    clear = re.search(r"def _clear_session_cookie\(.*?\n(?=\n\S|\ndef )", src, re.S).group(0)
    assert "httponly=True" in clear and 'samesite="lax"' in clear


def test_session_token_is_never_returned_in_a_response_body():
    tree = ast.parse((ROOT / "api" / "index.py").read_text(encoding="utf-8"))
    for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        token_vars = {t.id for n in ast.walk(fn) if isinstance(n, ast.Assign)
                      and isinstance(n.value, ast.Call) and getattr(n.value.func, "id", "") == "create_access_token"
                      for t in n.targets if isinstance(t, ast.Name)}
        for var in token_vars:
            uses = [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == var and isinstance(n.ctx, ast.Load)]
            for use in uses:
                parent_calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call) and use in ast.walk(c)
                                and getattr(c.func, "id", "") == "_set_session_cookie"]
                assert parent_calls, f"{fn.name}: session token used outside _set_session_cookie"


def test_identity_and_logout_responses_are_no_store():
    src = (ROOT / "api" / "index.py").read_text(encoding="utf-8")
    for name in ("api_me", "api_dashboard", "api_logout", "_not_signed_in", "serve_app"):
        body = re.search(rf"def {name}\(.*?\n(?=\n\S|\n@app|\ndef )", src, re.S).group(0)
        assert "_NO_STORE" in body, name


def test_no_obsolete_auth_endpoints_in_shipped_code():
    offenders = []
    # Shipped code only: the pages and scripts Vercel serves, plus the API. The
    # legacy build_*_page.py generators (Node-era, write public/*.html) are not shipped.
    shipped = list(ROOT.glob("*.html")) + list(ROOT.glob("*.js")) + list((ROOT / "api").rglob("*.py")) + list((ROOT / "backend").rglob("*.py"))
    for f in shipped:
        text = f.read_text(encoding="utf-8", errors="ignore")
        for bad in ("/api/auth/logout", "/api/auth/me", "/api/auth/login"):
            if bad in text:
                offenders.append(f"{f.name}: {bad}")
    assert not offenders, offenders


def test_frontends_log_out_with_post_to_api_logout_and_never_read_cookies():
    for name in ("dashboard.html", "app.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert re.search(r"fetch\(\s*['\"]/api/logout['\"]\s*,\s*\{\{?\s*method:\s*['\"]POST['\"]", text), name
    for name in ("dashboard.html", "login.html", "index.html", "app.html"):
        assert "document.cookie" not in (ROOT / name).read_text(encoding="utf-8"), name


def test_dev_dashboard_is_not_routed_in_production():
    cfg = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    sources = [r["source"] for r in cfg.get("rewrites", [])]
    assert "/app" not in sources and not any(s.startswith("/app") for s in sources)
    assert {"source": "/dashboard", "destination": "/dashboard.html"} in cfg["rewrites"], \
        "production /dashboard routing changed without approval"



# ---------------------------------------------------------------------------
# Phase 3C
# ---------------------------------------------------------------------------

def test_auth_routes_have_exactly_the_expected_methods():
    found = {}
    for method, path, fn, body in _all_routes():
        found.setdefault(path, set()).add(method)
    assert found.get("/api/login") == {"POST"}, found.get("/api/login")
    assert found.get("/api/me") == {"GET"}, found.get("/api/me")
    assert found.get("/api/logout") == {"POST"}, found.get("/api/logout")
    for stale in ("/api/auth/login", "/api/auth/logout", "/api/auth/me"):
        assert stale not in found, stale


def test_frontends_call_auth_routes_with_matching_methods():
    def calls(text, path):
        # fetch('<path>' ...) followed (optionally) by an options object
        return re.findall(r"fetch\(\s*['\"]" + re.escape(path) + r"['\"]\s*(,\s*\{\{?[^}]*)?", text)
    login = (ROOT / "login.html").read_text(encoding="utf-8")
    assert any("method: 'POST'" in opts or 'method:"POST"' in opts for opts in calls(login, "/api/login")), "login.html must POST /api/login"
    for name in ("login.html", "dashboard.html", "app.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for opts in calls(text, "/api/me"):
            assert "POST" not in opts and "DELETE" not in opts, f"{name}: /api/me must be GET"
    for name in ("dashboard.html", "app.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert calls(text, "/api/logout") and all("POST" in opts for opts in calls(text, "/api/logout")), name


def test_every_api_response_defaults_to_no_store():
    src = (ROOT / "api" / "index.py").read_text(encoding="utf-8")
    m = re.search(r'@app\.middleware\("http"\)\s*\nasync def (\w+)\(.*?\n(?=\n\S|\n@)', src, re.S)
    assert m, "no-store middleware missing"
    body = m.group(0)
    assert 'startswith("/api/")' in body and "no-store" in body and '"cache-control" not in response.headers' in body


def test_every_session_reader_uses_the_shared_guard():
    index = (ROOT / "api" / "index.py").read_text(encoding="utf-8")
    alpaca = (ROOT / "backend" / "routes" / "alpaca.py").read_text(encoding="utf-8")
    gc = re.search(r"def get_current_claims\(.*?\n(?=\n\S|\ndef )", index, re.S).group(0)
    assert "resolve_claims(zw_session, db)" in gc
    ac = re.search(r"def _get_current_claims\(.*?\n(?=\n\S|\ndef )", alpaca, re.S).group(0)
    assert "resolve_claims(zw_session, db)" in ac and "decode_access_token" not in alpaca


def test_revocation_is_off_unless_explicitly_enabled():
    src = (ROOT / "backend" / "session_store.py").read_text(encoding="utf-8")
    assert 'os.environ.get("SESSION_REVOCATION_ENABLED", "false")' in src
    db = (ROOT / "backend" / "database.py").read_text(encoding="utf-8")
    # Auth release: init_db() now creates nothing at all on Postgres (schema
    # 'verify' mode), and on local SQLite only creates optional tables whose
    # feature is on. Behaviour is tested in tests/test_auth_codes_release.py.
    assert "UserSession.__tablename__: revocation_enabled()" in db, \
        "user_sessions must not be auto-created while revocation is disabled"
    assert 'return "auto" if engine.dialect.name == "sqlite" else "verify"' in db, \
        "startup must never run DDL against Postgres unless SCHEMA_MANAGEMENT=auto is set explicitly"
    assert "SESSION_REVOCATION_ENABLED" not in (ROOT / "vercel.json").read_text(encoding="utf-8")

if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn(); print(f"PASS  {name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1; print(f"FAIL  {name}: {exc!r}")
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


def test_dashboard_rechecks_session_and_logout_leaves_no_history_entry():
    """Phase 3C integration into the existing dashboard.html (script only):
    a page restored with Back/Forward, a tab that becomes visible again and
    the session's own expiry all re-ask GET /api/me, and a 401 leaves for
    /login with location.replace, so Back can't return to the dashboard."""
    text = (ROOT / "dashboard.html").read_text(encoding="utf-8")
    assert re.search(r"addEventListener\(\s*'pageshow'.*?persisted.*?recheckSession", text, re.S)
    assert re.search(r"addEventListener\(\s*'visibilitychange'.*?recheckSession", text, re.S)
    assert "scheduleExpiryCheck(user.session_expires_at)" in text
    recheck = re.search(r"async function recheckSession\(\)\{.*?\n  \}", text, re.S).group(0)
    assert "fetch('/api/me', { cache: 'no-store' })" in recheck and "res.status === 401" in recheck
    assert re.search(r"async function logout\(\)\{.*?window\.location\.replace\('/login'\)", text, re.S)
    assert "document.cookie" not in text
