"""
Development build of the NEW seven-module dashboard (app.html at /app), signed
in through the existing login page and the Phase 3C auth endpoints.

The production pages (index.html, login.html, dashboard.html) and vercel.json
are not touched by this build; /app is reachable only where FastAPI serves it
directly (local development), never through Vercel's routing.

    pytest tests/test_new_dashboard.py
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ["COOKIE_SECURE"] = "false"
os.environ["RATE_LIMIT_MAX"] = "1000"

from tests.test_api import _create_test_user, client, db_session  # noqa: E402,F401  (shared fixtures)

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / "app.html").read_text(encoding="utf-8")
PASSWORD = "correct-horse-battery"


def _login(client, email="newdash@example.com"):
    r = client.post("/api/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r


class TestNewDashboardRoute:
    def test_signed_out_visitor_is_sent_to_the_existing_login_page(self, client):
        resp = client.get("/app", follow_redirects=False)
        assert resp.status_code == 302 and resp.headers["location"] == "/login"
        assert "no-store" in resp.headers.get("cache-control", "")

    def test_signed_in_user_gets_the_new_dashboard_in_live_mode(self, client, db_session):
        _create_test_user(db_session, email="newdash@example.com", password=PASSWORD)
        _login(client)
        resp = client.get("/app", follow_redirects=False)
        assert resp.status_code == 200
        assert '<meta name="zw-auth" content="live">' in resp.text
        assert "no-store" in resp.headers.get("cache-control", "")

    def test_identity_comes_from_the_real_api(self, client, db_session):
        _create_test_user(db_session, email="newdash@example.com", password=PASSWORD, name="Ada Lovelace")
        _login(client)
        me = client.get("/api/me").json()["user"]
        assert me["first_name"] == "Ada" and me["initials"] == "AL" and me["email"] == "newdash@example.com"
        assert me["session_expires_at"]

    def test_expired_session_is_sent_to_login(self, client, db_session, monkeypatch):
        user = _create_test_user(db_session, email="newdash@example.com", password=PASSWORD)
        from backend import auth
        monkeypatch.setattr(auth, "SESSION_TTL_HOURS", -1.0)
        client.cookies.set("zw_session", auth.create_access_token(user_id=user.id, email=user.email, name=user.name))
        assert client.get("/app", follow_redirects=False).status_code == 302
        assert client.get("/api/me").status_code == 401

    def test_refresh_after_logout_stays_signed_out(self, client, db_session):
        _create_test_user(db_session, email="newdash@example.com", password=PASSWORD)
        _login(client)
        assert client.get("/app", follow_redirects=False).status_code == 200
        client.post("/api/logout")
        for _ in range(2):
            resp = client.get("/app", follow_redirects=False)
            assert resp.status_code == 302 and resp.headers["location"] == "/login"

    def test_existing_production_dashboard_route_is_unchanged(self, client, db_session):
        _create_test_user(db_session, email="newdash@example.com", password=PASSWORD)
        _login(client)
        resp = client.get("/dashboard", follow_redirects=False)
        assert resp.status_code == 200 and "<title>Dashboard — Zoey Wallet</title>" in resp.text


class TestNewDashboardWithRevocation:
    def test_copied_cookie_cannot_reopen_the_new_dashboard_after_logout(self, tmp_path, monkeypatch):
        from tests.test_session_revocation import _fresh_app, _user, PASSWORD as RPW
        with _fresh_app(tmp_path, monkeypatch, enabled=True) as c:
            from backend.database import SessionLocal
            db = SessionLocal()
            try:
                _user(db)
            finally:
                db.close()
            assert c.post("/api/login", json={"email": "abiodun@example.com", "password": RPW}).status_code == 200
            copied = c.cookies.get("zw_session")
            assert c.get("/app", follow_redirects=False).status_code == 200
            c.post("/api/logout")
            c.cookies.set("zw_session", copied)
            assert c.get("/app", follow_redirects=False).status_code == 302
            assert c.get("/api/me").status_code == 401


class TestNewDashboardSource:
    def test_simulated_sign_in_is_not_in_this_build(self):
        for banned in ("correct-horse-battery", "grace@example.com", "abiodun@example.com",
                       'id="pvLogin"', "Preview test accounts", "ACCOUNTS"):
            assert banned not in APP, banned
        assert "var PREVIEW = null;" in APP

    def test_live_mode_is_declared_in_the_document_head(self):
        head = APP[: APP.index("</head>")]
        assert '<meta name="zw-auth" content="live">' in head

    def test_auth_goes_only_through_the_real_endpoints(self):
        assert re.search(r'apiFetch\("/api/me"\)', APP)
        assert re.search(r'fetch\("/api/logout", \{method:"POST"', APP)
        assert "document.cookie" not in APP and "localStorage" not in APP and "sessionStorage" not in APP
        # every other network call in the page is the in-page stand-in, which is null in this build
        live_calls = re.findall(r'(?<![.\w])fetch\((["\'])(.*?)\1', APP)
        assert {p for _, p in live_calls} == {"/api/logout"}, live_calls

    def test_session_end_removes_the_dashboard_and_protects_back_button(self):
        assert re.search(r'window\.addEventListener\("pageshow", function\(ev\)\{ if\(ev\.persisted\)', APP)
        assert '"visibilitychange"' in APP and "scheduleExpiryCheck" in APP
        ended = APP[APP.index("function sessionEnded(){"): APP.index("function renderAccountHeader(){")]
        live_part = ended[ended.index('if(!wasSignedIn){ window.location.replace("/login")'):]
        assert "unmountPrivate();" in live_part and 'window.location.replace("/login")' in live_part

    def test_portfolio_and_money_movement_are_labelled_simulated(self):
        assert "Simulated data" in APP
        assert "Portfolio balances, holdings, prices, funding, conversion and brokerage activity are simulated." in APP

    def test_seven_modules_are_present(self):
        for label in ("Overview", "Deposit", "Convert", "Funding Activity", "Discover", "Portfolio", "Brokerage Funding"):
            assert f'label:"{label}"' in APP, label

    def test_new_dashboard_is_not_routed_by_vercel(self):
        cfg = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
        assert not any(r["source"].startswith("/app") for r in cfg.get("rewrites", []))
