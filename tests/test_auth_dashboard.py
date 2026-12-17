"""
Route-level tests for Phase 3: GET /api/me's richer identity payload,
POST /api/logout, and the guarded dashboard pages. Same fixtures and idioms
as tests/test_api.py (fresh SQLite per test, FastAPI TestClient in-process).

    pytest tests/test_auth_dashboard.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ["COOKIE_SECURE"] = "false"
os.environ["RATE_LIMIT_MAX"] = "1000"

from tests.test_api import _create_test_user, client, db_session  # noqa: E402,F401  (shared fixtures)

PASSWORD = "correct-horse-battery"


def _login(client, email="abiodun@example.com"):
    resp = client.post("/api/login", json={"email": email, "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    return resp


class TestMe:
    def test_me_returns_dynamic_identity(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD, name="Abiodun Oladipo")
        _login(client)
        resp = client.get("/api/me")
        assert resp.status_code == 200
        u = resp.json()["user"]
        assert (u["first_name"], u["last_name"], u["initials"]) == ("Abiodun", "Oladipo", "AO")
        assert u["name"] == "Abiodun Oladipo" and u["email"] == "abiodun@example.com"
        assert u["auth_provider"] == "email" and u["has_password"] is True and u["email_verified"] is True
        assert u["session_expires_at"] and u["member_since"]

    def test_me_never_exposes_internal_or_secret_fields(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD, name="Abiodun Oladipo")
        _login(client)
        u = client.get("/api/me").json()["user"]
        for key in ("id", "password_hash", "google_sub", "phone", "interests",
                    "email_verify_token_hash", "password_reset_token_hash"):
            assert key not in u

    def test_me_is_never_cached(self, client, db_session):
        assert "no-store" in client.get("/api/me").headers.get("cache-control", "")
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        assert "no-store" in client.get("/api/me").headers.get("cache-control", "")

    def test_me_reflects_a_rename_without_logging_out(self, client, db_session):
        user = _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD, name="Abiodun Oladipo")
        _login(client)
        user.name = "Ada Okafor"
        db_session.commit()
        u = client.get("/api/me").json()["user"]
        assert u["first_name"] == "Ada" and u["initials"] == "AO"

    def test_expired_session_is_401(self, client, db_session, monkeypatch):
        user = _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        from backend import auth
        monkeypatch.setattr(auth, "SESSION_TTL_HOURS", -1.0)
        expired = auth.create_access_token(user_id=user.id, email=user.email, name=user.name)
        client.cookies.set("zw_session", expired)
        assert client.get("/api/me").status_code == 401

    def test_tampered_session_is_401(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        tok = client.cookies.get("zw_session")
        client.cookies.set("zw_session", tok[:-3] + "abc")
        assert client.get("/api/me").status_code == 401

    def test_deleted_account_is_401_and_cookie_cleared(self, client, db_session):
        user = _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        db_session.delete(user)
        db_session.commit()
        resp = client.get("/api/me")
        assert resp.status_code == 401
        assert "zw_session=" in resp.headers.get("set-cookie", "")

    def test_google_account_profile(self, client, db_session):
        from backend.database import create_google_user
        from backend import auth
        g = create_google_user(db_session, email="g@example.com", name="Grace Hopper", google_sub="google-sub-123")
        # Phase 3D: real sessions carry the password-version claim (`pwv`);
        # a Google-only account's fingerprint is derived from "no password".
        client.cookies.set("zw_session", auth.create_access_token(
            user_id=g.id, email=g.email, name=g.name, password_version=auth.password_fingerprint(g.password_hash)))
        u = client.get("/api/me").json()["user"]
        assert u["auth_provider"] == "google" and u["has_password"] is False and u["email_verified"] is True
        assert u["initials"] == "GH"


class TestLogout:
    def test_logout_clears_cookie_and_session(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        resp = client.post("/api/logout")
        assert resp.status_code == 200 and resp.json()["ok"] is True
        assert "no-store" in resp.headers.get("cache-control", "")
        set_cookie = resp.headers.get("set-cookie", "")
        assert "zw_session=" in set_cookie and ("Max-Age=0" in set_cookie or "expires=" in set_cookie.lower())
        assert client.get("/api/me").status_code == 401

    def test_logout_without_session_is_harmless(self, client):
        assert client.post("/api/logout").status_code == 200


class TestProtectedPages:
    def test_dashboard_data_refused_when_signed_out(self, client):
        resp = client.get("/api/dashboard", follow_redirects=False)
        assert resp.status_code == 401 and "no-store" in resp.headers.get("cache-control", "")

    def test_existing_dashboard_served_when_signed_in(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        resp = client.get("/dashboard", follow_redirects=False)
        assert resp.status_code == 200 and "<title>Dashboard — Zoey Wallet</title>" in resp.text

    def test_dashboard_redirects_when_session_expired(self, client, db_session, monkeypatch):
        user = _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        from backend import auth
        monkeypatch.setattr(auth, "SESSION_TTL_HOURS", -1.0)
        client.cookies.set("zw_session", auth.create_access_token(user_id=user.id, email=user.email, name=user.name))
        assert client.get("/dashboard", follow_redirects=False).status_code == 302
        assert client.get("/api/me").status_code == 401

    def test_existing_dashboard_guard_unchanged(self, client):
        resp = client.get("/dashboard", follow_redirects=False)
        assert resp.status_code == 302 and resp.headers["location"] == "/login"

    def test_public_login_flow_preserved(self, client, db_session):
        assert client.get("/login", follow_redirects=False).status_code == 200
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        resp = client.get("/login", follow_redirects=False)
        assert resp.status_code == 302 and resp.headers["location"] == "/dashboard"


# ---------------------------------------------------------------------------
# Phase 3B additions
# ---------------------------------------------------------------------------

class TestLogin:
    def test_invalid_password_is_401_and_sets_no_session(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        resp = client.post("/api/login", json={"email": "abiodun@example.com", "password": "wrong-password"})
        assert resp.status_code == 401 and resp.json()["message"] == "Incorrect email or password."
        assert "zw_session" not in resp.headers.get("set-cookie", "")
        assert client.get("/api/me").status_code == 401

    def test_unknown_email_gets_the_same_generic_401(self, client):
        resp = client.post("/api/login", json={"email": "nobody@example.com", "password": "whatever-123"})
        assert resp.status_code == 401 and resp.json()["message"] == "Incorrect email or password."

    def test_session_cookie_flags_in_production_mode(self, client, db_session, monkeypatch):
        monkeypatch.setenv("COOKIE_SECURE", "true")   # the production default
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        resp = client.post("/api/login", json={"email": "abiodun@example.com", "password": PASSWORD})
        cookie = resp.headers["set-cookie"]
        assert cookie.startswith("zw_session=")
        assert "HttpOnly" in cookie and "Secure" in cookie and "samesite=lax" in cookie.lower()

    def test_login_response_body_never_contains_the_token(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        resp = client.post("/api/login", json={"email": "abiodun@example.com", "password": PASSWORD})
        token = resp.cookies.get("zw_session") or client.cookies.get("zw_session")
        assert token and token not in resp.text
        assert set(resp.json()["user"]) == {"name", "email"}


class TestDashboardData:
    def test_requires_session_and_is_never_cached(self, client):
        resp = client.get("/api/dashboard")
        assert resp.status_code == 401 and "no-store" in resp.headers.get("cache-control", "")

    def test_not_accessible_after_logout(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        assert client.get("/api/dashboard").status_code == 200
        client.post("/api/logout")
        assert client.get("/api/dashboard").status_code == 401
        assert client.get("/api/me").status_code == 401

    def test_deleted_account_cannot_read_dashboard(self, client, db_session):
        user = _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        db_session.delete(user)
        db_session.commit()
        resp = client.get("/api/dashboard")
        assert resp.status_code == 401 and "zw_session=" in resp.headers.get("set-cookie", "")

    def test_tampered_cookie_cannot_read_dashboard(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        client.cookies.set("zw_session", client.cookies.get("zw_session")[:-3] + "abc")
        assert client.get("/api/dashboard").status_code == 401


class TestRouteInventory:
    PUBLIC = {"/api/healthz", "/api/markets/ticker", "/api/auth/config", "/api/auth/verify-email",
              "/", "/login", "/forgot-password.html", "/reset-password.html"}

    def test_every_private_get_route_refuses_anonymous_visitors(self, client):
        from fastapi.routing import APIRoute
        from api.index import app
        checked = []
        for route in app.routes:
            if not isinstance(route, APIRoute) or "GET" not in route.methods or "{" in route.path:
                continue
            if route.path in self.PUBLIC:
                continue
            resp = client.get(route.path, follow_redirects=False)
            checked.append(route.path)
            assert resp.status_code in (401, 302, 403), f"{route.path} -> {resp.status_code}"
            if resp.status_code == 302:
                assert resp.headers["location"] == "/login"
        assert {"/api/me", "/api/dashboard", "/dashboard"} <= set(checked)

    def test_refresh_after_logout_stays_signed_out(self, client, db_session):
        _create_test_user(db_session, email="abiodun@example.com", password=PASSWORD)
        _login(client)
        assert client.get("/dashboard", follow_redirects=False).status_code == 200
        client.post("/api/logout")
        for _ in range(2):   # a refresh is just the same request again
            resp = client.get("/dashboard", follow_redirects=False)
            assert resp.status_code == 302 and resp.headers["location"] == "/login"
            assert client.get("/api/me").status_code == 401
