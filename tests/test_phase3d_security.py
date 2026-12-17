"""
Phase 3D security hardening:

  1. CSRF / login CSRF: same-origin + JSON-only for every state-changing request
     (backend/request_security.py, middleware in api/index.py).
  2. Session invalidation: logout revokes copied tokens (with
     SESSION_REVOCATION_ENABLED), and a password reset ends every earlier
     session -- with revocation on AND off (`pwv` claim, backend/session_guard.py).
  3. Shared, database-backed rate limiting by IP and by account, without
     trusting client-supplied forwarding headers (backend/rate_limit.py).

Each test gets a fresh app and a throwaway SQLite file, like tests/test_api.py.

    pytest tests/test_phase3d_security.py
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ["COOKIE_SECURE"] = "false"
os.environ["RATE_LIMIT_MAX"] = "1000"

PASSWORD = "correct-horse-battery"
NEW_PASSWORD = "Another-Strong-Passw0rd!"
SAME = {"Origin": "http://testserver"}
EVIL = {"Origin": "https://evil.example"}


def _fresh(tmp_path, monkeypatch, **env):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    defaults = {"SESSION_REVOCATION_ENABLED": "false", "RATE_LIMIT_STORE": "memory", "RATE_LIMIT_MAX": "1000"}
    for k, v in {**defaults, **env}.items():
        monkeypatch.setenv(k, v)
    for k in ("CLIENT_IP_HEADER", "VERCEL", "ALLOWED_ORIGINS", "APP_BASE_URL"):
        if k not in env:
            monkeypatch.delenv(k, raising=False)
    for mod in list(sys.modules):
        # "backend" itself too: `from backend import x` would otherwise hand
        # back the previous test's submodule (and its in-memory counters).
        if mod in ("api.index", "backend") or mod.startswith("backend."):
            del sys.modules[mod]
    from fastapi.testclient import TestClient
    from api.index import app
    return TestClient(app, client=("198.51.100.200", 50000))   # a real IP, as behind a proxy


@pytest.fixture()
def make_app(tmp_path, monkeypatch):
    clients = []

    def factory(**env):
        c = _fresh(tmp_path, monkeypatch, **env)
        c.__enter__()
        clients.append(c)
        return c
    yield factory
    for c in clients:
        c.__exit__(None, None, None)


def _db():
    from backend.database import SessionLocal
    return SessionLocal()


def _user(email="abiodun@example.com", password=PASSWORD, name="Abiodun Oladipo"):
    from backend.auth import hash_password
    from backend.database import create_user
    db = _db()
    try:
        return create_user(db, email=email, name=name, password_hash=hash_password(password), email_verified=True).id
    finally:
        db.close()


def _login(client, email="abiodun@example.com", password=PASSWORD, headers=SAME):
    return client.post("/api/login", json={"email": email, "password": password}, headers=headers)


def _signed_in(client):
    r = _login(client)
    assert r.status_code == 200, r.text
    return client.cookies.get("zw_session")


def _with_cookie(client, token):
    client.cookies.clear()
    if token:
        client.cookies.set("zw_session", token)


def _reset_link_for(email: str) -> str:
    """Issues a reset token directly in the database (the email itself is not sent in tests)."""
    import secrets
    from datetime import datetime, timedelta, timezone
    from backend.database import find_user_by_email, set_password_reset_token
    from backend.email_verification import hash_token
    raw = secrets.token_urlsafe(32)
    db = _db()
    try:
        user = find_user_by_email(db, email)
        set_password_reset_token(db, user, token_hash=hash_token(raw), expires_at=datetime.now(timezone.utc) + timedelta(minutes=30))
    finally:
        db.close()
    return raw


# ===========================================================================
# 1. CSRF and origin validation
# ===========================================================================

class TestLoginCsrf:
    def test_cross_origin_login_is_refused_and_sets_no_session(self, make_app):
        c = make_app(); _user()
        r = _login(c, headers=EVIL)
        assert r.status_code == 403 and r.json()["code"] == "origin_rejected"
        assert "zw_session" not in r.headers.get("set-cookie", "")
        assert "no-store" in r.headers.get("cache-control", "")
        assert c.get("/api/me").status_code == 401

    def test_text_plain_json_body_is_refused(self, make_app):
        """The classic login-CSRF vector: a cross-site form or no-cors fetch can
        only send text/plain, so the body must not be accepted as JSON."""
        c = make_app(); _user()
        body = '{"email":"abiodun@example.com","password":"%s"}' % PASSWORD
        for headers in ({"Content-Type": "text/plain"}, {**SAME, "Content-Type": "text/plain;charset=UTF-8"}):
            r = c.post("/api/login", content=body, headers=headers)
            assert r.status_code == 415 and r.json()["code"] == "unsupported_media_type"
        assert c.get("/api/me").status_code == 401

    @pytest.mark.parametrize("kind", ["form", "multipart"])
    def test_form_encodings_are_refused(self, make_app, kind):
        c = make_app(); _user()
        if kind == "form":
            r = c.post("/api/login", data={"email": "abiodun@example.com", "password": PASSWORD}, headers=SAME)
        else:
            r = c.post("/api/login", files={"email": (None, "abiodun@example.com")}, headers=SAME)
        assert r.status_code == 415

    def test_same_origin_browser_login_still_works(self, make_app):
        c = make_app(); _user()
        r = _login(c, headers={**SAME, "Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200 and c.get("/api/me").status_code == 200

    def test_non_browser_client_without_origin_still_works(self, make_app):
        c = make_app(); _user()
        assert _login(c, headers={}).status_code == 200

    @pytest.mark.parametrize("headers", [
        {"Origin": "null"},
        {"Origin": "https://testserver.evil.example"},
        {"Origin": "http://testserver:8001"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
        {"Referer": "https://evil.example/login"},
    ])
    def test_other_cross_site_signals_are_refused(self, make_app, headers):
        c = make_app(); _user()
        assert _login(c, headers=headers).status_code == 403

    def test_http_origin_cannot_post_to_https_site(self, make_app, tmp_path, monkeypatch):
        c = make_app(); _user()
        from fastapi.testclient import TestClient
        from api.index import app
        with TestClient(app, base_url="https://zoeywallet.test") as s:
            assert _login(s, headers={"Origin": "http://zoeywallet.test"}).status_code == 403
            assert _login(s, headers={"Origin": "https://zoeywallet.test"}).status_code == 200

    def test_configured_origins_are_allowed(self, make_app):
        c = make_app(ALLOWED_ORIGINS="https://www.zoeywallet.test, https://app.zoeywallet.test")
        _user()
        assert _login(c, headers={"Origin": "https://app.zoeywallet.test"}).status_code == 200
        assert _login(c, headers={"Origin": "https://other.zoeywallet.test"}).status_code == 403


class TestStateChangingEndpoints:
    @pytest.mark.parametrize("path,body", [
        ("/api/leads", {"name": "A B", "email": "a@example.com"}),
        ("/api/auth/signup", {"name": "A B", "email": "new@example.com", "password": "Str0ng-Password!", "confirm_password": "Str0ng-Password!"}),
        ("/api/auth/resend-verification", {"email": "a@example.com"}),
        ("/api/auth/request-password-reset", {"email": "a@example.com"}),
        ("/api/auth/reset-password", {"token": "x", "password": "Str0ng-Password!", "confirm_password": "Str0ng-Password!"}),
        ("/api/auth/google", {"credential": "x"}),
        ("/api/logout", None),
    ])
    def test_every_state_changing_endpoint_refuses_cross_origin(self, make_app, path, body):
        c = make_app()
        r = c.post(path, json=body, headers=EVIL) if body is not None else c.post(path, headers=EVIL)
        assert r.status_code == 403 and r.json()["code"] == "origin_rejected"

    def test_cross_site_logout_cannot_end_a_session(self, make_app):
        c = make_app(); _user(); _signed_in(c)
        assert c.post("/api/logout", headers=EVIL).status_code == 403
        assert c.get("/api/me").status_code == 200

    def test_same_origin_bodyless_logout_works(self, make_app):
        c = make_app(); _user(); _signed_in(c)
        assert c.post("/api/logout", headers=SAME).status_code == 200
        assert c.get("/api/me").status_code == 401

    def test_put_patch_delete_are_covered_too(self, make_app):
        c = make_app()
        for method in ("PUT", "PATCH", "DELETE"):
            assert c.request(method, "/api/logout", headers=EVIL).status_code == 403

    def test_reads_are_not_affected(self, make_app):
        c = make_app(); _user(); _signed_in(c)
        assert c.get("/api/me", headers=EVIL).status_code == 200
        assert c.get("/api/auth/config", headers=EVIL).status_code == 200

    def test_malformed_json_still_gets_the_existing_422(self, make_app):
        c = make_app()
        r = c.post("/api/login", content="{not json", headers={**SAME, "Content-Type": "application/json"})
        assert r.status_code == 422 and r.json()["message"] == "Enter a valid email and password."

    def test_refusals_are_logged_without_secrets(self, make_app, caplog):
        c = make_app(); _user()
        with caplog.at_level(logging.WARNING, logger="zoey.security"):
            c.post("/api/login", json={"email": "abiodun@example.com", "password": PASSWORD}, headers=EVIL)
        text = caplog.text
        assert "cross-site" in text and PASSWORD not in text and "abiodun@" not in text

    def test_every_frontend_body_post_declares_json(self):
        """The existing pages already send application/json, so they keep working."""
        import re
        root = Path(__file__).resolve().parent.parent
        for name in ("index.html", "login.html", "contact.js", "forgot-password.html", "reset-password.html"):
            src = (root / name).read_text(encoding="utf-8")
            for m in re.finditer(r"fetch\([^)]*?\{\s*method:\s*'POST'(.{0,200})", src, re.S):
                assert "'Content-Type': 'application/json'" in m.group(1), name


class TestOriginHelpers:
    def test_normalize_origin(self):
        from backend.request_security import normalize_origin
        assert normalize_origin("https://Example.COM:443/x") == ("https", "example.com")
        assert normalize_origin("http://127.0.0.1:8000") == ("http", "127.0.0.1:8000")
        assert normalize_origin("null") is None and normalize_origin("javascript:alert(1)") is None
        assert normalize_origin("https://[::1]:8443") == ("https", "[::1]:8443")


# ===========================================================================
# 2. Logout, copied tokens and password reset
# ===========================================================================

class TestSessionInvalidation:
    def test_copied_cookie_is_refused_after_logout_with_revocation(self, make_app):
        c = make_app(SESSION_REVOCATION_ENABLED="true"); _user()
        copied = _signed_in(c)
        assert c.post("/api/logout", headers=SAME).status_code == 200
        _with_cookie(c, copied)
        assert c.get("/api/me").status_code == 401
        assert c.get("/api/dashboard").status_code == 401
        assert c.get("/dashboard", follow_redirects=False).status_code == 302
        assert c.get("/app", follow_redirects=False).status_code == 302

    def test_logging_out_one_device_keeps_the_other(self, make_app):
        c = make_app(SESSION_REVOCATION_ENABLED="true"); _user()
        a = _signed_in(c); c.cookies.clear()
        b = _signed_in(c)
        c.post("/api/logout", headers=SAME)
        _with_cookie(c, a); assert c.get("/api/me").status_code == 200
        _with_cookie(c, b); assert c.get("/api/me").status_code == 401

    def test_without_revocation_a_copied_cookie_survives_logout(self, make_app):
        """Documents the production default (SESSION_REVOCATION_ENABLED=false):
        logout clears this browser only. Enabling revocation needs the
        user_sessions migration -- see the Phase 3 sign-off notes."""
        c = make_app(SESSION_REVOCATION_ENABLED="false"); _user()
        copied = _signed_in(c)
        c.post("/api/logout", headers=SAME)
        _with_cookie(c, copied)
        assert c.get("/api/me").status_code == 200

    @pytest.mark.parametrize("revocation", ["true", "false"])
    def test_password_reset_ends_every_existing_session(self, make_app, revocation):
        c = make_app(SESSION_REVOCATION_ENABLED=revocation); _user()
        first = _signed_in(c); c.cookies.clear()
        second = _signed_in(c); c.cookies.clear()
        raw = _reset_link_for("abiodun@example.com")
        r = c.post("/api/auth/reset-password", json={"token": raw, "password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD}, headers=SAME)
        assert r.status_code == 200, r.text
        for token in (first, second):
            _with_cookie(c, token)
            assert c.get("/api/me").status_code == 401
            assert c.get("/app", follow_redirects=False).status_code == 302
        c.cookies.clear()
        assert _login(c).status_code == 401
        assert _login(c, password=NEW_PASSWORD).status_code == 200
        assert c.get("/api/me").status_code == 200

    def test_reset_revokes_server_side_records_when_enabled(self, make_app):
        c = make_app(SESSION_REVOCATION_ENABLED="true"); _user()
        _signed_in(c); c.cookies.clear()
        raw = _reset_link_for("abiodun@example.com")
        c.post("/api/auth/reset-password", json={"token": raw, "password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD}, headers=SAME)
        from backend.models import UserSession
        db = _db()
        try:
            rows = db.query(UserSession).all()
            assert rows and all(r.revoked_at is not None and r.revoked_reason == "password_reset" for r in rows)
        finally:
            db.close()

    def test_token_without_password_version_is_refused(self, make_app):
        c = make_app(); uid = _user()
        from backend import auth
        _with_cookie(c, auth.create_access_token(user_id=uid, email="abiodun@example.com", name="A"))
        assert c.get("/api/me").status_code == 401

    def test_token_with_a_stale_password_version_is_refused(self, make_app):
        c = make_app(); uid = _user()
        from backend import auth
        stale = auth.password_fingerprint(auth.hash_password("an-old-password"))
        _with_cookie(c, auth.create_access_token(user_id=uid, email="abiodun@example.com", name="A", password_version=stale))
        assert c.get("/api/me").status_code == 401

    def test_password_version_reveals_nothing_about_the_hash(self, make_app):
        make_app()
        from backend import auth
        h = auth.hash_password(PASSWORD)
        fp = auth.password_fingerprint(h)
        assert len(fp) == 32 and fp not in h and h.split(":")[-1][:32] != fp
        assert auth.password_fingerprint(None) != fp


# ===========================================================================
# 3. Rate limiting
# ===========================================================================

def _rows():
    from backend.models import AuthRateLimit
    db = _db()
    try:
        return db.query(AuthRateLimit).all()
    finally:
        db.close()


class TestRateLimitStore:
    def test_database_store_counts_in_the_shared_table(self, make_app):
        make_app(RATE_LIMIT_STORE="database")
        from backend import rate_limit
        lim = rate_limit.Limit(3, 600)
        db = _db()
        try:
            results = [rate_limit.hit(db, "login", "ip", "203.0.113.5", lim, now=1_000_000) for _ in range(4)]
        finally:
            db.close()
        assert results == [False, False, False, True]
        rows = _rows()
        assert len(rows) == 1 and rows[0].hits == 4

    def test_counts_survive_a_new_instance(self, make_app):
        """A second Vercel instance has empty memory but the same database."""
        make_app(RATE_LIMIT_STORE="database")
        from backend import rate_limit
        lim = rate_limit.Limit(2, 600)
        db = _db()
        try:
            rate_limit.hit(db, "login", "ip", "203.0.113.5", lim, now=1_000_000)
            rate_limit.hit(db, "login", "ip", "203.0.113.5", lim, now=1_000_001)
            rate_limit.reset_memory_store()        # "new instance"
            assert rate_limit.hit(db, "login", "ip", "203.0.113.5", lim, now=1_000_002) is True
        finally:
            db.close()

    def test_table_holds_no_raw_ip_or_email(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database"); _user()
        _login(c, password="wrong-password")
        stored = " ".join(f"{r.key_hash}" for r in _rows())
        assert _rows() and "abiodun" not in stored and "testclient" not in stored
        assert all(len(r.key_hash) == 64 for r in _rows())

    def test_sliding_window_and_expiry(self, make_app):
        make_app()
        from backend import rate_limit
        lim = rate_limit.Limit(2, 100)
        assert not rate_limit.hit(None, "s", "ip", "x", lim, now=1000)
        assert not rate_limit.hit(None, "s", "ip", "x", lim, now=1001)
        assert rate_limit.hit(None, "s", "ip", "x", lim, now=1002)
        # just into the next window the previous window still weighs ~full
        assert rate_limit.is_limited(None, "s", "ip", "x", lim, now=1101)
        # two windows later everything has aged out
        assert not rate_limit.is_limited(None, "s", "ip", "x", lim, now=1300)

    def test_clear(self, make_app):
        make_app(RATE_LIMIT_STORE="database")
        from backend import rate_limit
        lim = rate_limit.Limit(1, 600)
        db = _db()
        try:
            rate_limit.hit(db, "login", "account", "a@b.c", lim)
            assert rate_limit.is_limited(db, "login", "account", "a@b.c", lim)
            rate_limit.clear(db, "login", "account", "a@b.c")
            assert not rate_limit.is_limited(db, "login", "account", "a@b.c", lim)
        finally:
            db.close()

    def test_database_failure_falls_back_to_memory_not_to_no_limit(self, make_app, caplog):
        c = make_app(RATE_LIMIT_STORE="database", RATE_LIMIT_MAX="2"); _user()
        from sqlalchemy import text
        db = _db()
        try:
            db.execute(text("DROP TABLE auth_rate_limits")); db.commit()
        finally:
            db.close()
        with caplog.at_level(logging.ERROR, logger="zoey.ratelimit"):
            codes = [_login(c, password="wrong").status_code for _ in range(3)]
        assert codes == [401, 401, 429]
        assert "database store unavailable" in caplog.text

    def test_memory_store_is_the_default(self, make_app):
        make_app()
        from backend.database import rate_limit_store
        from sqlalchemy import inspect
        from backend.database import engine
        assert rate_limit_store() == "memory"
        assert "auth_rate_limits" not in inspect(engine).get_table_names()


class TestLoginRateLimits:
    def test_per_ip_limit_with_retry_after(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database", RATE_LIMIT_MAX="3"); _user()
        codes = [_login(c, password="wrong").status_code for _ in range(3)]
        r = _login(c)
        assert codes == [401, 401, 401] and r.status_code == 429
        assert r.json()["message"] == "Too many attempts. Please try again in a few minutes."
        assert int(r.headers["retry-after"]) > 0 and "zw_session" not in r.headers.get("set-cookie", "")

    def test_spoofed_x_forwarded_for_does_not_reset_the_ip_limit(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database", RATE_LIMIT_MAX="3"); _user()
        codes = [_login(c, password="wrong", headers={**SAME, "X-Forwarded-For": f"198.51.100.{i}"}).status_code
                 for i in range(5)]
        assert codes[-1] == 429

    def test_guessing_from_one_ip_is_stopped_for_that_account(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database"); _user()
        assert [_login(c, password="wrong").status_code for _ in range(5)] == [401] * 5
        r = _login(c)                                              # even the right password, from that IP
        assert r.status_code == 429 and c.get("/api/me").status_code == 401
        _user(email="other@example.com")
        assert _login(c, email="other@example.com").status_code == 200   # other accounts unaffected

    def test_attacker_ip_cannot_lock_the_owner_out(self, make_app):
        """Medium finding from review: one IP's failures must not block the owner elsewhere."""
        c = make_app(RATE_LIMIT_STORE="database", CLIENT_IP_HEADER="x-real-ip"); _user()
        for _ in range(6):
            _login(c, password="wrong", headers={**SAME, "x-real-ip": "203.0.113.66"})
        assert _login(c, headers={**SAME, "x-real-ip": "192.0.2.10"}).status_code == 200

    def test_distributed_attack_hits_the_cross_ip_cap(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database", CLIENT_IP_HEADER="x-real-ip", RATE_LIMIT_ACCOUNT_GLOBAL_MAX="8"); _user()
        codes = [_login(c, password="wrong", headers={**SAME, "x-real-ip": f"203.0.113.{i}"}).status_code for i in range(10)]
        assert codes[:8] == [401] * 8 and codes[8:] == [429, 429]
        r = _login(c, headers={**SAME, "x-real-ip": "192.0.2.10"})   # owner on a new browser: capped too
        assert r.status_code == 429

    def test_known_device_is_exempt_from_the_cross_ip_cap(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database", CLIENT_IP_HEADER="x-real-ip", RATE_LIMIT_ACCOUNT_GLOBAL_MAX="8"); _user()
        r = _login(c, headers={**SAME, "x-real-ip": "192.0.2.10"})
        assert r.status_code == 200 and c.cookies.get("zw_device")
        set_cookie = [h for h in r.headers.get_list("set-cookie") if h.startswith("zw_device=")][0].lower()
        assert "httponly" in set_cookie and "path=/api/login" in set_cookie and "samesite=lax" in set_cookie
        device = c.cookies.get("zw_device")
        c.post("/api/logout", headers=SAME); c.cookies.clear()
        for i in range(10):
            _login(c, password="wrong", headers={**SAME, "x-real-ip": f"203.0.113.{i}"})
        c.cookies.clear(); c.cookies.set("zw_device", device, path="/api/login")
        assert _login(c, headers={**SAME, "x-real-ip": "192.0.2.10"}).status_code == 200
        c.cookies.clear(); c.cookies.set("zw_device", device.split(".")[0] + ".forged", path="/api/login")
        assert _login(c, headers={**SAME, "x-real-ip": "192.0.2.11"}).status_code == 429

    def test_known_device_token_is_bound_to_account_password_and_expiry(self, make_app):
        make_app()
        from backend.rate_limit import is_known_device, known_device_token
        t = known_device_token("a@example.com", "pwv-1", now=1_000_000)
        assert is_known_device(t, "a@example.com", "pwv-1", now=1_000_100)
        assert not is_known_device(t, "b@example.com", "pwv-1", now=1_000_100)
        assert not is_known_device(t, "a@example.com", "pwv-2", now=1_000_100)        # password changed
        assert not is_known_device(t, "a@example.com", None, now=1_000_100)
        assert not is_known_device(t, "a@example.com", "pwv-1", now=1_000_000 + 181 * 86400)
        assert not is_known_device("garbage", "a@example.com", "pwv-1") and not is_known_device(None, "a@example.com", "pwv-1")
        assert not is_known_device("1000000.\u00e9\u00e9", "a@example.com", "pwv-1")   # non-ASCII: no crash

    def test_non_ascii_device_cookie_does_not_break_login(self, make_app):
        c = make_app(); _user()
        c.cookies.set("zw_device", "1000000.%C3%A9", path="/api/login")
        assert _login(c).status_code == 200

    def test_password_reset_invalidates_device_cookies(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database", CLIENT_IP_HEADER="x-real-ip", RATE_LIMIT_ACCOUNT_GLOBAL_MAX="8"); _user()
        assert _login(c, headers={**SAME, "x-real-ip": "192.0.2.10"}).status_code == 200
        device = c.cookies.get("zw_device")
        c.cookies.clear()
        raw = _reset_link_for("abiodun@example.com")
        c.post("/api/auth/reset-password", json={"token": raw, "password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD}, headers=SAME)
        for i in range(10):
            _login(c, password="wrong", headers={**SAME, "x-real-ip": f"203.0.113.{i}"})
        c.cookies.clear(); c.cookies.set("zw_device", device, path="/api/login")
        assert _login(c, password=NEW_PASSWORD, headers={**SAME, "x-real-ip": "192.0.2.12"}).status_code == 429

    def test_parallel_burst_cannot_exceed_the_account_limit(self, make_app):
        """Low finding from review: attempts are counted before the password check."""
        c = make_app(RATE_LIMIT_STORE="database"); _user()
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=12) as pool:
            codes = list(pool.map(lambda _: _login(c, password="wrong").status_code, range(12)))
        assert codes.count(401) <= 5 and codes.count(429) >= 7, codes

    def test_unknown_client_ip_skips_per_ip_limit_but_not_account_limits(self, make_app, tmp_path, monkeypatch):
        # Misconfiguration only (no usable client IP): per-IP and account+IP
        # buckets are skipped so one client can't lock out everyone; the
        # cross-IP account cap still applies.
        c = make_app(RATE_LIMIT_STORE="database", RATE_LIMIT_MAX="2", RATE_LIMIT_ACCOUNT_GLOBAL_MAX="5"); _user()
        from fastapi.testclient import TestClient
        from api.index import app
        with TestClient(app, client=("not-an-ip", 1)) as u:
            assert [_login(u, email=f"user{i}@example.com", password="x").status_code for i in range(4)] == [401] * 4
            assert [_login(u, password="wrong").status_code for _ in range(6)][-1] == 429

    def test_unknown_email_is_treated_identically(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database")
        codes = [_login(c, email="nobody@example.com", password="wrong").status_code for _ in range(6)]
        assert codes == [401] * 5 + [429]

    def test_successful_login_clears_failed_attempts(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database"); _user()
        for _ in range(4):
            assert _login(c, password="wrong").status_code == 401
        assert _login(c).status_code == 200
        c.post("/api/logout", headers=SAME)
        for _ in range(4):
            assert _login(c, password="wrong").status_code == 401
        assert _login(c).status_code == 200

    def test_password_reset_lifts_the_lockout(self, make_app):
        c = make_app(RATE_LIMIT_STORE="database"); _user()
        for _ in range(5):
            _login(c, password="wrong")
        assert _login(c).status_code == 429
        raw = _reset_link_for("abiodun@example.com")
        c.post("/api/auth/reset-password", json={"token": raw, "password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD}, headers=SAME)
        assert _login(c, password=NEW_PASSWORD).status_code == 200


class TestEmailSendLimits:
    @pytest.mark.parametrize("path", ["/api/auth/request-password-reset", "/api/auth/resend-verification"])
    def test_per_address_cap(self, make_app, path):
        c = make_app(RATE_LIMIT_STORE="database", CLIENT_IP_HEADER="x-real-ip"); _user()
        codes = [c.post(path, json={"email": "abiodun@example.com"}, headers={**SAME, "x-real-ip": f"192.0.2.{i}"}).status_code
                 for i in range(4)]
        assert codes == [200, 200, 200, 429]
        assert c.post(path, json={"email": "someone-else@example.com"}, headers={**SAME, "x-real-ip": "192.0.2.50"}).status_code == 200
        unknown = [c.post(path, json={"email": "ghost@example.com"}, headers={**SAME, "x-real-ip": f"192.0.2.{60 + i}"}).status_code
                   for i in range(4)]
        assert unknown == [200, 200, 200, 429]


class TestClientIp:
    def _req(self, headers=None, peer="10.0.0.7"):
        from starlette.requests import Request
        raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
        return Request({"type": "http", "method": "GET", "path": "/", "headers": raw, "client": (peer, 1234),
                        "query_string": b"", "scheme": "http", "server": ("testserver", 80)})

    def test_forwarding_headers_are_ignored_by_default(self, make_app, monkeypatch):
        make_app()
        from backend.request_security import client_ip
        assert client_ip(self._req({"X-Forwarded-For": "1.2.3.4", "X-Real-IP": "5.6.7.8"})) == "10.0.0.7"

    def test_configured_header_rightmost_entry(self, make_app):
        make_app(CLIENT_IP_HEADER="x-forwarded-for")
        from backend.request_security import client_ip
        assert client_ip(self._req({"X-Forwarded-For": "6.6.6.6, 203.0.113.9"})) == "203.0.113.9"
        assert client_ip(self._req({"X-Forwarded-For": "not-an-ip"})) == "10.0.0.7"

    def test_vercel_default_header(self, make_app):
        make_app(VERCEL="1")
        from backend.request_security import client_ip
        assert client_ip(self._req({"x-vercel-forwarded-for": "203.0.113.20", "X-Forwarded-For": "1.1.1.1"})) == "203.0.113.20"

    def test_ipv6_grouped_by_64_and_mapped_ipv4(self, make_app):
        make_app()
        from backend.request_security import client_ip
        a = client_ip(self._req(peer="2001:db8:1:2::1"))
        b = client_ip(self._req(peer="2001:db8:1:2:ffff::9"))
        assert a == b == "2001:db8:1:2::/64"
        assert client_ip(self._req(peer="::ffff:203.0.113.7")) == "203.0.113.7"
