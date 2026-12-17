"""
FastAPI route tests for Phase 3C server-side session revocation.

Each test gets a fresh app + throwaway SQLite database (same approach as
tests/test_api.py), with SESSION_REVOCATION_ENABLED switched on *before*
the app is imported. A separate test proves that with the flag OFF the
user_sessions table isn't created and today's stateless behaviour holds.

    pytest tests/test_session_revocation.py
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

PASSWORD = "correct-horse-battery"


def _fresh_app(tmp_path, monkeypatch, *, enabled: bool):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("SESSION_REVOCATION_ENABLED", "true" if enabled else "false")
    for mod in list(sys.modules):
        if mod == "api.index" or mod.startswith("backend."):
            del sys.modules[mod]
    from fastapi.testclient import TestClient
    from api.index import app
    return TestClient(app)


@pytest.fixture()
def rclient(tmp_path, monkeypatch):
    with _fresh_app(tmp_path, monkeypatch, enabled=True) as c:
        yield c


@pytest.fixture()
def rdb(rclient):
    from backend.database import SessionLocal
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _user(db, email="abiodun@example.com", name="Abiodun Oladipo"):
    from backend.auth import hash_password
    from backend.database import create_user
    return create_user(db, email=email, name=name, password_hash=hash_password(PASSWORD), email_verified=True)


def _login(client, email="abiodun@example.com"):
    r = client.post("/api/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return client.cookies.get("zw_session")


def _sessions(db):
    from backend.models import UserSession
    db.expire_all()
    return db.query(UserSession).all()


class TestRevocation:
    def test_login_records_a_hashed_server_side_session(self, rclient, rdb):
        _user(rdb)
        token = _login(rclient)
        rows = _sessions(rdb)
        assert len(rows) == 1 and rows[0].revoked_at is None
        from backend.auth import decode_access_token
        from backend.session_store import hash_session_id
        sid = decode_access_token(token)["sid"]
        assert rows[0].sid_hash == hash_session_id(sid) and sid not in rows[0].sid_hash

    def test_copied_token_is_rejected_after_logout(self, rclient, rdb):
        _user(rdb)
        stolen = _login(rclient)
        assert rclient.get("/api/me").status_code == 200
        assert rclient.post("/api/logout").status_code == 200
        rclient.cookies.set("zw_session", stolen)          # replay the copy taken before logout
        assert rclient.get("/api/me").status_code == 401
        assert rclient.get("/api/dashboard").status_code == 401
        assert rclient.get("/dashboard", follow_redirects=False).status_code == 302
        assert _sessions(rdb)[0].revoked_reason == "logout"

    def test_logout_on_one_device_keeps_the_other(self, rclient, rdb):
        _user(rdb)
        laptop = _login(rclient)
        rclient.cookies.clear()
        phone = _login(rclient)
        rclient.cookies.set("zw_session", laptop)
        rclient.post("/api/logout")
        rclient.cookies.set("zw_session", phone)
        assert rclient.get("/api/me").status_code == 200
        rclient.cookies.set("zw_session", laptop)
        assert rclient.get("/api/me").status_code == 401

    def test_password_reset_revokes_all_sessions(self, rclient, rdb):
        from backend.database import set_password_reset_token
        from backend.email_verification import hash_token
        from datetime import datetime, timedelta, timezone
        user = _user(rdb)
        old = _login(rclient)
        set_password_reset_token(rdb, user, token_hash=hash_token("reset-token-123"),
                                 expires_at=datetime.now(timezone.utc) + timedelta(minutes=30))
        r = rclient.post("/api/auth/reset-password",
                         json={"token": "reset-token-123", "password": "N3w-correct-horse!", "confirm_password": "N3w-correct-horse!"})
        assert r.status_code == 200, r.text
        rclient.cookies.set("zw_session", old)
        assert rclient.get("/api/me").status_code == 401
        assert all(s.revoked_at is not None for s in _sessions(rdb))

    def test_token_without_session_id_is_refused_when_enabled(self, rclient, rdb):
        user = _user(rdb)
        from backend.auth import create_access_token
        rclient.cookies.set("zw_session", create_access_token(user_id=user.id, email=user.email, name=user.name))
        assert rclient.get("/api/me").status_code == 401

    def test_expired_session_record_is_refused(self, rclient, rdb):
        from datetime import datetime, timedelta, timezone
        _user(rdb)
        _login(rclient)
        row = _sessions(rdb)[0]
        row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        rdb.commit()
        assert rclient.get("/api/me").status_code == 401

    def test_deleting_the_user_removes_their_sessions(self, rclient, rdb):
        user = _user(rdb)
        _login(rclient)
        rdb.delete(user)
        rdb.commit()
        assert rclient.get("/api/me").status_code == 401

    def test_logout_is_idempotent_and_safe_without_a_session(self, rclient, rdb):
        _user(rdb)
        _login(rclient)
        assert rclient.post("/api/logout").status_code == 200
        assert rclient.post("/api/logout").status_code == 200
        rclient.cookies.clear()
        assert rclient.post("/api/logout").status_code == 200


class TestDisabledByDefault:
    def test_flag_off_creates_no_table_and_stays_stateless(self, tmp_path, monkeypatch):
        with _fresh_app(tmp_path, monkeypatch, enabled=False) as client:
            from sqlalchemy import inspect
            from backend.database import SessionLocal, engine
            assert "user_sessions" not in inspect(engine).get_table_names()
            db = SessionLocal()
            try:
                _user(db)
            finally:
                db.close()
            token = _login(client)
            from backend.auth import decode_access_token
            assert "sid" not in decode_access_token(token)
            assert client.get("/api/me").status_code == 200


class TestCaching:
    def test_every_api_route_answers_no_store(self, rclient, rdb):
        from fastapi.routing import APIRoute
        from api.index import app
        for route in app.routes:
            if isinstance(route, APIRoute) and route.path.startswith("/api/") and "GET" in route.methods and "{" not in route.path:
                if route.path == "/api/markets/ticker":
                    continue   # calls an external provider; covered by the middleware test below
                resp = rclient.get(route.path, follow_redirects=False)
                assert "no-store" in resp.headers.get("cache-control", ""), route.path

    def test_middleware_adds_no_store_when_a_route_sets_nothing(self, rclient):
        assert "no-store" in rclient.get("/api/healthz").headers.get("cache-control", "")
