"""
Tests for the FastAPI backend. Run with:

    pytest

(from the project root, with your virtualenv active and requirements-dev.txt
installed). This uses FastAPI's TestClient (httpx under the hood) — it
calls the `app` object directly in-process, no real network involved, so it
runs the exact same code path a real request would without needing a
server running.

Each test gets its own throwaway SQLite database (a temp file, deleted
automatically at the end of the test session) via the `db_url` /
`client` fixtures below, so tests never touch your real local.db and never
depend on what any other test already did.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

# Make sure the project root (which contains the `backend` and `api`
# packages) is importable regardless of what directory pytest is invoked
# from.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ["COOKIE_SECURE"] = "false"  # TestClient doesn't use real HTTPS
# The rate limiter is keyed by client IP, and every request from TestClient
# shares the same fake IP — without raising this, a test file that makes
# more than RATE_LIMIT_MAX calls in a row would start tripping 429s that
# have nothing to do with what's actually being tested.
os.environ["RATE_LIMIT_MAX"] = "1000"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A fresh app + fresh SQLite file per test."""
    db_path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")

    # backend.database reads DATABASE_URL at *import time*, so every test
    # needs its own freshly-imported copy of the app/database modules
    # rather than reusing whatever was imported by an earlier test.
    for mod in list(sys.modules):
        if mod == "api.index" or mod.startswith("backend."):
            del sys.modules[mod]

    from fastapi.testclient import TestClient

    from api.index import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def db_session(client):
    """A SQLAlchemy session bound to the same throwaway database `client`
    is using, for tests that need to seed a user directly."""
    from backend.database import SessionLocal

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _create_test_user(db_session, email="jane@example.com", password="correct-horse-battery", name="Jane Doe", email_verified=True):
    from backend.auth import hash_password
    from backend.database import create_user

    # Defaults to already-verified: this helper seeds a user directly
    # against the database (like backend/create_user.py's CLI script), not
    # through the public self-serve signup form, so most existing tests
    # here are testing generic login/session mechanics and should not be
    # spuriously blocked by POST /api/login's new "please verify your
    # email" gate. Tests that specifically exercise that gate pass
    # email_verified=False explicitly (see TestLoginRequiresVerification).
    return create_user(db_session, email=email, name=name, password_hash=hash_password(password), email_verified=email_verified)


# ---------------------------------------------------------------------------
# POST /api/leads
# ---------------------------------------------------------------------------

class TestLeads:
    def test_successful_lead_capture(self, client):
        resp = client.post(
            "/api/leads",
            json={"name": "Alex Rivera", "email": "alex@example.com", "phone": "+12025550123", "interest": "Growth"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["success"] is True
        assert body["ok"] is True
        assert body["status"] == "created"
        assert "message" in body

    def test_lead_missing_name_is_rejected(self, client):
        resp = client.post("/api/leads", json={"email": "alex@example.com"})
        assert resp.status_code == 422
        body = resp.json()
        assert body["success"] is False
        assert "name" in body["errors"]

    def test_lead_invalid_email_is_rejected(self, client):
        resp = client.post("/api/leads", json={"name": "Alex Rivera", "email": "not-an-email"})
        assert resp.status_code == 422
        body = resp.json()
        assert body["success"] is False
        assert "email" in body["errors"]

    def test_lead_invalid_phone_is_rejected_when_supplied(self, client):
        resp = client.post(
            "/api/leads", json={"name": "Alex Rivera", "email": "alex@example.com", "phone": "abc"}
        )
        assert resp.status_code == 422
        assert "phone" in resp.json()["errors"]

    def test_lead_phone_and_interest_are_optional(self, client):
        resp = client.post("/api/leads", json={"name": "Alex Rivera", "email": "alex2@example.com"})
        assert resp.status_code == 200
        assert resp.json()["success"] is True

    def test_duplicate_email_updates_rather_than_errors(self, client):
        payload = {"name": "Alex Rivera", "email": "dup@example.com", "interest": "Growth"}
        first = client.post("/api/leads", json=payload)
        second = client.post("/api/leads", json={**payload, "name": "Alex R. Rivera"})
        assert first.status_code == 200 and second.status_code == 200
        assert first.json()["status"] == "created"
        assert second.json()["status"] == "duplicate"

    def test_frontend_alias_phone_e164_is_accepted(self, client):
        """The live 'Get started' form on index.html sends `phone_e164`, not
        `phone` — this must keep working without any frontend changes."""
        resp = client.post(
            "/api/leads",
            json={"name": "Alex Rivera", "email": "alex3@example.com", "phone_e164": "+12025550123"},
        )
        assert resp.status_code == 200
        assert resp.json()["success"] is True


# ---------------------------------------------------------------------------
# POST /api/login
# ---------------------------------------------------------------------------

class TestLogin:
    def test_successful_login(self, client, db_session):
        _create_test_user(db_session, email="jane@example.com", password="correct-horse-battery")
        resp = client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-battery"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["success"] is True
        assert body["user"]["email"] == "jane@example.com"
        # Never leak the password hash or the internal numeric id.
        assert "password_hash" not in body["user"]
        assert "id" not in body["user"]
        # The session cookie must actually be set.
        assert "zw_session" in resp.cookies

    def test_incorrect_password_is_rejected(self, client, db_session):
        _create_test_user(db_session, email="jane@example.com", password="correct-horse-battery")
        resp = client.post("/api/login", json={"email": "jane@example.com", "password": "wrong-password"})
        assert resp.status_code == 401
        assert resp.json()["success"] is False

    def test_unknown_email_gives_same_generic_message(self, client):
        resp = client.post("/api/login", json={"email": "nobody@example.com", "password": "whatever123"})
        assert resp.status_code == 401
        assert resp.json()["message"] == "Incorrect email or password."

    def test_missing_fields_rejected(self, client):
        resp = client.post("/api/login", json={"email": "jane@example.com"})
        assert resp.status_code == 422

    def test_invalid_email_format_rejected(self, client):
        resp = client.post("/api/login", json={"email": "not-an-email", "password": "whatever123"})
        assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Session-gated routes: /api/me, /api/dashboard, /api/logout
# ---------------------------------------------------------------------------

class TestSession:
    def test_me_requires_login(self, client):
        resp = client.get("/api/me")
        assert resp.status_code == 401

    def test_dashboard_requires_login(self, client):
        resp = client.get("/api/dashboard")
        assert resp.status_code == 401

    def test_me_and_dashboard_work_after_login(self, client, db_session):
        _create_test_user(db_session, email="jane@example.com", password="correct-horse-battery")
        login_resp = client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-battery"})
        assert login_resp.status_code == 200

        me_resp = client.get("/api/me")
        assert me_resp.status_code == 200
        assert me_resp.json()["user"]["email"] == "jane@example.com"

        dash_resp = client.get("/api/dashboard")
        assert dash_resp.status_code == 200
        data = dash_resp.json()["data"]
        # Honest empty state, not the old hard-coded mock -- see
        # TestDashboardHonestData below for the full set of assertions
        # around this (DriveWealth isn't integrated, so this user genuinely
        # has no brokerage account yet).
        assert "portfolioValue" in data
        assert data["hasBrokerageAccount"] is False
        assert data["holdings"] == []

    def test_logout_clears_session(self, client, db_session):
        _create_test_user(db_session, email="jane@example.com", password="correct-horse-battery")
        client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-battery"})
        assert client.get("/api/me").status_code == 200

        logout_resp = client.post("/api/logout")
        assert logout_resp.status_code == 200
        assert client.get("/api/me").status_code == 401


# ---------------------------------------------------------------------------
# Email verification: POST /api/auth/signup + GET /api/auth/verify-email +
# POST /api/auth/resend-verification
# ---------------------------------------------------------------------------
#
# SMTP_HOST/SMTP_USER/SMTP_PASSWORD/SMTP_FROM are blank in this project's
# .env today (see .env.example), so these tests monkeypatch
# api.index.send_verification_email rather than sending real mail -- that's
# a deliberate substitute for a mail server, not a shortcut around testing
# the surrounding logic (token generation/storage/expiry, the actual HTTP
# responses, and the DB state) for real. Once real SMTP credentials are
# set, the exact same request flow will additionally send a real email;
# nothing about that requires a different code path.

def _capture_sent_emails(monkeypatch):
    """Patches api.index.send_verification_email to record calls instead of
    talking to smtplib, and returns the list it appends to."""
    import api.index as api_index

    sent: list[dict] = []

    def _fake_send(*, to_email, name, verify_url):
        sent.append({"to_email": to_email, "name": name, "verify_url": verify_url})
        return True

    monkeypatch.setattr(api_index, "send_verification_email", _fake_send)
    return sent


def _extract_token(verify_url: str) -> str:
    import re

    m = re.search(r"token=([^&]+)", verify_url)
    assert m is not None, f"no token= query param in {verify_url!r}"
    return m.group(1)


class TestSignupVerification:
    def test_signup_creates_unverified_user_and_sends_verification_email(self, client, monkeypatch):
        sent = _capture_sent_emails(monkeypatch)

        resp = client.post(
            "/api/auth/signup",
            json={
                "name": "Jane Doe",
                "email": "jane@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["verification_email_sent"] is True
        assert body["requires_verification"] is True
        assert "verif" in body["message"].lower()
        # Signup must NOT auto-authenticate -- the new account is
        # unverified, and POST /api/login already refuses to authenticate
        # an unverified email/password account, so no session cookie is
        # issued here either. See TestSignupDoesNotAutoLogin below for the
        # dedicated regression tests on this contract.
        assert "zw_session" not in resp.cookies

        assert len(sent) == 1
        assert sent[0]["to_email"] == "jane@example.com"

        from backend.database import find_user_by_email

        # Needs its own db session bound to the same throwaway database.
        from backend.database import SessionLocal

        db = SessionLocal()
        try:
            user = find_user_by_email(db, "jane@example.com")
            assert user is not None
            assert user.email_verified is False
            assert user.auth_provider == "email"
        finally:
            db.close()

    def test_signup_still_succeeds_when_email_sending_fails(self, client, monkeypatch):
        """Account creation must never fail just because mail delivery is
        unavailable (e.g. SMTP_HOST/SMTP_USER/SMTP_PASSWORD/SMTP_FROM not
        configured)."""
        import api.index as api_index

        monkeypatch.setattr(api_index, "send_verification_email", lambda **kw: False)

        resp = client.post(
            "/api/auth/signup",
            json={
                "name": "No Mail",
                "email": "nomail@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["verification_email_sent"] is False
        assert "zw_session" not in resp.cookies  # account still created, but never auto-authenticated


# ---------------------------------------------------------------------------
# backend/email_sender.py: the SMTP transport itself (provider-neutral
# SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASSWORD/SMTP_FROM configuration).
# Everything in TestSignupVerification above exercises this only through
# the monkeypatched api.index.send_verification_email; these tests instead
# exercise backend.email_sender's own is_email_configured()/port-parsing
# logic directly, without touching smtplib or any network.
# ---------------------------------------------------------------------------

class TestEmailSenderConfiguration:
    def test_is_email_configured_requires_every_field(self, monkeypatch):
        import backend.email_sender as email_sender

        fields = ["SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM"]
        for field in fields:
            monkeypatch.setattr(email_sender, field, "set")
        monkeypatch.setattr(email_sender, "SMTP_PORT", 587)
        assert email_sender.is_email_configured() is True

        # Blanking any single required field must make it False again.
        for field in fields:
            monkeypatch.setattr(email_sender, field, "")
            assert email_sender.is_email_configured() is False
            monkeypatch.setattr(email_sender, field, "set")  # restore before the next field

    def test_is_email_configured_false_when_port_unparseable(self, monkeypatch):
        import backend.email_sender as email_sender

        for field in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM"):
            monkeypatch.setattr(email_sender, field, "set")
        # None is what _parse_smtp_port() returns for a garbage SMTP_PORT.
        monkeypatch.setattr(email_sender, "SMTP_PORT", None)
        assert email_sender.is_email_configured() is False

    def test_parse_smtp_port_accepts_int_strings_rejects_garbage(self):
        from backend.email_sender import _parse_smtp_port

        assert _parse_smtp_port("587") == 587
        assert _parse_smtp_port("465") == 465
        assert _parse_smtp_port("") is None
        assert _parse_smtp_port("not-a-port") is None
        assert _parse_smtp_port(None) is None

    def test_send_verification_email_fails_soft_and_logs_when_unconfigured(self, monkeypatch, caplog):
        """Mirrors test_signup_still_succeeds_when_email_sending_fails above,
        but at the email_sender module level directly: an unconfigured SMTP
        setup must return False, never raise, and must log a clear
        server-side reason -- without ever including credential values in
        that log line."""
        import backend.email_sender as email_sender

        monkeypatch.setattr(email_sender, "SMTP_HOST", "")
        monkeypatch.setattr(email_sender, "SMTP_USER", "")
        monkeypatch.setattr(email_sender, "SMTP_PASSWORD", "")
        monkeypatch.setattr(email_sender, "SMTP_FROM", "")

        with caplog.at_level("ERROR", logger="zoey.email"):
            result = email_sender.send_verification_email(
                to_email="test@example.com", name="Test", verify_url="https://example.com/verify?token=abc"
            )
        assert result is False
        assert "SMTP" in caplog.text


# ---------------------------------------------------------------------------
# POST /api/auth/signup must never leave an authenticated session behind --
# the person must verify their email and then log in normally, exactly like
# any other unverified email/password account (see POST /api/login's
# "Please verify your email before signing in." gate, tested below in
# TestLoginRequiresVerification).
# ---------------------------------------------------------------------------

class TestSignupDoesNotAutoLogin:
    def test_signup_response_has_no_session_cookie(self, client, monkeypatch):
        _capture_sent_emails(monkeypatch)
        resp = client.post(
            "/api/auth/signup",
            json={
                "name": "Jane Doe",
                "email": "jane@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        assert resp.status_code == 200
        assert "zw_session" not in resp.cookies
        body = resp.json()
        assert body["requires_verification"] is True
        assert "verify your email" in body["message"].lower()

    def test_me_and_dashboard_are_unauthenticated_immediately_after_signup(self, client, monkeypatch):
        _capture_sent_emails(monkeypatch)
        client.post(
            "/api/auth/signup",
            json={
                "name": "Jane Doe",
                "email": "jane@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        # No cookie was ever set for this client, so both of these must
        # behave exactly as they do for any anonymous visitor.
        assert client.get("/api/me").status_code == 401
        assert client.get("/api/dashboard").status_code == 401

    def test_google_signup_still_auto_authenticates(self, client, monkeypatch):
        """Sanity check that this change is scoped to email/password
        signup only -- "Continue with Google" must keep creating a normal
        session immediately, since a Google identity is already verified
        server-side before the Zoey account even exists."""
        from backend.google_auth import GoogleIdentity

        _patch_google_identity(
            monkeypatch,
            GoogleIdentity(sub="google-sub-signup-unaffected", email="googleuser-signup@example.com", email_verified=True, name="Google User"),
        )
        resp = client.post("/api/auth/google", json={"credential": "fake-credential"})
        assert resp.status_code == 200
        assert "zw_session" in resp.cookies
        assert client.get("/api/dashboard").status_code == 200


class TestVerifyEmail:
    def test_clicking_the_link_then_signing_in_verifies_the_account(self, client, monkeypatch):
        """Phase 3D contract change: opening the link alone no longer verifies
        (someone else may have registered this address with their own
        password -- see tests/test_phase3d_verification_takeover.py). The
        account is verified when the password is entered in the browser that
        opened the link."""
        sent = _capture_sent_emails(monkeypatch)
        client.post(
            "/api/auth/signup",
            json={
                "name": "Jane Doe",
                "email": "jane@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        token = _extract_token(sent[0]["verify_url"])

        resp = client.get(f"/api/auth/verify-email?token={token}", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"] == "/login?verified=1"

        from backend.database import SessionLocal, find_user_by_email

        db = SessionLocal()
        try:
            assert find_user_by_email(db, "jane@example.com").email_verified is False   # not yet
        finally:
            db.close()

        assert client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-1"}).status_code == 200

        db = SessionLocal()
        try:
            user = find_user_by_email(db, "jane@example.com")
            assert user.email_verified is True
            assert user.email_verify_token_hash is None
        finally:
            db.close()

    def test_replaying_the_same_link_is_reported_as_already_verified(self, client, monkeypatch):
        sent = _capture_sent_emails(monkeypatch)
        client.post(
            "/api/auth/signup",
            json={
                "name": "Jane Doe",
                "email": "jane@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        token = _extract_token(sent[0]["verify_url"])
        client.get(f"/api/auth/verify-email?token={token}", follow_redirects=False)
        # Phase 3D: the link is used up when verification completes at sign-in.
        client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-1"})

        resp = client.get(f"/api/auth/verify-email?token={token}", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"] == "/login?verify_error=used_or_invalid"

    def test_missing_token_is_reported_as_invalid(self, client):
        resp = client.get("/api/auth/verify-email", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"] == "/login?verify_error=used_or_invalid"

    def test_expired_token_is_reported_as_expired(self, client, db_session):
        from datetime import datetime, timedelta, timezone

        from backend.database import set_email_verification_token
        from backend.email_verification import hash_token

        user = _create_test_user(db_session, email="jane@example.com", password="correct-horse-battery")
        raw_token = "manually-issued-token"
        set_email_verification_token(
            db_session, user, token_hash=hash_token(raw_token), expires_at=datetime.now(timezone.utc) - timedelta(hours=1)
        )

        resp = client.get(f"/api/auth/verify-email?token={raw_token}", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"] == "/login?verify_error=expired"


# ---------------------------------------------------------------------------
# POST /api/login must refuse an unverified email/password account
# ---------------------------------------------------------------------------

class TestLoginRequiresVerification:
    def test_unverified_email_password_login_is_blocked(self, client, db_session):
        _create_test_user(db_session, email="jane@example.com", password="correct-horse-battery", email_verified=False)

        resp = client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-battery"})
        assert resp.status_code == 403
        assert resp.json()["message"].startswith("Please verify your email before signing in.")
        assert "zw_session" not in resp.cookies

    def test_wrong_password_still_wins_over_verification_state(self, client, db_session):
        """The password must be checked BEFORE the verification gate --
        otherwise this endpoint would leak "this email exists and is
        unverified" to someone who doesn't even know the password."""
        _create_test_user(db_session, email="jane@example.com", password="correct-horse-battery", email_verified=False)

        resp = client.post("/api/login", json={"email": "jane@example.com", "password": "totally-wrong"})
        assert resp.status_code == 401
        assert resp.json()["message"] == "Incorrect email or password."

    def test_existing_verified_user_logs_in_normally(self, client, db_session):
        _create_test_user(db_session, email="verified@example.com", password="correct-horse-battery")
        resp = client.post("/api/login", json={"email": "verified@example.com", "password": "correct-horse-battery"})
        assert resp.status_code == 200
        assert "zw_session" in resp.cookies

    def test_verifying_then_logging_in_works(self, client, monkeypatch):
        sent = _capture_sent_emails(monkeypatch)
        client.post(
            "/api/auth/signup",
            json={
                "name": "Jane Doe",
                "email": "jane@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )

        # Signup itself does not authenticate (see TestSignupDoesNotAutoLogin),
        # so this is already a genuine, fresh POST /api/login attempt.
        blocked = client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-1"})
        assert blocked.status_code == 403

        token = _extract_token(sent[0]["verify_url"])
        verify_resp = client.get(f"/api/auth/verify-email?token={token}", follow_redirects=False)
        assert verify_resp.headers["location"] == "/login?verified=1"

        allowed = client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-1"})
        assert allowed.status_code == 200
        assert "zw_session" in allowed.cookies
        assert client.get("/api/dashboard").status_code == 200

    def test_resend_then_verify_then_login_works(self, client, monkeypatch):
        """The existing resend-verification mechanism (rate-limited,
        non-enumerating -- see TestResendVerification below) is the
        unverified user's way out of this gate, without weakening either
        property."""
        sent = _capture_sent_emails(monkeypatch)
        client.post(
            "/api/auth/signup",
            json={
                "name": "Jane Doe",
                "email": "jane@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        assert client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-1"}).status_code == 403

        resend_resp = client.post("/api/auth/resend-verification", json={"email": "jane@example.com"})
        assert resend_resp.status_code == 200
        assert len(sent) == 2  # the original signup email, plus this resend

        token = _extract_token(sent[-1]["verify_url"])
        client.get(f"/api/auth/verify-email?token={token}", follow_redirects=False)

        allowed = client.post("/api/login", json={"email": "jane@example.com", "password": "correct-horse-1"})
        assert allowed.status_code == 200

    def test_google_login_is_never_subject_to_this_gate(self, client, monkeypatch):
        """Sanity check for the explicit requirement that this verification
        gate applies ONLY to email/password login. A Google-authenticated
        account is always email_verified=True the moment it's created/
        linked (see backend/database.py), so there is nothing to block --
        this test exists to make that guarantee explicit and regression-
        tested, not just true by construction."""
        from backend.google_auth import GoogleIdentity

        _patch_google_identity(
            monkeypatch,
            GoogleIdentity(sub="google-sub-verify-gate", email="googleuser-login@example.com", email_verified=True, name="Google User"),
        )
        resp = client.post("/api/auth/google", json={"credential": "fake-credential"})
        assert resp.status_code == 200
        assert "zw_session" in resp.cookies
        assert client.get("/api/dashboard").status_code == 200


class TestResendVerification:
    def test_response_is_identical_whether_or_not_the_account_exists(self, client, monkeypatch):
        _capture_sent_emails(monkeypatch)
        resp_unknown = client.post("/api/auth/resend-verification", json={"email": "nobody@example.com"})
        resp_known_setup = client.post(
            "/api/auth/signup",
            json={
                "name": "Resend Me",
                "email": "resend@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        assert resp_known_setup.status_code == 200
        resp_known = client.post("/api/auth/resend-verification", json={"email": "resend@example.com"})

        assert resp_unknown.status_code == 200
        assert resp_known.status_code == 200
        assert resp_unknown.json() == resp_known.json()

    def test_does_not_resend_once_already_verified(self, client, monkeypatch):
        sent = _capture_sent_emails(monkeypatch)
        client.post(
            "/api/auth/signup",
            json={
                "name": "Resend Me",
                "email": "resend@example.com",
                "password": "correct-horse-1",
                "confirm_password": "correct-horse-1",
            },
        )
        assert len(sent) == 1  # the signup itself

        from backend.database import SessionLocal, find_user_by_email, set_email_verified

        db = SessionLocal()
        try:
            user = find_user_by_email(db, "resend@example.com")
            set_email_verified(db, user)
        finally:
            db.close()

        resp = client.post("/api/auth/resend-verification", json={"email": "resend@example.com"})
        assert resp.status_code == 200
        assert len(sent) == 1  # unchanged -- no second send for an already-verified account


# ---------------------------------------------------------------------------
# POST /api/auth/request-password-reset + POST /api/auth/reset-password
# ---------------------------------------------------------------------------
#
# Same monkeypatch-the-sender substitute for a real mail server as
# _capture_sent_emails above, kept as a separate helper (and a separate
# capture list) rather than reused, because reset emails and verification
# emails must never be conflated -- a test asserting "no verification
# email was sent" should not pass only because the thing that WAS sent
# was secretly a reset email.

def _capture_sent_reset_emails(monkeypatch):
    """Patches api.index.send_password_reset_email to record calls
    instead of talking to smtplib, and returns the list it appends to."""
    import api.index as api_index

    sent: list[dict] = []

    def _fake_send(*, to_email, name, reset_url):
        sent.append({"to_email": to_email, "name": name, "reset_url": reset_url})
        return True

    monkeypatch.setattr(api_index, "send_password_reset_email", _fake_send)
    return sent


def _extract_reset_token(reset_url: str) -> str:
    import re

    m = re.search(r"token=([^&]+)", reset_url)
    assert m is not None, f"no token= query param in {reset_url!r}"
    return m.group(1)


class TestRequestPasswordReset:
    """Covers audit test cases A, B, C: the public response and whether an
    email is actually issued must be identical for an existing verified
    user, a nonexistent address, and a Google-only account."""

    def test_existing_user_gets_generic_response_and_an_email(self, client, db_session, monkeypatch):
        sent = _capture_sent_reset_emails(monkeypatch)
        _create_test_user(db_session, email="reset-a@example.com")

        resp = client.post("/api/auth/request-password-reset", json={"email": "reset-a@example.com"})

        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["message"] == "If an account exists for this email address, we've sent password reset instructions."
        assert len(sent) == 1
        assert sent[0]["to_email"] == "reset-a@example.com"
        assert "token=" in sent[0]["reset_url"]
        # Production-domain pinning, same mechanism as verification emails.
        assert sent[0]["reset_url"].startswith("http://testserver/reset-password.html?token=")

    def test_nonexistent_email_gets_the_identical_public_response(self, client, monkeypatch):
        sent = _capture_sent_reset_emails(monkeypatch)

        resp = client.post("/api/auth/request-password-reset", json={"email": "no-such-account@example.com"})

        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["message"] == "If an account exists for this email address, we've sent password reset instructions."
        assert len(sent) == 0  # nothing to send -- and critically, the response above was identical anyway

    def test_google_only_account_gets_the_identical_public_response(self, client, db_session, monkeypatch):
        from backend.database import create_google_user

        sent = _capture_sent_reset_emails(monkeypatch)
        create_google_user(db_session, email="google-only@example.com", name="Google Person", google_sub="sub-reset-c")

        resp = client.post("/api/auth/request-password-reset", json={"email": "google-only@example.com"})

        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["message"] == "If an account exists for this email address, we've sent password reset instructions."
        # No Zoey password to reset -- correctly skipped, and Google OAuth
        # data/behavior is completely untouched by this request.
        assert len(sent) == 0

    def test_responses_are_byte_for_byte_identical_across_all_three_cases(self, client, db_session, monkeypatch):
        """Explicit confirmation (per the audit's own requirement) that
        valid, nonexistent and Google-only requests cannot be
        distinguished from the response alone."""
        from backend.database import create_google_user

        _capture_sent_reset_emails(monkeypatch)
        _create_test_user(db_session, email="reset-exists@example.com")
        create_google_user(db_session, email="reset-google@example.com", name="G", google_sub="sub-reset-identical")

        r1 = client.post("/api/auth/request-password-reset", json={"email": "reset-exists@example.com"})
        r2 = client.post("/api/auth/request-password-reset", json={"email": "reset-nonexistent@example.com"})
        r3 = client.post("/api/auth/request-password-reset", json={"email": "reset-google@example.com"})

        assert r1.status_code == r2.status_code == r3.status_code == 200
        assert r1.json() == r2.json() == r3.json()

    def test_invalid_email_format_is_rejected(self, client, monkeypatch):
        sent = _capture_sent_reset_emails(monkeypatch)
        resp = client.post("/api/auth/request-password-reset", json={"email": "not-an-email"})
        assert resp.status_code == 422
        assert len(sent) == 0


class TestResetPassword:
    """Covers audit test cases D-L: token validity/expiry/single-use,
    password-policy reuse, and the exact scrypt hashing path."""

    def _request_and_extract_token(self, client, db_session, monkeypatch, email="reset-flow@example.com", password="original-pw1"):
        sent = _capture_sent_reset_emails(monkeypatch)
        _create_test_user(db_session, email=email, password=password)
        client.post("/api/auth/request-password-reset", json={"email": email})
        assert len(sent) == 1
        return _extract_reset_token(sent[0]["reset_url"])

    def test_valid_token_resets_the_password(self, client, db_session, monkeypatch):
        token = self._request_and_extract_token(client, db_session, monkeypatch, email="reset-d@example.com")

        resp = client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "brand-new-pw1", "confirm_password": "brand-new-pw1"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["message"] == "Your Zoey Wallet password has been successfully reset."
        # No session cookie is issued -- consistent with signup's own
        # "never auto-authenticate" decision; the person logs in normally.
        assert "zw_session" not in resp.cookies

    def test_invalid_token_is_rejected_safely(self, client):
        resp = client.post(
            "/api/auth/reset-password",
            json={"token": "this-token-was-never-issued", "password": "whatever-pw1", "confirm_password": "whatever-pw1"},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["ok"] is False
        assert body["code"] == "invalid_or_expired"
        assert body["message"] == "This password reset link is invalid or has expired."
        # Never leaks whether a token "almost" matched, a stack trace, or
        # any internal detail.
        assert "token" not in body["message"].lower() or "invalid" in body["message"].lower()

    def test_expired_token_is_rejected_safely(self, client, db_session, monkeypatch):
        from datetime import datetime, timedelta, timezone

        from backend.database import find_user_by_email

        token = self._request_and_extract_token(client, db_session, monkeypatch, email="reset-f@example.com")

        # Force the stored expiry into the past, same technique the
        # existing TestVerifyEmail expiry test uses for email-verify
        # tokens -- simulates real elapsed time without actually waiting
        # PASSWORD_RESET_TTL_MINUTES in the test.
        user = find_user_by_email(db_session, "reset-f@example.com")
        user.password_reset_expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db_session.commit()

        resp = client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "whatever-pw1", "confirm_password": "whatever-pw1"},
        )
        assert resp.status_code == 400
        assert resp.json()["code"] == "invalid_or_expired"

    def test_consumed_token_cannot_be_reused(self, client, db_session, monkeypatch):
        token = self._request_and_extract_token(client, db_session, monkeypatch, email="reset-g@example.com")

        first = client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "first-new-pw1", "confirm_password": "first-new-pw1"},
        )
        assert first.status_code == 200

        second = client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "second-new-pw1", "confirm_password": "second-new-pw1"},
        )
        assert second.status_code == 400
        assert second.json()["code"] == "invalid_or_expired"

    def test_password_mismatch_is_rejected(self, client, db_session, monkeypatch):
        token = self._request_and_extract_token(client, db_session, monkeypatch, email="reset-h@example.com")
        resp = client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "one-new-pw1", "confirm_password": "different-pw1"},
        )
        assert resp.status_code == 422
        assert "match" in resp.json()["message"].lower()

    def test_weak_password_is_rejected_by_the_existing_policy(self, client, db_session, monkeypatch):
        token = self._request_and_extract_token(client, db_session, monkeypatch, email="reset-i@example.com")
        resp = client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "short", "confirm_password": "short"},
        )
        assert resp.status_code == 422
        # Exact same policy message SignupIn's own validator raises.
        assert "at least 8 characters" in resp.json()["message"]

    def test_old_password_no_longer_works_and_new_password_does(self, client, db_session, monkeypatch):
        """Covers audit test cases K and L together."""
        email = "reset-kl@example.com"
        token = self._request_and_extract_token(client, db_session, monkeypatch, email=email, password="old-password-1")

        reset_resp = client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "new-password-1", "confirm_password": "new-password-1"},
        )
        assert reset_resp.status_code == 200

        old_login = client.post("/api/login", json={"email": email, "password": "old-password-1"})
        assert old_login.status_code == 401

        new_login = client.post("/api/login", json={"email": email, "password": "new-password-1"})
        assert new_login.status_code == 200
        assert "zw_session" in new_login.cookies

    def test_new_password_is_stored_as_a_proper_scrypt_hash(self, client, db_session, monkeypatch):
        """Confirms case J's success path went through the real
        hash_password()/update_user_password() -- not a shortcut -- by
        reading the stored hash back out of the database directly."""
        from backend.database import find_user_by_email

        email = "reset-j@example.com"
        token = self._request_and_extract_token(client, db_session, monkeypatch, email=email)

        client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "freshly-hashed-pw1", "confirm_password": "freshly-hashed-pw1"},
        )

        db_session.expire_all()
        user = find_user_by_email(db_session, email)
        assert user.password_hash.startswith("scrypt:")
        assert "freshly-hashed-pw1" not in user.password_hash

    def test_reset_token_is_cleared_after_successful_reset(self, client, db_session, monkeypatch):
        from backend.database import find_user_by_email

        email = "reset-clear@example.com"
        token = self._request_and_extract_token(client, db_session, monkeypatch, email=email)

        client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "cleared-pw1", "confirm_password": "cleared-pw1"},
        )

        db_session.expire_all()
        user = find_user_by_email(db_session, email)
        assert user.password_reset_token_hash is None
        assert user.password_reset_expires_at is None

    def test_requesting_a_new_reset_supersedes_the_older_token(self, client, db_session, monkeypatch):
        email = "reset-supersede@example.com"
        sent = _capture_sent_reset_emails(monkeypatch)
        _create_test_user(db_session, email=email, password="original-pw1")

        client.post("/api/auth/request-password-reset", json={"email": email})
        old_token = _extract_reset_token(sent[-1]["reset_url"])

        client.post("/api/auth/request-password-reset", json={"email": email})
        new_token = _extract_reset_token(sent[-1]["reset_url"])

        assert old_token != new_token

        # The superseded (older) token must no longer work.
        resp = client.post(
            "/api/auth/reset-password",
            json={"token": old_token, "password": "whatever-pw1", "confirm_password": "whatever-pw1"},
        )
        assert resp.status_code == 400
        assert resp.json()["code"] == "invalid_or_expired"


class TestPasswordResetRegression:
    """Covers audit test cases M, N, O, P: this feature must be purely
    additive. Each test here re-confirms a pre-existing behavior still
    works exactly as it did before this feature existed, in the same
    test run/process as the new password-reset tests above."""

    def test_signup_still_works_unaffected(self, client, monkeypatch):
        sent = _capture_sent_emails(monkeypatch)  # the *verification* email capture, not the reset one
        resp = client.post(
            "/api/auth/signup",
            json={
                "name": "Regression Check",
                "email": "regression-signup@example.com",
                "password": "signup-pw-1",
                "confirm_password": "signup-pw-1",
            },
        )
        assert resp.status_code == 200
        assert resp.json()["requires_verification"] is True
        assert len(sent) == 1

    def test_normal_login_still_works_unaffected(self, client, db_session):
        _create_test_user(db_session, email="regression-login@example.com", password="regression-pw1")
        resp = client.post("/api/login", json={"email": "regression-login@example.com", "password": "regression-pw1"})
        assert resp.status_code == 200
        assert "zw_session" in resp.cookies

    def test_google_oauth_still_works_and_is_not_touched_by_reset_feature(self, client, db_session, monkeypatch):
        from backend.database import create_google_user, find_user_by_email
        from backend.google_auth import GoogleIdentity

        create_google_user(db_session, email="regression-google@example.com", name="Regression Google", google_sub="sub-regression")
        _patch_google_identity(
            monkeypatch,
            GoogleIdentity(sub="sub-regression", email="regression-google@example.com", email_verified=True, name="Regression Google"),
        )
        resp = client.post("/api/auth/google", json={"credential": "fake-credential"})
        assert resp.status_code == 200
        assert "zw_session" in resp.cookies

        # And requesting a password reset for this same account must not
        # have left it with a password it never had.
        client.post("/api/auth/request-password-reset", json={"email": "regression-google@example.com"})
        db_session.expire_all()
        user = find_user_by_email(db_session, "regression-google@example.com")
        assert user.password_hash is None

    def test_email_verification_flow_still_works_unaffected(self, client, monkeypatch):
        sent = _capture_sent_emails(monkeypatch)
        client.post(
            "/api/auth/signup",
            json={
                "name": "Verify Regression",
                "email": "regression-verify@example.com",
                "password": "verify-pw-1",
                "confirm_password": "verify-pw-1",
            },
        )
        token = _extract_token(sent[0]["verify_url"])
        resp = client.get(f"/api/auth/verify-email?token={token}", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"] == "/login?verified=1"


# ---------------------------------------------------------------------------
# POST /api/auth/google
# ---------------------------------------------------------------------------
#
# The real google-auth verification call (backend/google_auth.py's
# verify_google_id_token) is monkeypatched here rather than exercised for
# real -- these tests are about THIS app's own account-linking/session
# logic once Google has vouched for someone, not about re-testing Google's
# own library. See that module's docstring for what it actually verifies.

def _patch_google_identity(monkeypatch, identity):
    import api.index as api_index

    monkeypatch.setattr(api_index, "verify_google_id_token", lambda credential: identity)


class TestGoogleAuth:
    def test_new_account_is_created_and_session_issued(self, client, monkeypatch):
        from backend.google_auth import GoogleIdentity

        _patch_google_identity(
            monkeypatch,
            GoogleIdentity(sub="google-sub-1", email="google.user@example.com", email_verified=True, name="Google User"),
        )

        resp = client.post("/api/auth/google", json={"credential": "fake-credential"})
        assert resp.status_code == 200
        assert "zw_session" in resp.cookies
        assert resp.json()["user"]["email"] == "google.user@example.com"

        from backend.database import SessionLocal, find_user_by_google_sub

        db = SessionLocal()
        try:
            user = find_user_by_google_sub(db, "google-sub-1")
            assert user is not None
            assert user.password_hash is None
            assert user.email_verified is True
            assert user.auth_provider == "google"
        finally:
            db.close()

        # Dashboard is reachable immediately -- same session system as
        # email/password login.
        assert client.get("/api/dashboard").status_code == 200

    def test_repeat_sign_in_reuses_the_same_account_no_password_needed(self, client, monkeypatch):
        from backend.google_auth import GoogleIdentity

        _patch_google_identity(
            monkeypatch,
            GoogleIdentity(sub="google-sub-2", email="repeat@example.com", email_verified=True, name="Repeat User"),
        )
        first = client.post("/api/auth/google", json={"credential": "fake-credential-1"})
        assert first.status_code == 200
        client.post("/api/logout")
        assert client.get("/api/dashboard").status_code == 401

        second = client.post("/api/auth/google", json={"credential": "fake-credential-2"})
        assert second.status_code == 200
        assert client.get("/api/dashboard").status_code == 200

        from backend.database import SessionLocal, list_users

        db = SessionLocal()
        try:
            matching = [u for u in list_users(db) if u.google_sub == "google-sub-2"]
            assert len(matching) == 1  # no duplicate account created on the second sign-in
        finally:
            db.close()

    def test_links_to_existing_email_password_account_by_verified_email(self, client, monkeypatch, db_session):
        from backend.google_auth import GoogleIdentity

        existing = _create_test_user(db_session, email="both@example.com", password="correct-horse-battery", name="Both Ways")
        original_hash = existing.password_hash

        _patch_google_identity(
            monkeypatch,
            GoogleIdentity(sub="google-sub-link", email="both@example.com", email_verified=True, name="Both Ways"),
        )
        resp = client.post("/api/auth/google", json={"credential": "fake-credential"})
        assert resp.status_code == 200

        from backend.database import SessionLocal, find_user_by_email, list_users

        db = SessionLocal()
        try:
            matching = [u for u in list_users(db) if u.email == "both@example.com"]
            assert len(matching) == 1  # linked, not duplicated
            linked = find_user_by_email(db, "both@example.com")
            assert linked.google_sub == "google-sub-link"
            assert linked.auth_provider == "email"  # origin unchanged
            assert linked.password_hash == original_hash  # original password still usable
        finally:
            db.close()

        # The original Zoey password still works after linking.
        client.post("/api/logout")
        pw_login = client.post("/api/login", json={"email": "both@example.com", "password": "correct-horse-battery"})
        assert pw_login.status_code == 200

    def test_unverified_google_email_is_rejected(self, client, monkeypatch):
        from backend.google_auth import GoogleIdentity

        _patch_google_identity(
            monkeypatch,
            GoogleIdentity(sub="google-sub-3", email="unverified@example.com", email_verified=False, name="Unverified"),
        )
        resp = client.post("/api/auth/google", json={"credential": "fake-credential"})
        assert resp.status_code == 401

        from backend.database import SessionLocal, find_user_by_email

        db = SessionLocal()
        try:
            assert find_user_by_email(db, "unverified@example.com") is None
        finally:
            db.close()

    def test_failed_verification_returns_generic_message(self, client, monkeypatch):
        import api.index as api_index
        from backend.google_auth import GoogleAuthError

        def _raise(credential):
            raise GoogleAuthError("signature verification failed")

        monkeypatch.setattr(api_index, "verify_google_id_token", _raise)
        resp = client.post("/api/auth/google", json={"credential": "bad-credential"})
        assert resp.status_code == 401
        assert resp.json()["message"] == "We couldn't complete Google sign-in. Please try again."

    def test_missing_credential_is_rejected(self, client):
        resp = client.post("/api/auth/google", json={})
        assert resp.status_code == 422
# ---------------------------------------------------------------------------
# Brokerage data foundation (backend/models.py's BrokerageAccount,
# CashBalance, Position, Transaction, Order)
# ---------------------------------------------------------------------------
#
# These five tables are not wired into any route yet -- see
# backend/models.py's module docstring. Nothing in api/index.py creates a
# row in any of them, so there is no endpoint to exercise here the way
# other test classes in this file exercise api/index.py's routes. These
# tests instead exercise the SQLAlchemy models/constraints directly --
# exactly what you'd want proven before anything is ever wired in: the
# ownership chain and the uniqueness constraints actually hold at the
# database level, not just in application code that doesn't exist yet.

class TestBrokerageDataFoundation:
    def test_existing_users_still_work(self, client, db_session):
        """Sanity check: adding five new tables to backend/models.py must
        not disturb the existing users table or its login flow."""
        _create_test_user(db_session, email="stillworks@example.com", password="correct-horse-battery")
        resp = client.post(
            "/api/login",
            json={"email": "stillworks@example.com", "password": "correct-horse-battery"},
        )
        assert resp.status_code == 200
        assert resp.json()["success"] is True

    def test_existing_leads_still_work(self, client):
        """Same sanity check for the other existing table, leads."""
        resp = client.post(
            "/api/leads",
            json={"name": "Still Works", "email": "leadstillworks@example.com"},
        )
        assert resp.status_code == 200
        assert resp.json()["ok"] is True

    def _make_user_and_account(
        self, db_session, *, email="brokerage@example.com", provider="drivewealth", external_account_id="dw-acct-1"
    ):
        from backend.models import BrokerageAccount

        user = _create_test_user(db_session, email=email)
        account = BrokerageAccount(
            user_id=user.id,
            provider=provider,
            external_account_id=external_account_id,
            status="active",
        )
        db_session.add(account)
        db_session.commit()
        db_session.refresh(account)
        return user, account

    def test_brokerage_account_belongs_to_a_user(self, db_session):
        user, account = self._make_user_and_account(db_session)
        assert account.user_id == user.id

    def test_cash_balance_belongs_to_a_brokerage_account(self, db_session):
        from decimal import Decimal

        from backend.models import CashBalance

        _, account = self._make_user_and_account(
            db_session, email="cash@example.com", external_account_id="dw-acct-cash"
        )
        balance = CashBalance(
            brokerage_account_id=account.id,
            currency="USDT",
            available_balance=Decimal("100.00"),
            total_balance=Decimal("100.00"),
        )
        db_session.add(balance)
        db_session.commit()
        db_session.refresh(balance)
        assert balance.brokerage_account_id == account.id

    def test_position_belongs_to_a_brokerage_account(self, db_session):
        from decimal import Decimal

        from backend.models import Position

        _, account = self._make_user_and_account(
            db_session, email="position@example.com", external_account_id="dw-acct-position"
        )
        position = Position(
            brokerage_account_id=account.id,
            symbol="NVDA",
            quantity=Decimal("1.5"),
            average_cost=Decimal("200.00"),
        )
        db_session.add(position)
        db_session.commit()
        db_session.refresh(position)
        assert position.brokerage_account_id == account.id

    def test_transaction_belongs_to_a_brokerage_account(self, db_session):
        from decimal import Decimal

        from backend.models import Transaction

        _, account = self._make_user_and_account(
            db_session, email="txn@example.com", external_account_id="dw-acct-txn"
        )
        txn = Transaction(
            brokerage_account_id=account.id,
            transaction_type="deposit",
            amount=Decimal("50.00"),
            currency="USD",
            status="settled",
        )
        db_session.add(txn)
        db_session.commit()
        db_session.refresh(txn)
        assert txn.brokerage_account_id == account.id

    def test_order_belongs_to_a_brokerage_account(self, db_session):
        from decimal import Decimal

        from backend.models import Order

        _, account = self._make_user_and_account(
            db_session, email="order@example.com", external_account_id="dw-acct-order"
        )
        order = Order(
            brokerage_account_id=account.id,
            symbol="TSLA",
            side="buy",
            order_type="market",
            quantity=Decimal("2"),
            status="submitted",
        )
        db_session.add(order)
        db_session.commit()
        db_session.refresh(order)
        assert order.brokerage_account_id == account.id

    def test_duplicate_provider_external_account_id_is_rejected(self, db_session):
        from sqlalchemy.exc import IntegrityError

        from backend.models import BrokerageAccount

        _user1, _account1 = self._make_user_and_account(
            db_session, email="dupe-a@example.com", external_account_id="dw-shared-id"
        )
        user2 = _create_test_user(db_session, email="dupe-b@example.com")
        dupe = BrokerageAccount(
            user_id=user2.id,
            provider="drivewealth",
            external_account_id="dw-shared-id",  # same (provider, external_account_id) as above, different user
            status="active",
        )
        db_session.add(dupe)
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()

    def test_duplicate_brokerage_account_id_currency_is_rejected(self, db_session):
        from decimal import Decimal

        from sqlalchemy.exc import IntegrityError

        from backend.models import CashBalance

        _, account = self._make_user_and_account(
            db_session, email="dupecash@example.com", external_account_id="dw-acct-dupecash"
        )
        db_session.add(
            CashBalance(
                brokerage_account_id=account.id, currency="USDT",
                available_balance=Decimal("1"), total_balance=Decimal("1"),
            )
        )
        db_session.commit()

        db_session.add(
            CashBalance(
                brokerage_account_id=account.id, currency="USDT",
                available_balance=Decimal("2"), total_balance=Decimal("2"),
            )
        )
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()

    def test_duplicate_brokerage_account_id_symbol_is_rejected(self, db_session):
        from decimal import Decimal

        from sqlalchemy.exc import IntegrityError

        from backend.models import Position

        _, account = self._make_user_and_account(
            db_session, email="dupeposition@example.com", external_account_id="dw-acct-dupeposition"
        )
        db_session.add(Position(brokerage_account_id=account.id, symbol="AMD", quantity=Decimal("1"), average_cost=Decimal("100")))
        db_session.commit()

        db_session.add(Position(brokerage_account_id=account.id, symbol="AMD", quantity=Decimal("2"), average_cost=Decimal("110")))
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()

    def test_multiple_null_external_ids_do_not_conflict(self, db_session):
        """NULL-safe uniqueness sanity check: two transactions on the same
        account with no external_transaction_id yet (still pending, never
        synced) must NOT be treated as duplicates of each other."""
        from decimal import Decimal

        from backend.models import Transaction

        _, account = self._make_user_and_account(
            db_session, email="nulltxn@example.com", external_account_id="dw-acct-nulltxn"
        )
        db_session.add(
            Transaction(brokerage_account_id=account.id, transaction_type="deposit", amount=Decimal("10"), currency="USD", status="pending")
        )
        db_session.add(
            Transaction(brokerage_account_id=account.id, transaction_type="deposit", amount=Decimal("20"), currency="USD", status="pending")
        )
        db_session.commit()  # must NOT raise

    def test_fractional_share_quantity_round_trips_exactly(self, db_session):
        """Decimal, not float: a fractional share quantity must come back
        byte-for-byte exact, not approximated."""
        from decimal import Decimal

        from backend.models import Position

        _, account = self._make_user_and_account(
            db_session, email="fractional@example.com", external_account_id="dw-acct-fractional"
        )
        exact_quantity = Decimal("0.12345678")
        position = Position(
            brokerage_account_id=account.id, symbol="NVDA", quantity=exact_quantity, average_cost=Decimal("201.30")
        )
        db_session.add(position)
        db_session.commit()
        db_session.refresh(position)

        assert position.quantity == exact_quantity
        assert isinstance(position.quantity, Decimal)

    def test_monetary_and_quantity_columns_are_numeric_not_float(self):
        """Schema-level guarantee, independent of any single row: every
        money/quantity column on the five new tables is SQLAlchemy Numeric
        (Python Decimal), never Float."""
        from sqlalchemy import Float, Numeric

        from backend.models import BrokerageAccount, CashBalance, Order, Position, Transaction

        numeric_columns = {
            CashBalance: ["available_balance", "total_balance"],
            Position: ["quantity", "average_cost", "market_value", "unrealized_gain_loss"],
            Transaction: ["quantity", "price", "amount"],
            Order: ["quantity", "limit_price"],
        }
        for model, column_names in numeric_columns.items():
            for column_name in column_names:
                column_type = getattr(model, column_name).type
                assert isinstance(column_type, Numeric), f"{model.__name__}.{column_name} must be Numeric"
                assert not isinstance(column_type, Float), f"{model.__name__}.{column_name} must not be Float"


class TestFrontendSignupRedirectRegression:
    """Static regression guard for the index.html signup-success bug fixed
    in "Fix email verification signup flow": the frontend used to redirect
    straight to /dashboard after ANY successful POST /api/auth/signup
    response, even though the backend never authenticates that request (see
    TestSignupDoesNotAutoLogin above) and explicitly returns
    requires_verification: true. Browser JS can't be exercised through
    FastAPI's TestClient, so these tests statically inspect the shipped
    index.html/login.html source instead -- crude, but enough to make this
    exact regression loud and immediate if it's ever reintroduced."""

    @staticmethod
    def _read(name: str) -> str:
        return (Path(__file__).resolve().parent.parent / name).read_text(encoding="utf-8")

    def test_signup_handler_checks_requires_verification(self):
        index_html = self._read("index.html")
        signup_start = index_html.index("submitSignup(payload).then((data) => {")
        signup_end = index_html.index("}).catch((err) => {", signup_start)
        handler_body = index_html[signup_start:signup_end]
        assert "requires_verification" in handler_body, (
            "the email/password signup success handler must branch on the "
            "backend's requires_verification field"
        )

    def test_signup_handler_does_not_unconditionally_redirect_to_dashboard(self):
        """The exact bug this guards against: an unconditional dashboard
        redirect sitting directly inside the signup .then() handler, with
        no requires_verification check gating it."""
        index_html = self._read("index.html")
        signup_start = index_html.index("submitSignup(payload).then((data) => {")
        signup_end = index_html.index("}).catch((err) => {", signup_start)
        handler_body = index_html[signup_start:signup_end]

        verification_check_pos = handler_body.index("requires_verification")
        return_pos = handler_body.index("return;")
        redirect_pos = handler_body.index("window.location.href = '/dashboard'")

        # The requires_verification branch's own `return` must come BEFORE
        # the dashboard redirect -- i.e. the redirect is only reachable in
        # the (today, unreachable) fallback path, never unconditionally.
        assert verification_check_pos < return_pos < redirect_pos, (
            "the dashboard redirect must be unreachable for a "
            "requires_verification signup response -- this is the exact "
            "bug 'Fix email verification signup flow' fixed"
        )

    def test_signup_handler_does_not_falsely_claim_email_was_sent(self):
        index_html = self._read("index.html")
        signup_start = index_html.index("submitSignup(payload).then((data) => {")
        signup_end = index_html.index("}).catch((err) => {", signup_start)
        handler_body = index_html[signup_start:signup_end]
        assert "verification_email_sent" in handler_body, (
            "the success copy must branch on verification_email_sent "
            "rather than always claiming an email was sent"
        )

    def test_google_signup_still_redirects_to_dashboard(self):
        """Confirms the fix didn't collaterally break Google sign-in --
        Google verifies identity during the OAuth flow itself, so
        handleGoogleCredential's success path SHOULD still go straight to
        /dashboard, unlike email/password signup above."""
        index_html = self._read("index.html")
        google_start = index_html.index("function handleGoogleCredential(response){")
        window = index_html[google_start : google_start + 2000]
        assert "window.location.href = '/dashboard'" in window

    def test_no_gmail_credential_in_shipped_frontend_files(self):
        """GMAIL_APP_PASSWORD/GMAIL_USER are backend-only secrets (see
        backend/email_sender.py) and must never appear in any HTML/JS
        actually shipped to the browser."""
        for name in ("index.html", "login.html", "dashboard.html"):
            content = self._read(name)
            assert "GMAIL_APP_PASSWORD" not in content
            assert "GMAIL_USER" not in content


# ---------------------------------------------------------------------------
# GET /api/dashboard: honest data, not the old hard-coded mock
# ---------------------------------------------------------------------------
#
# DriveWealth is not integrated -- nothing creates a BrokerageAccount row
# for any user today (see backend/models.py's BrokerageAccount docstring).
# These tests confirm backend/dashboard_data.py reflects that honestly:
# an authenticated user with no brokerage account gets a real empty state
# (never the old fixed NVDA/TSLA/PLTR/AMD/MSFT + $12,450.82 fixture), a
# user who DOES have real Neon rows gets THEIR real numbers back, and one
# user can never see another user's brokerage data through this endpoint.

_LEGACY_MOCK_SYMBOLS = ("NVDA", "TSLA", "PLTR", "AMD", "MSFT")


class TestDashboardHonestData:
    def _login(self, client, db_session, *, email, password="correct-horse-battery"):
        _create_test_user(db_session, email=email, password=password)
        resp = client.post("/api/login", json={"email": email, "password": password})
        assert resp.status_code == 200

    def test_empty_state_for_user_with_no_brokerage_account(self, client, db_session):
        self._login(client, db_session, email="nobroker@example.com")
        resp = client.get("/api/dashboard")
        assert resp.status_code == 200
        data = resp.json()["data"]

        assert data["hasBrokerageAccount"] is False
        assert data["portfolioValue"] == 0.0
        assert data["todayChangeAbs"] == 0.0
        assert data["todayChangePct"] == 0.0
        assert data["chartPoints"] == []
        assert data["holdings"] == []
        assert data["stablecoins"] == {"USDT": 0.0, "USDC": 0.0}

    def test_response_contains_no_legacy_mock_values(self, client, db_session):
        """The exact fixed numbers/symbols the old backend/dashboard_data.py
        used to return for EVERY user, regardless of who they were --
        must never appear in a real response again."""
        self._login(client, db_session, email="honest@example.com")
        resp = client.get("/api/dashboard")
        body_text = resp.text

        for symbol in _LEGACY_MOCK_SYMBOLS:
            assert symbol not in body_text
        data = resp.json()["data"]
        assert data["portfolioValue"] != 12450.82
        assert data["stablecoins"] != {"USDT": 1240.00, "USDC": 860.50}

    def test_reflects_real_cash_balance_and_position_from_neon(self, client, db_session):
        """Once a user genuinely has brokerage rows (not possible through
        any route today, but exercised here directly against the DB the
        same way TestBrokerageDataFoundation does), the dashboard must
        return THEIR real figures -- not fabricate different ones."""
        from decimal import Decimal

        from backend.models import BrokerageAccount, CashBalance, Position

        self._login(client, db_session, email="realdata@example.com")
        from backend.database import find_user_by_email

        user = find_user_by_email(db_session, "realdata@example.com")
        account = BrokerageAccount(
            user_id=user.id, provider="drivewealth", external_account_id="dw-acct-real", status="active"
        )
        db_session.add(account)
        db_session.commit()
        db_session.refresh(account)
        db_session.add(
            CashBalance(
                brokerage_account_id=account.id,
                currency="USDT",
                available_balance=Decimal("500.25"),
                total_balance=Decimal("500.25"),
            )
        )
        db_session.add(
            Position(
                brokerage_account_id=account.id,
                symbol="AAPL",
                quantity=Decimal("2.5"),
                average_cost=Decimal("150.00"),
                market_value=Decimal("320.50"),
            )
        )
        db_session.commit()

        resp = client.get("/api/dashboard")
        assert resp.status_code == 200
        data = resp.json()["data"]

        assert data["hasBrokerageAccount"] is True
        assert data["stablecoins"]["USDT"] == 500.25
        assert data["stablecoins"]["USDC"] == 0.0  # no USDC row was ever created
        assert data["portfolioValue"] == 320.50
        assert len(data["holdings"]) == 1
        assert data["holdings"][0]["symbol"] == "AAPL"

    def test_one_user_cannot_see_another_users_brokerage_data(self, client, db_session):
        from decimal import Decimal

        from backend.database import find_user_by_email
        from backend.models import BrokerageAccount, CashBalance

        _create_test_user(db_session, email="owner@example.com", password="correct-horse-battery")
        owner = find_user_by_email(db_session, "owner@example.com")
        owner_account = BrokerageAccount(
            user_id=owner.id, provider="drivewealth", external_account_id="dw-acct-owner", status="active"
        )
        db_session.add(owner_account)
        db_session.commit()
        db_session.refresh(owner_account)
        db_session.add(
            CashBalance(
                brokerage_account_id=owner_account.id,
                currency="USDT",
                available_balance=Decimal("9999.99"),
                total_balance=Decimal("9999.99"),
            )
        )
        db_session.commit()

        # A completely different user logs in -- must see THEIR OWN (empty)
        # state, never owner@example.com's balance.
        self._login(client, db_session, email="other@example.com")
        resp = client.get("/api/dashboard")
        assert resp.status_code == 200
        data = resp.json()["data"]

        assert data["hasBrokerageAccount"] is False
        assert data["stablecoins"]["USDT"] == 0.0
        assert data["stablecoins"]["USDT"] != 9999.99


class TestDashboardDataModuleRegression:
    """Static guard on backend/dashboard_data.py's own source: the old
    module-level fixture (fixed portfolio value, fixed holdings, fixed
    stablecoin balances) must never be reintroduced."""

    def test_no_hardcoded_mock_values_in_source(self):
        from pathlib import Path

        source = (Path(__file__).resolve().parent.parent / "backend" / "dashboard_data.py").read_text(
            encoding="utf-8"
        )
        for symbol in _LEGACY_MOCK_SYMBOLS:
            assert symbol not in source
        assert "12450.82" not in source
        assert "1240.00" not in source
        assert "860.50" not in source
