"""Email-verification failure found in Windows acceptance ("That code or password is incorrect." with the correct,
newly delivered code). The metadata showed the requests stopped at the PASSWORD check (every code attempts=0).

Two defects lead to that branch, both reproduced against the unchanged candidate 3f17f960:
  D1  signup stores the password with leading/trailing whitespace removed (SignupIn strips every string), while
      code verification and sign-in compared the password exactly as typed -> such a password never matched.
  D2  a repeated signup for an address whose registration is still unverified answers 409 registration_pending
      (the FIRST registration's password is kept -- takeover protection), but signup.html then hid the password
      field and silently used the password typed in the REPEATED form -> every code rejected, no way out.

Plus the acceptance checklist around them. Throwaway SQLite, recorded mail, no network.
"""
from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ["COOKIE_SECURE"] = "false"
os.environ["RATE_LIMIT_MAX"] = "1000"

SAME = {"Origin": "http://testserver"}
EMAIL = "owner@example.com"
P1, P2 = "First-Registration-1", "Second-Attempt-2"
EXACT_DUPLICATE = ("An account already exists with this email address. "
                   "Please sign in or reset your password to access your account.")


@pytest.fixture()
def w(tmp_path, monkeypatch):
    for k, v in {"DATABASE_URL": f"sqlite:///{tmp_path / 't.db'}", "SESSION_REVOCATION_ENABLED": "true",
                 "RATE_LIMIT_STORE": "memory", "AUTH_EMAIL_CODES": "true"}.items():
        monkeypatch.setenv(k, v)
    for k in ("CLIENT_IP_HEADER", "VERCEL", "VERCEL_ENV", "ALLOWED_ORIGINS", "APP_BASE_URL", "SCHEMA_MANAGEMENT",
              "EMAIL_BACKEND"):
        monkeypatch.delenv(k, raising=False)
    for mod in list(sys.modules):
        if mod in ("api.index", "backend") or mod.startswith("backend."):
            del sys.modules[mod]
    from fastapi.testclient import TestClient
    import api.index as api

    class W:
        mail, fail_next = [], 0
    world = W()

    def rec(kind):
        def _f(*, to_email, name, **kw):
            if world.fail_next:                      # the SMTP greeting failure: nothing delivered
                world.fail_next -= 1
                return False
            world.mail.append((kind, to_email, kw))
            return True
        return _f
    monkeypatch.setattr(api, "send_verification_code_email", rec("verify"))
    monkeypatch.setattr(api, "send_password_reset_code_email", rec("reset"))
    clients = []

    def client(ip="198.51.100.10"):
        c = TestClient(api.app, client=(ip, 50000))
        c.__enter__()
        clients.append(c)
        return c
    world.api, world.client = api, client
    world.c = client()
    yield world
    for c in clients:
        c.__exit__(None, None, None)


def _signup(c, password, email=EMAIL):
    return c.post("/api/auth/signup", headers=SAME, json={"name": "Owner", "email": email, "password": password,
                                                          "confirm_password": password})


def _verify(c, code, password, email=EMAIL):
    return c.post("/api/auth/verify-email-code", headers=SAME, json={"email": email, "password": password, "code": code})


def _resend(c, email=EMAIL):
    return c.post("/api/auth/resend-verification-code", headers=SAME, json={"email": email})


def _login(c, password, email=EMAIL):
    return c.post("/api/login", headers=SAME, json={"email": email, "password": password})


def _last(w, kind="verify"):
    return [m for m in w.mail if m[0] == kind][-1][2]["code"]


def _clock(monkeypatch, seconds):
    import backend.auth_codes as ac
    t = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    monkeypatch.setattr(ac, "_now", lambda: t)


def _codes():
    from backend.database import SessionLocal
    from backend.models import AuthCode
    db = SessionLocal()
    try:
        return [(r.attempts, r.consumed_at is not None, r.superseded_at is not None) for r in db.query(AuthCode).order_by(AuthCode.id)]
    finally:
        db.close()


def _hash():
    from backend.database import SessionLocal, find_user_by_email
    db = SessionLocal()
    try:
        return find_user_by_email(db, EMAIL).password_hash
    finally:
        db.close()


def _wrong(code):
    return f"{(int(code) + 1) % 10 ** 6:06d}"


# ===========================================================================
# The reported sequence
# ===========================================================================

def test_initial_delivery_failure_then_resend_then_verify(w, monkeypatch):
    w.fail_next = 1
    r = _signup(w.c, P1)
    assert r.status_code == 200 and r.json()["verification_email_sent"] is False and w.mail == []
    _clock(monkeypatch, 61)
    assert _resend(w.c).status_code == 200
    r = _verify(w.c, _last(w), P1)
    assert r.status_code == 200 and r.json()["verified"] is True and "zw_session" in r.cookies
    assert w.c.get("/api/me").status_code == 200                    # the intended authenticated session


def test_resend_followed_by_immediate_verification(w, monkeypatch):
    _signup(w.c, P1)
    _clock(monkeypatch, 61)
    _resend(w.c)
    assert _verify(w.c, _last(w), P1).status_code == 200


def test_correct_code_with_incorrect_password_stops_at_the_password_check(w):
    _signup(w.c, P1)
    r = _verify(w.c, _last(w), "Not-The-Password-9")
    assert r.status_code == 400 and r.json() == {"ok": False, "success": False, "code": "invalid",
                                                  "message": "That code or password is incorrect."}
    assert _codes() == [(0, False, False)]                           # never reached code validation


# ===========================================================================
# D2: repeated signup while the first registration is pending
# ===========================================================================

def test_pending_registration_keeps_the_original_password(w, monkeypatch):
    w.fail_next = 1
    _signup(w.c, P1)
    before = _hash()
    r = _signup(w.client("198.51.100.11"), P2)                       # e.g. after a reload, Chrome suggests a new one
    assert r.status_code == 409 and r.json()["code"] == "registration_pending"
    assert r.json()["resend_after"] == 60
    assert _hash() == before                                         # never replaced (takeover protection)
    _clock(monkeypatch, 61)
    _resend(w.c)
    code = _last(w)
    assert _verify(w.c, code, P2).json()["code"] == "invalid"       # the second password is not the account's
    assert _verify(w.c, code, P1).status_code == 200                 # the original one verifies with the same code
    w.c.cookies.clear()
    assert _login(w.c, P2).status_code == 401 and _login(w.c, P1).status_code == 200


def test_signup_page_asks_for_the_original_password_on_a_pending_registration():
    page = (ROOT / "signup.html").read_text(encoding="utf-8")
    branch = page[page.index("if (err && err.code === 'registration_pending'){"):]
    branch = branch[:branch.index("return;")]
    assert "showVerifyStep(payload.email, '', {" in branch           # D2: no silent substitution
    assert "payload.password" not in branch
    assert "resendAfter: err.resendAfter" in branch                  # follows the server's cooldown
    field = page[page.index('<div class="zw-field" id="suVerifyPasswordField"'):]
    field = field[:field.index('<div class="zw-field" id="suCodeField">')]
    assert 'id="suVerifyPasswordHint"' in field and 'href="/forgot-password.html"' in field and "first</strong>" in field
    assert "localStorage" not in page and "sessionStorage.setItem" not in page   # no password kept anywhere


# ===========================================================================
# D1: leading / trailing whitespace
# ===========================================================================

@pytest.mark.parametrize("typed", ["Trailing-Space-1 ", " Leading-Space-1", "  Both-Sides-1  ", "Tab-At-End-1\t"])
def test_password_typed_with_outer_whitespace_verifies_and_signs_in(w, typed):
    assert _signup(w.c, typed).status_code == 200
    r = _verify(w.c, _last(w), typed)                                # exactly what the person typed at signup
    assert r.status_code == 200 and r.json()["verified"] is True
    w.c.cookies.clear()
    assert _login(w.c, typed).status_code == 200
    w.c.cookies.clear()
    assert _login(w.c, typed.strip()).status_code == 200


def test_whitespace_tolerance_does_not_relax_anything_else(w):
    _signup(w.c, "Inner-Space-1 ")
    code = _last(w)
    for wrong in ("Inner -Space-1", "inner-space-1 ", "Inner-Space-2 ", " ", "Inner-Space-1x"):
        assert _verify(w.c, code, wrong).json()["code"] == "invalid", wrong
    assert _codes() == [(0, False, False)]
    assert _verify(w.c, code, "Inner-Space-1 ").status_code == 200


def test_password_reset_keeps_storing_the_exact_password(w):
    _signup(w.c, P1)
    _verify(w.c, _last(w), P1)
    w.c.post("/api/auth/request-password-reset", headers=SAME, json={"email": EMAIL})
    new = "New-Pass-With-Space-1 "
    r = w.c.post("/api/auth/reset-password-with-code", headers=SAME,
                 json={"email": EMAIL, "code": _last(w, "reset"), "password": new, "confirm_password": new})
    assert r.status_code == 200
    w.c.cookies.clear()
    assert _login(w.c, new).status_code == 200 and _login(w.c, P1).status_code == 401


# ===========================================================================
# Acceptance checklist around the fix (unchanged behaviour)
# ===========================================================================

def test_superseded_code_is_rejected(w, monkeypatch):
    _signup(w.c, P1)
    old = _last(w)
    _clock(monkeypatch, 61)
    _resend(w.c)
    new = _last(w)
    if old != new:
        assert _verify(w.c, old, P1).json()["code"] == "invalid"
    assert _verify(w.c, new, P1).status_code == 200


def test_expired_code_is_rejected(w, monkeypatch):
    _signup(w.c, P1)
    _clock(monkeypatch, 601)
    assert _verify(w.c, _last(w), P1).json()["code"] == "expired"


def test_single_use(w):
    _signup(w.c, P1)
    code = _last(w)
    assert _verify(w.c, code, P1).status_code == 200
    assert _verify(w.client("198.51.100.12"), code, P1).status_code == 409   # already verified


def test_failed_attempt_limit(w):
    _signup(w.c, P1)
    code = _last(w)
    for _ in range(5):
        assert _verify(w.c, _wrong(code), P1).json()["code"] == "invalid"
    assert _verify(w.c, code, P1).json()["code"] == "locked"


def test_duplicate_verified_email_is_rejected(w):
    _signup(w.c, P1)
    _verify(w.c, _last(w), P1)
    r = _signup(w.client("198.51.100.13"), P2)
    assert r.status_code == 409 and r.json()["message"] == EXACT_DUPLICATE
    assert r.json()["links"] == {"login": "/login", "reset": "/forgot-password.html"}


def test_complete_password_recovery_then_login(w):
    _signup(w.c, P1)
    _verify(w.c, _last(w), P1)
    other = w.client("198.51.100.14")
    other.post("/api/auth/request-password-reset", headers=SAME, json={"email": EMAIL})
    code = _last(w, "reset")
    assert other.post("/api/auth/verify-reset-code", headers=SAME, json={"email": EMAIL, "code": code}).status_code == 200
    r = other.post("/api/auth/reset-password-with-code", headers=SAME,
                   json={"email": EMAIL, "code": code, "password": "Recovered-Pass-3", "confirm_password": "Recovered-Pass-3"})
    assert r.status_code == 200
    assert w.c.get("/api/me").status_code == 401                     # the earlier session was revoked
    assert _login(other, "Recovered-Pass-3").status_code == 200


def test_forgotten_original_password_recovers_a_pending_registration(w, monkeypatch):
    """The secure way out for D2 when the first password is not remembered: reset by code claims the
    registration for the mailbox owner (registrant data dropped) and verifies it."""
    _signup(w.c, P1)
    _signup(w.client("198.51.100.15"), P2)
    w.c.post("/api/auth/request-password-reset", headers=SAME, json={"email": EMAIL})
    r = w.c.post("/api/auth/reset-password-with-code", headers=SAME,
                 json={"email": EMAIL, "code": _last(w, "reset"), "password": P2, "confirm_password": P2})
    assert r.status_code == 200
    assert _login(w.c, P2).status_code == 200


def test_google_sign_in_remains_exempt(w, monkeypatch):
    from backend.google_auth import GoogleIdentity
    monkeypatch.setattr(w.api, "verify_google_id_token",
                        lambda credential: GoogleIdentity(sub="g-1", email="g@example.com", email_verified=True, name="G"))
    r = w.c.post("/api/auth/google", headers=SAME, json={"credential": "x"})
    assert r.status_code == 200 and w.c.get("/api/me").status_code == 200
    assert not [m for m in w.mail if m[1] == "g@example.com"]


def test_pre_hijacking_protection_kept(w, monkeypatch):
    """A registrant (P1) without the mailbox never gets in; the Google-verified owner claims the account and
    the registrant's password is discarded."""
    _signup(w.c, P1)
    assert _login(w.c, P1).status_code == 403
    from backend.google_auth import GoogleIdentity
    monkeypatch.setattr(w.api, "verify_google_id_token",
                        lambda credential: GoogleIdentity(sub="g-owner", email=EMAIL, email_verified=True, name="Real"))
    owner = w.client("198.51.100.16")
    assert owner.post("/api/auth/google", headers=SAME, json={"credential": "x"}).status_code == 200
    w.c.cookies.clear()
    assert _login(w.c, P1).status_code == 401
