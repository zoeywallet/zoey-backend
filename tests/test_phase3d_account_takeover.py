"""
Phase 3D: account pre-registration ("pre-hijacking") regression tests.

The attack: someone signs up with the victim's email address and a password
of their own. The account stays unverified (they can't click the link mailed
to the victim). Before the fix, the victim's first "Continue with Google"
marked it verified and KEPT the stranger's password, handing them the
victim's account.

Covers: the attack end to end, Google linking for unverified and verified
accounts, password and token invalidation, session invalidation (server-side
revocation on and off), the password-reset and email-verification paths,
and a Google identity that doesn't match the one already linked.

Google's own token verification is replaced by a fixed identity, as in
tests/test_api.py -- these tests are about this app's linking logic.

    pytest tests/test_phase3d_account_takeover.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ["COOKIE_SECURE"] = "false"
os.environ["RATE_LIMIT_MAX"] = "1000"

VICTIM = "victim@example.com"
ATTACKER_PW = "Attacker-Chosen-1"
VICTIM_PW = "Victims-Own-Passw0rd"
SAME = {"Origin": "http://testserver"}


def _fresh(tmp_path, monkeypatch, *, revocation: str = "false"):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("SESSION_REVOCATION_ENABLED", revocation)
    monkeypatch.setenv("RATE_LIMIT_STORE", "memory")
    monkeypatch.setenv("RATE_LIMIT_MAX", "1000")
    for k in ("CLIENT_IP_HEADER", "VERCEL", "ALLOWED_ORIGINS", "APP_BASE_URL"):
        monkeypatch.delenv(k, raising=False)
    for mod in list(sys.modules):
        if mod in ("api.index", "backend") or mod.startswith("backend."):
            del sys.modules[mod]
    from fastapi.testclient import TestClient
    from api.index import app
    return TestClient(app, client=("198.51.100.200", 50000))


class Mailbox:
    """Captures the links the app would email (nothing is sent in tests)."""
    def __init__(self, monkeypatch):
        import api.index as api_index
        self.verify, self.reset = [], []
        monkeypatch.setattr(api_index, "send_verification_email",
                            lambda *, to_email, name, verify_url: self.verify.append((to_email, verify_url)) or True)
        monkeypatch.setattr(api_index, "send_password_reset_email",
                            lambda *, to_email, name, reset_url: self.reset.append((to_email, reset_url)) or True)

    @staticmethod
    def token(url: str) -> str:
        return parse_qs(urlparse(url).query)["token"][0]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    def make(revocation="false"):
        c = _fresh(tmp_path, monkeypatch, revocation=revocation)
        c.__enter__()
        made.append(c)
        return c, Mailbox(monkeypatch)
    made = []
    yield make
    for c in made:
        c.__exit__(None, None, None)


def _google_as(monkeypatch, *, sub="google-victim", email=VICTIM, name="Real Owner", verified=True):
    import api.index as api_index
    from backend.google_auth import GoogleIdentity
    monkeypatch.setattr(api_index, "verify_google_id_token",
                        lambda credential: GoogleIdentity(sub=sub, email=email, email_verified=verified, name=name))


def _google_sign_in(c):
    return c.post("/api/auth/google", json={"credential": "x"}, headers=SAME)


def _attacker_signs_up(c, email=VICTIM):
    r = c.post("/api/auth/signup", headers=SAME, json={
        "name": "Mallory Attacker", "email": email, "phone": "+14155550100", "interest": "stocks",
        "password": ATTACKER_PW, "confirm_password": ATTACKER_PW})
    assert r.status_code == 200, r.text
    c.cookies.clear()


def _login(c, email=VICTIM, password=ATTACKER_PW):
    return c.post("/api/login", json={"email": email, "password": password}, headers=SAME)


def _row(email=VICTIM):
    from backend.database import SessionLocal, find_user_by_email
    db = SessionLocal()
    try:
        u = find_user_by_email(db, email)
        db.expunge(u)
        return u
    finally:
        db.close()


def _verified_user(email=VICTIM, password=VICTIM_PW, phone="+14155550199"):
    from backend.auth import hash_password
    from backend.database import SessionLocal, create_user
    db = SessionLocal()
    try:
        return create_user(db, email=email, name="Verified Owner", password_hash=hash_password(password),
                           phone=phone, interests="etfs", email_verified=True).id
    finally:
        db.close()


# ===========================================================================
# The attack
# ===========================================================================

class TestPreRegistrationAttack:
    def test_registrant_cannot_sign_in_after_owner_uses_google(self, env, monkeypatch):
        c, _ = env()
        _attacker_signs_up(c)
        assert _login(c).status_code == 403                 # unverified: no session yet
        _google_as(monkeypatch)
        assert _google_sign_in(c).status_code == 200        # the real owner arrives
        c.cookies.clear()
        r = _login(c)
        assert r.status_code == 401 and r.json()["message"] == "Incorrect email or password."
        assert c.get("/api/me").status_code == 401

    def test_owner_gets_a_clean_google_only_account(self, env, monkeypatch):
        c, _ = env()
        _attacker_signs_up(c)
        _google_as(monkeypatch)
        _google_sign_in(c)
        u = _row()
        assert u.password_hash is None and u.auth_provider == "google" and u.email_verified is True
        assert u.google_sub == "google-victim" and u.name == "Real Owner"
        assert u.phone is None and u.interests is None
        assert u.email_verify_token_hash is None and u.password_reset_token_hash is None
        me = c.get("/api/me").json()["user"]
        assert me["name"] == "Real Owner" and me["auth_provider"] == "google" and me["has_password"] is False
        assert "Mallory" not in str(me) and "phone" not in me

    def test_owner_returns_with_google_later_and_still_gets_in(self, env, monkeypatch):
        c, _ = env()
        _attacker_signs_up(c)
        _google_as(monkeypatch)
        _google_sign_in(c); c.cookies.clear()
        assert _google_sign_in(c).status_code == 200 and c.get("/api/me").status_code == 200

    def test_registrants_pending_verification_link_is_dead(self, env, monkeypatch):
        c, mail = env()
        _attacker_signs_up(c)
        stale = Mailbox.token(mail.verify[-1][1])
        _google_as(monkeypatch)
        _google_sign_in(c); c.cookies.clear()
        r = c.get(f"/api/auth/verify-email?token={stale}", follow_redirects=False)
        assert r.status_code == 302 and "verify_error=used_or_invalid" in r.headers["location"]
        assert _row().password_hash is None

    def test_reset_link_requested_before_the_claim_cannot_set_a_password(self, env, monkeypatch):
        c, mail = env()
        _attacker_signs_up(c)
        c.post("/api/auth/request-password-reset", json={"email": VICTIM}, headers=SAME)
        stale = Mailbox.token(mail.reset[-1][1])
        _google_as(monkeypatch)
        _google_sign_in(c); c.cookies.clear()
        r = c.post("/api/auth/reset-password", headers=SAME,
                   json={"token": stale, "password": ATTACKER_PW, "confirm_password": ATTACKER_PW})
        assert r.status_code == 400 and _row().password_hash is None
        assert _login(c).status_code == 401

    def test_google_only_account_gets_no_reset_email(self, env, monkeypatch):
        c, mail = env()
        _attacker_signs_up(c)
        _google_as(monkeypatch)
        _google_sign_in(c); c.cookies.clear()
        sent = len(mail.reset)
        r = c.post("/api/auth/request-password-reset", json={"email": VICTIM}, headers=SAME)
        assert r.status_code == 200 and len(mail.reset) == sent   # same generic answer, nothing mailed

    def test_unverified_google_email_still_never_claims(self, env, monkeypatch):
        c, _ = env()
        _attacker_signs_up(c)
        _google_as(monkeypatch, verified=False)
        assert _google_sign_in(c).status_code == 401
        u = _row()
        assert u.google_sub is None and u.email_verified is False and u.password_hash is not None


# ===========================================================================
# Sessions and device cookies issued before the claim
# ===========================================================================

class TestSessionsBeforeTheClaim:
    def _token_for_unverified(self, revocation_on: bool):
        """An unverified account can't sign in through /api/login, so mint the
        strongest thing that could exist: a correctly signed token carrying the
        registrant's password version (and a live server-side session record)."""
        from datetime import datetime, timedelta, timezone
        from backend import auth
        from backend.database import SessionLocal, create_user_session
        from backend.session_store import hash_session_id, new_session_id
        u = _row()
        sid = None
        if revocation_on:
            sid = new_session_id()
            db = SessionLocal()
            try:
                create_user_session(db, user_id=u.id, sid_hash=hash_session_id(sid),
                                    expires_at=datetime.now(timezone.utc) + timedelta(hours=1))
            finally:
                db.close()
        return auth.create_access_token(user_id=u.id, email=u.email, name=u.name, session_id=sid,
                                        password_version=auth.password_fingerprint(u.password_hash))

    @pytest.mark.parametrize("revocation", ["true", "false"])
    def test_earlier_session_token_dies_on_the_claim(self, env, monkeypatch, revocation):
        c, _ = env(revocation=revocation)
        _attacker_signs_up(c)
        token = self._token_for_unverified(revocation == "true")
        c.cookies.set("zw_session", token)
        assert c.get("/api/me").status_code == 200           # the token was valid before
        c.cookies.clear()
        _google_as(monkeypatch)
        _google_sign_in(c); c.cookies.clear()
        c.cookies.set("zw_session", token)
        assert c.get("/api/me").status_code == 401
        assert c.get("/app", follow_redirects=False).status_code == 302
        assert c.get("/api/dashboard").status_code == 401

    def test_server_side_records_are_revoked_as_account_claimed(self, env, monkeypatch):
        c, _ = env(revocation="true")
        _attacker_signs_up(c)
        self._token_for_unverified(True)
        _google_as(monkeypatch)
        _google_sign_in(c)
        from backend.database import SessionLocal
        from backend.models import UserSession
        db = SessionLocal()
        try:
            rows = db.query(UserSession).filter(UserSession.user_id == _row().id).all()
            claimed = [r for r in rows if r.revoked_reason == "account_claimed"]
            live = [r for r in rows if r.revoked_at is None]
            assert len(claimed) == 1 and len(live) == 1        # the registrant's revoked, the owner's new one live
        finally:
            db.close()

    def test_registrants_device_cookie_no_longer_counts(self, env, monkeypatch):
        c, _ = env()
        _attacker_signs_up(c)
        from backend import auth
        from backend.rate_limit import is_known_device, known_device_token
        old = known_device_token(VICTIM, auth.password_fingerprint(_row().password_hash))
        _google_as(monkeypatch)
        _google_sign_in(c)
        assert not is_known_device(old, VICTIM, auth.password_fingerprint(_row().password_hash))


# ===========================================================================
# Verified accounts keep everything
# ===========================================================================

class TestVerifiedAccountsUnchanged:
    def test_verified_account_keeps_password_profile_and_sessions(self, env, monkeypatch):
        c, _ = env()
        _verified_user()
        before = _row()
        assert _login(c, password=VICTIM_PW).status_code == 200
        existing_session = c.cookies.get("zw_session")
        c.cookies.clear()
        _google_as(monkeypatch)
        assert _google_sign_in(c).status_code == 200
        u = _row()
        assert u.password_hash == before.password_hash and u.auth_provider == "email"
        assert u.name == "Verified Owner" and u.phone == "+14155550199" and u.interests == "etfs"
        assert u.google_sub == "google-victim"
        c.cookies.clear()
        assert _login(c, password=VICTIM_PW).status_code == 200    # password still works
        c.cookies.clear(); c.cookies.set("zw_session", existing_session)
        assert c.get("/api/me").status_code == 200                   # earlier session untouched

    def test_account_linked_to_another_google_identity_is_not_repointed(self, env, monkeypatch):
        c, _ = env()
        _verified_user()
        _google_as(monkeypatch, sub="google-original")
        assert _google_sign_in(c).status_code == 200
        c.cookies.clear()
        _google_as(monkeypatch, sub="google-reissued-address")       # same email, different Google account
        r = _google_sign_in(c)
        assert r.status_code == 401 and c.get("/api/me").status_code == 401
        assert _row().google_sub == "google-original"
        assert _login(c, password=VICTIM_PW).status_code == 200       # owner keeps their password

    def test_helpers_refuse_the_wrong_kind_of_account(self, env):
        env()
        _verified_user()
        from backend.database import (SessionLocal, claim_unverified_account_for_google, find_user_by_email,
                                      link_google_identity)
        from backend.auth import hash_password
        from backend.database import create_user
        db = SessionLocal()
        try:
            verified = find_user_by_email(db, VICTIM)
            with pytest.raises(ValueError):
                claim_unverified_account_for_google(db, verified, google_sub="g", name="X")
            unverified = create_user(db, email="u@example.com", name="U", password_hash=hash_password(ATTACKER_PW),
                                     email_verified=False)
            with pytest.raises(ValueError):
                link_google_identity(db, unverified, "g2")
            db.expire_all()
            assert find_user_by_email(db, VICTIM).password_hash is not None
            assert find_user_by_email(db, "u@example.com").google_sub is None
        finally:
            db.close()


# ===========================================================================
# The password-reset path for the same attack
# ===========================================================================

class TestPasswordResetPath:
    def test_owner_reset_takes_the_account_back_and_verifies_it(self, env, monkeypatch):
        c, mail = env()
        _attacker_signs_up(c)
        c.post("/api/auth/request-password-reset", json={"email": VICTIM}, headers=SAME)
        to, url = mail.reset[-1]
        assert to == VICTIM                                            # only the mailbox owner gets the link
        r = c.post("/api/auth/reset-password", headers=SAME,
                   json={"token": Mailbox.token(url), "password": VICTIM_PW, "confirm_password": VICTIM_PW})
        assert r.status_code == 200
        u = _row()
        assert u.email_verified is True and u.phone is None and u.interests is None and u.email_verify_token_hash is None
        assert _login(c).status_code == 401                            # registrant's password is gone
        assert _login(c, password=VICTIM_PW).status_code == 200        # owner signs straight in

    def test_owner_password_from_reset_survives_a_later_google_sign_in(self, env, monkeypatch):
        c, mail = env()
        _attacker_signs_up(c)
        c.post("/api/auth/request-password-reset", json={"email": VICTIM}, headers=SAME)
        c.post("/api/auth/reset-password", headers=SAME, json={
            "token": Mailbox.token(mail.reset[-1][1]), "password": VICTIM_PW, "confirm_password": VICTIM_PW})
        _google_as(monkeypatch)
        assert _google_sign_in(c).status_code == 200
        c.cookies.clear()
        assert _login(c, password=VICTIM_PW).status_code == 200

    def test_reset_of_a_verified_account_keeps_its_profile(self, env, monkeypatch):
        c, mail = env()
        _verified_user()
        c.post("/api/auth/request-password-reset", json={"email": VICTIM}, headers=SAME)
        c.post("/api/auth/reset-password", headers=SAME, json={
            "token": Mailbox.token(mail.reset[-1][1]), "password": "Brand-New-Passw0rd", "confirm_password": "Brand-New-Passw0rd"})
        u = _row()
        assert u.phone == "+14155550199" and u.interests == "etfs" and u.email_verified is True


# ===========================================================================
# Signup and verification paths
# ===========================================================================

class TestSignupAndVerification:
    def test_second_signup_cannot_overwrite_the_first(self, env):
        c, _ = env()
        _attacker_signs_up(c)
        r = c.post("/api/auth/signup", headers=SAME, json={"name": "Owner", "email": VICTIM,
                                                           "password": VICTIM_PW, "confirm_password": VICTIM_PW})
        assert r.status_code == 409
        r = c.post("/api/auth/signup", headers=SAME, json={"name": "Owner", "email": "VICTIM@Example.com",
                                                           "password": VICTIM_PW, "confirm_password": VICTIM_PW})
        assert r.status_code == 409

    def test_verification_link_goes_only_to_the_address(self, env):
        c, mail = env()
        _attacker_signs_up(c)
        c.post("/api/auth/resend-verification", json={"email": VICTIM}, headers=SAME)
        assert mail.verify and all(to == VICTIM for to, _ in mail.verify)

    def test_signup_issues_no_session(self, env):
        c, _ = env()
        r = c.post("/api/auth/signup", headers=SAME, json={
            "name": "Mallory", "email": VICTIM, "password": ATTACKER_PW, "confirm_password": ATTACKER_PW})
        assert "zw_session" not in r.headers.get("set-cookie", "") and c.get("/api/me").status_code == 401
