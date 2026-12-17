"""
Phase 3D: email-verification account takeover (pre-registration via the
verification link).

The attack: someone signs up with the victim's address and a password of
their own; the verification email reaches the victim, who clicks it. Before
the fix that click verified the account, so the REGISTRANT's password became
a working credential for an account in the victim's name.

The fix (backend/email_verification.py): opening the link only drops a
signed, short-lived confirmation cookie in that browser; the account is
verified when the correct password is entered in that same browser.

Each test uses two browsers (TestClients) on one app: the victim's and the
registrant's. Emails are captured, never sent.

    pytest tests/test_phase3d_verification_takeover.py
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


@pytest.fixture()
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("SESSION_REVOCATION_ENABLED", "false")
    monkeypatch.setenv("RATE_LIMIT_STORE", "memory")
    for k in ("CLIENT_IP_HEADER", "VERCEL", "ALLOWED_ORIGINS", "APP_BASE_URL"):
        monkeypatch.delenv(k, raising=False)
    for mod in list(sys.modules):
        if mod in ("api.index", "backend") or mod.startswith("backend."):
            del sys.modules[mod]
    from fastapi.testclient import TestClient
    import api.index as api_index

    mail = {"verify": [], "reset": []}
    monkeypatch.setattr(api_index, "send_verification_email",
                        lambda *, to_email, name, verify_url: mail["verify"].append((to_email, verify_url)) or True)
    monkeypatch.setattr(api_index, "send_password_reset_email",
                        lambda *, to_email, name, reset_url: mail["reset"].append((to_email, reset_url)) or True)

    victim = TestClient(api_index.app, client=("198.51.100.10", 50000))
    attacker = TestClient(api_index.app, client=("203.0.113.66", 50000))
    victim.__enter__(); attacker.__enter__()

    class W:
        pass
    w = W()
    w.victim, w.attacker, w.mail, w.api = victim, attacker, mail, api_index
    yield w
    victim.__exit__(None, None, None); attacker.__exit__(None, None, None)


def _token(url):
    return parse_qs(urlparse(url).query)["token"][0]


def _signup(c, email=VICTIM, password=ATTACKER_PW, name="Mallory Attacker"):
    r = c.post("/api/auth/signup", headers=SAME, json={
        "name": name, "email": email, "phone": "+14155550100", "interest": "stocks",
        "password": password, "confirm_password": password})
    assert r.status_code == 200, r.text


def _open_link(c, url):
    return c.get(f"/api/auth/verify-email?token={_token(url)}", follow_redirects=False)


def _login(c, email=VICTIM, password=ATTACKER_PW, headers=SAME):
    return c.post("/api/login", json={"email": email, "password": password}, headers=headers)


def _row(email=VICTIM):
    from backend.database import SessionLocal, find_user_by_email
    db = SessionLocal()
    try:
        u = find_user_by_email(db, email)
        db.expunge(u)
        return u
    finally:
        db.close()


def _google_as(w, monkeypatch, sub="google-victim", name="Real Owner"):
    from backend.google_auth import GoogleIdentity
    monkeypatch.setattr(w.api, "verify_google_id_token",
                        lambda credential: GoogleIdentity(sub=sub, email=VICTIM, email_verified=True, name=name))


# ===========================================================================
# The attack
# ===========================================================================

class TestVictimClicksTheLink:
    def test_click_does_not_verify_and_registrant_stays_locked_out(self, world):
        _signup(world.attacker)
        to, url = world.mail["verify"][-1]
        assert to == VICTIM                                         # the link only reaches the owner
        r = _open_link(world.victim, url)
        assert r.status_code == 302 and r.headers["location"] == "/login?verified=1"
        assert _row().email_verified is False                        # the click alone verifies nothing
        r = _login(world.attacker)
        assert r.status_code == 403 and r.json()["message"].startswith("Please verify your email before signing in.")
        assert world.attacker.get("/api/me").status_code == 401

    def test_registrant_never_gets_in_however_often_they_try(self, world):
        _signup(world.attacker)
        _open_link(world.victim, world.mail["verify"][-1][1])
        world.attacker.post("/api/auth/resend-verification", json={"email": VICTIM}, headers=SAME)
        _open_link(world.victim, world.mail["verify"][-1][1])     # victim clicks the new one too
        assert [_login(world.attacker).status_code for _ in range(3)] == [403, 403, 403]
        assert _row().email_verified is False

    def test_registrant_cannot_use_the_victims_browser_via_login_csrf(self, world):
        """The victim's browser holds the confirmation cookie. A hostile page
        making that browser submit the registrant's password must be refused."""
        _signup(world.attacker)
        _open_link(world.victim, world.mail["verify"][-1][1])
        evil = {"Origin": "https://evil.example"}
        assert _login(world.victim, headers=evil).status_code == 403
        body = '{"email":"%s","password":"%s"}' % (VICTIM, ATTACKER_PW)
        assert world.victim.post("/api/login", content=body, headers={"Content-Type": "text/plain"}).status_code == 415
        assert _row().email_verified is False and world.victim.get("/api/me").status_code == 401

    def test_owner_takes_control_with_forgot_password(self, world):
        _signup(world.attacker)
        _open_link(world.victim, world.mail["verify"][-1][1])
        world.victim.post("/api/auth/request-password-reset", json={"email": VICTIM}, headers=SAME)
        to, url = world.mail["reset"][-1]
        assert to == VICTIM
        r = world.victim.post("/api/auth/reset-password", headers=SAME,
                              json={"token": _token(url), "password": VICTIM_PW, "confirm_password": VICTIM_PW})
        assert r.status_code == 200
        u = _row()
        assert u.email_verified is True and u.phone is None and u.interests is None
        assert _login(world.attacker).status_code == 401
        assert _login(world.victim, password=VICTIM_PW).status_code == 200
        # the old verification link is dead too
        assert "used_or_invalid" in _open_link(world.attacker, world.mail["verify"][-1][1]).headers["location"]

    def test_owner_takes_control_with_google(self, world, monkeypatch):
        _signup(world.attacker)
        _open_link(world.victim, world.mail["verify"][-1][1])
        _google_as(world, monkeypatch)
        assert world.victim.post("/api/auth/google", json={"credential": "x"}, headers=SAME).status_code == 200
        u = _row()
        assert u.password_hash is None and u.email_verified is True and u.name == "Real Owner"
        assert _login(world.attacker).status_code == 401
        # the victim's leftover confirmation cookie can't revive the registrant's password
        assert _login(world.victim).status_code == 401

    def test_owner_who_signs_up_later_is_pointed_away_from_the_registrant_account(self, world):
        _signup(world.attacker)
        r = world.victim.post("/api/auth/signup", headers=SAME, json={
            "name": "Owner", "email": VICTIM, "password": VICTIM_PW, "confirm_password": VICTIM_PW})
        assert r.status_code == 409 and _row().name == "Mallory Attacker"   # nothing overwritten


# ===========================================================================
# The legitimate registrant
# ===========================================================================

class TestLegitimateRegistrant:
    def test_click_then_sign_in_in_the_same_browser(self, world):
        me = world.victim
        _signup(me, password=VICTIM_PW, name="Victoria Owner")
        assert _login(me, password=VICTIM_PW).status_code == 403          # not before the click
        _open_link(me, world.mail["verify"][-1][1])
        r = _login(me, password=VICTIM_PW)
        assert r.status_code == 200 and me.get("/api/me").status_code == 200
        u = _row()
        assert u.email_verified is True and u.email_verify_token_hash is None
        cleared = [h for h in r.headers.get_list("set-cookie") if h.startswith("zw_verify=")]
        assert cleared and ("max-age=0" in cleared[0].lower() or "expires=" in cleared[0].lower())
        me.cookies.clear()
        assert _login(me, password=VICTIM_PW).status_code == 200            # verified for good

    def test_wrong_password_in_the_confirming_browser_verifies_nothing(self, world):
        me = world.victim
        _signup(me, password=VICTIM_PW)
        _open_link(me, world.mail["verify"][-1][1])
        assert _login(me, password="not-the-password").status_code == 401
        assert _row().email_verified is False

    def test_link_opened_on_another_device_needs_sign_in_on_that_device(self, world):
        laptop, phone = world.attacker, world.victim       # here both belong to the registrant
        _signup(laptop, password=VICTIM_PW)
        _open_link(phone, world.mail["verify"][-1][1])
        assert _login(laptop, password=VICTIM_PW).status_code == 403
        assert _login(phone, password=VICTIM_PW).status_code == 200
        laptop.cookies.clear()
        assert _login(laptop, password=VICTIM_PW).status_code == 200      # now verified everywhere

    def test_confirmation_cookie_attributes(self, world):
        _signup(world.victim, password=VICTIM_PW)
        r = _open_link(world.victim, world.mail["verify"][-1][1])
        c = [h for h in r.headers.get_list("set-cookie") if h.startswith("zw_verify=")][0].lower()
        assert "httponly" in c and "path=/api/login" in c and "samesite=lax" in c and "max-age=1800" in c
        assert "no-store" in r.headers.get("cache-control", "")

    def test_newer_link_cancels_an_older_confirmation(self, world):
        me = world.victim
        _signup(me, password=VICTIM_PW)
        _open_link(me, world.mail["verify"][-1][1])
        me.post("/api/auth/resend-verification", json={"email": VICTIM}, headers=SAME)   # new token
        assert _login(me, password=VICTIM_PW).status_code == 403
        _open_link(me, world.mail["verify"][-1][1])
        assert _login(me, password=VICTIM_PW).status_code == 200

    def test_expired_link_sets_no_confirmation(self, world):
        from datetime import datetime, timedelta, timezone
        from backend.database import SessionLocal, find_user_by_email, set_email_verification_token
        from backend.email_verification import hash_token
        _signup(world.victim, password=VICTIM_PW)
        db = SessionLocal()
        try:
            set_email_verification_token(db, find_user_by_email(db, VICTIM), token_hash=hash_token("old"),
                                         expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
        finally:
            db.close()
        r = world.victim.get("/api/auth/verify-email?token=old", follow_redirects=False)
        assert r.headers["location"] == "/login?verify_error=expired"
        assert not any(h.startswith("zw_verify=") for h in r.headers.get_list("set-cookie"))
        assert _login(world.victim, password=VICTIM_PW).status_code == 403


class TestConfirmationToken:
    class U:
        def __init__(self, id, token_hash="a" * 64, minutes=60):
            from datetime import datetime, timedelta, timezone
            self.id, self.email_verify_token_hash = id, token_hash
            self.email_verify_expires_at = datetime.now(timezone.utc) + timedelta(minutes=minutes)

    def test_bound_to_account_token_and_time(self, world):
        from backend.email_verification import confirms_verification, verification_confirmation
        u = self.U(7)
        v = verification_confirmation(7, u.email_verify_token_hash, now=1_000_000)
        assert confirms_verification(v, u, now=1_000_100)
        assert not confirms_verification(v, self.U(8), now=1_000_100)                     # other account
        assert not confirms_verification(v, self.U(7, token_hash="b" * 64), now=1_000_100)  # newer link
        assert not confirms_verification(v, self.U(7, minutes=-1), now=1_000_100)          # link expired
        assert not confirms_verification(v, u, now=1_000_000 + 31 * 60)                   # 30 min passed
        assert not confirms_verification(v, self.U(7, token_hash=None), now=1_000_100)     # token used up

    @pytest.mark.parametrize("value", [None, "", "garbage", "7.1000000.zz", "7.1000000." + "0" * 32,
                                       "7.1000000.éé", "x.y.z"])
    def test_tampered_values_are_refused_without_errors(self, world, value):
        from backend.email_verification import confirms_verification
        assert not confirms_verification(value, self.U(7), now=1_000_100)

    def test_forged_cookie_does_not_verify(self, world):
        _signup(world.attacker)
        uid = _row().id
        world.attacker.cookies.set("zw_verify", f"{uid}.{__import__('time').time():.0f}." + "f" * 32, path="/api/login")
        assert _login(world.attacker).status_code == 403 and _row().email_verified is False


# ===========================================================================
# Existing verified accounts are unaffected
# ===========================================================================

class TestVerifiedAccountsUnaffected:
    def test_verified_account_signs_in_without_any_confirmation(self, world):
        from backend.auth import hash_password
        from backend.database import SessionLocal, create_user
        db = SessionLocal()
        try:
            create_user(db, email="existing@example.com", name="Existing", password_hash=hash_password(VICTIM_PW),
                        email_verified=True)
        finally:
            db.close()
        assert _login(world.victim, email="existing@example.com", password=VICTIM_PW).status_code == 200

    def test_link_for_an_already_verified_account_just_retires_the_token(self, world):
        from backend.auth import hash_password
        from backend.database import SessionLocal, create_user, set_email_verification_token
        from backend.email_verification import generate_verification_token
        db = SessionLocal()
        try:
            u = create_user(db, email="existing@example.com", name="Existing", password_hash=hash_password(VICTIM_PW),
                            email_verified=True)
            raw, h, exp = generate_verification_token()
            set_email_verification_token(db, u, token_hash=h, expires_at=exp)
        finally:
            db.close()
        r = world.victim.get(f"/api/auth/verify-email?token={raw}", follow_redirects=False)
        assert r.headers["location"] == "/login?verified=1"
        assert _row("existing@example.com").email_verify_token_hash is None


# ===========================================================================
# Confirmation cookie lifecycle (binding, one-time use, replay, expiry)
# ===========================================================================

class TestConfirmationCookieLifecycle:
    def _cookie(self, client):
        return client.cookies.get("zw_verify", path="/api/login") or client.cookies.get("zw_verify")

    def test_own_accounts_confirmation_cannot_verify_a_squatted_account(self, world):
        """The registrant verifies a real account of their own, then tries that
        confirmation on the account they registered with the victim's address."""
        _signup(world.attacker, email="mallory@example.com")
        _open_link(world.attacker, world.mail["verify"][-1][1])        # attacker's own, genuine link
        _signup(world.attacker)                                          # squats the victim's address
        assert _login(world.attacker).status_code == 403
        assert _row().email_verified is False
        assert _login(world.attacker, email="mallory@example.com").status_code == 200   # their own one works

    def test_one_time_use_other_browsers_confirmations_die_on_completion(self, world):
        laptop, phone = world.attacker, world.victim                     # both the registrant's
        _signup(laptop, password=VICTIM_PW)
        url = world.mail["verify"][-1][1]
        _open_link(laptop, url); _open_link(phone, url)
        laptop_cookie, phone_cookie = self._cookie(laptop), self._cookie(phone)
        assert laptop_cookie and phone_cookie
        assert _login(phone, password=VICTIM_PW).status_code == 200      # completes verification
        from backend.database import SessionLocal, find_user_by_email
        from backend.email_verification import confirms_verification
        db = SessionLocal()
        try:
            u = find_user_by_email(db, VICTIM)
            assert u.email_verify_token_hash is None
            assert not confirms_verification(laptop_cookie, u) and not confirms_verification(phone_cookie, u)
        finally:
            db.close()
        assert "used_or_invalid" in _open_link(laptop, url).headers["location"]   # the link is spent too

    def test_replayed_cookie_from_another_browser_after_completion_grants_nothing(self, world):
        me, other = world.victim, world.attacker
        _signup(me, password=VICTIM_PW)
        _open_link(me, world.mail["verify"][-1][1])
        copied = self._cookie(me)
        assert _login(me, password=VICTIM_PW).status_code == 200
        other.cookies.set("zw_verify", copied, path="/api/login")
        assert _login(other, password="wrong-password").status_code == 401   # still needs the password
        assert other.get("/api/me").status_code == 401

    def test_confirmation_expires_after_30_minutes_in_the_real_flow(self, world, monkeypatch):
        me = world.victim
        _signup(me, password=VICTIM_PW)
        _open_link(me, world.mail["verify"][-1][1])
        import time
        import types
        from backend import email_verification as ev
        later = time.time() + 31 * 60
        monkeypatch.setattr(ev, "time", types.SimpleNamespace(time=lambda: later))   # only this module's clock
        assert _login(me, password=VICTIM_PW).status_code == 403
        assert _row().email_verified is False

    def test_confirmation_is_not_sent_anywhere_but_sign_in(self, world):
        me = world.victim
        _signup(me, password=VICTIM_PW)
        r = _open_link(me, world.mail["verify"][-1][1])
        assert any("path=/api/login" in h.lower() for h in r.headers.get_list("set-cookie") if h.startswith("zw_verify="))
        assert "zw_verify" not in str(me.get("/api/me").request.headers.get("cookie", ""))

    def test_banner_copy_no_longer_claims_verification(self):
        src = (Path(__file__).resolve().parent.parent / "login.html").read_text(encoding="utf-8")
        assert "Your email is verified" not in src
        assert "Almost done: log in below in this browser to confirm your email." in src
