"""
Auth release (Option B): 6-digit email codes, duplicate-registration feedback,
code-based password recovery, the startup schema guard, and regression tests
for the account-takeover fixes with codes switched on.

Every test runs against a throwaway SQLite database; no email is sent (the
mail functions are replaced by recorders, or EMAIL_BACKEND=capture writes
.eml files into a temporary folder); no network is used.

    pytest tests/test_auth_codes_release.py
"""

from __future__ import annotations

import os
import re
import sys
import threading
from datetime import timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ["COOKIE_SECURE"] = "false"
os.environ["RATE_LIMIT_MAX"] = "1000"

SAME = {"Origin": "http://testserver"}
OWNER = "owner@example.com"
OWNER_PW = "Owners-Passw0rd"
ATTACKER_PW = "Attacker-Chosen-1"
EXACT_DUPLICATE = ("An account already exists with this email address. "
                   "Please sign in or reset your password to access your account.")


def _reload(monkeypatch, tmp_path, **env):
    base = {"DATABASE_URL": f"sqlite:///{tmp_path / 'test.db'}", "SESSION_REVOCATION_ENABLED": "false",
            "RATE_LIMIT_STORE": "memory", "AUTH_EMAIL_CODES": "true"}
    base.update(env)
    for k, v in base.items():
        if v is None:
            monkeypatch.delenv(k, raising=False)
        else:
            monkeypatch.setenv(k, v)
    for k in ("CLIENT_IP_HEADER", "VERCEL", "VERCEL_ENV", "ALLOWED_ORIGINS", "APP_BASE_URL", "SCHEMA_MANAGEMENT",
              "EMAIL_BACKEND"):
        if k not in env:
            monkeypatch.delenv(k, raising=False)
    for mod in list(sys.modules):
        if mod in ("api.index", "backend") or mod.startswith("backend."):
            del sys.modules[mod]
    import api.index as api_index
    return api_index


class World:
    pass


@pytest.fixture()
def make_world(tmp_path, monkeypatch):
    clients = []

    def _make(**env):
        from fastapi.testclient import TestClient
        api = _reload(monkeypatch, tmp_path, **env)
        w = World()
        w.api = api
        w.mail = []                                   # (kind, to, payload)

        def rec(kind):
            def _f(*, to_email, name, **kw):
                w.mail.append((kind, to_email, kw))
                return True
            return _f
        monkeypatch.setattr(api, "send_verification_code_email", rec("verify_code"))
        monkeypatch.setattr(api, "send_password_reset_code_email", rec("reset_code"))
        monkeypatch.setattr(api, "send_google_account_notice_email", rec("google_notice"))
        monkeypatch.setattr(api, "send_verification_email", rec("verify_link"))
        monkeypatch.setattr(api, "send_password_reset_email", rec("reset_link"))

        def client(ip):
            c = TestClient(api.app, client=(ip, 50000))
            c.__enter__()
            clients.append(c)
            return c
        w.client = client
        w.owner = client("198.51.100.10")
        w.attacker = client("203.0.113.66")
        return w

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture()
def world(make_world):
    return make_world()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _signup(c, email=OWNER, password=OWNER_PW, name="Olivia Owner"):
    return c.post("/api/auth/signup", headers=SAME, json={
        "name": name, "email": email, "phone": "+14155550100", "interest": "stocks",
        "password": password, "confirm_password": password})


def _last(w, kind, to=OWNER):
    for k, t, payload in reversed(w.mail):
        if k == kind and t == to:
            return payload
    raise AssertionError(f"no {kind} mail to {to}: {w.mail}")


def _verify(c, code, email=OWNER, password=OWNER_PW):
    return c.post("/api/auth/verify-email-code", headers=SAME, json={"email": email, "password": password, "code": code})


def _login(c, email=OWNER, password=OWNER_PW):
    return c.post("/api/login", headers=SAME, json={"email": email, "password": password})


def _row(email=OWNER):
    from backend.database import SessionLocal, find_user_by_email
    db = SessionLocal()
    try:
        u = find_user_by_email(db, email)
        if u is not None:
            db.expunge(u)
        return u
    finally:
        db.close()


def _codes(user_id=None):
    from backend.database import SessionLocal
    from backend.models import AuthCode
    db = SessionLocal()
    try:
        q = db.query(AuthCode)
        if user_id is not None:
            q = q.filter(AuthCode.user_id == user_id)
        rows = q.order_by(AuthCode.id).all()
        for r in rows:
            db.expunge(r)
        return rows
    finally:
        db.close()


def _wrong(code):
    return f"{(int(code) + 1) % 10 ** 6:06d}"


def _shift_clock(monkeypatch, w, minutes=0, seconds=0):
    from datetime import datetime, timezone
    import backend.auth_codes as ac
    target = datetime.now(timezone.utc) + timedelta(minutes=minutes, seconds=seconds)
    monkeypatch.setattr(ac, "_now", lambda: target)


def _signed_up_and_verified(w, c=None):
    c = c or w.owner
    assert _signup(c).status_code == 200
    r = _verify(c, _last(w, "verify_code")["code"])
    assert r.status_code == 200, r.text
    return c


# ===========================================================================
# 1. Signup with mandatory 6-digit verification
# ===========================================================================

class TestSignupCodes:
    def test_signup_sends_a_six_digit_code_and_no_session(self, world):
        r = _signup(world.owner)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verification_method"] == "code" and body["requires_verification"] is True
        assert body["code_ttl_minutes"] == 10 and body["resend_after"] == 60
        assert "zw_session" not in r.cookies
        code = _last(world, "verify_code")["code"]
        assert re.fullmatch(r"[0-9]{6}", code)
        assert world.owner.get("/api/me").status_code == 401            # no authenticated access before verification
        assert _row().email_verified is False

    def test_code_is_stored_only_as_a_keyed_hash(self, world):
        _signup(world.owner)
        code = _last(world, "verify_code")["code"]
        [row] = _codes()
        assert row.code_hmac != code and code not in row.code_hmac and len(row.code_hmac) == 64
        import hashlib
        assert row.code_hmac != hashlib.sha256(code.encode()).hexdigest()   # keyed, not a plain hash
        from backend.auth_codes import code_hmac
        assert row.code_hmac == code_hmac("verify_email", row.user_id, OWNER, code)

    def test_codes_come_from_the_csprng(self):
        import backend.auth_codes as ac
        src = Path(ac.__file__).read_text(encoding="utf-8")
        assert "secrets.randbelow(10 ** 6)" in src and "import random" not in src
        codes = {ac.generate_code() for _ in range(2000)}
        assert all(re.fullmatch(r"[0-9]{6}", c) for c in codes) and len(codes) > 1900

    def test_correct_code_and_password_verifies_and_signs_in(self, world):
        _signup(world.owner)
        r = _verify(world.owner, _last(world, "verify_code")["code"])
        assert r.status_code == 200 and r.json()["verified"] is True
        assert "zw_session" in r.cookies
        assert world.owner.get("/api/me").status_code == 200
        assert _row().email_verified is True

    def test_code_is_single_use(self, world):
        _signup(world.owner)
        code = _last(world, "verify_code")["code"]
        assert _verify(world.owner, code).status_code == 200
        again = _verify(world.client("198.51.100.11"), code)
        assert again.status_code == 409 and again.json()["code"] == "already_verified"
        [row] = _codes()
        assert row.consumed_at is not None

    def test_code_expires_after_ten_minutes(self, world, monkeypatch):
        _signup(world.owner)
        code = _last(world, "verify_code")["code"]
        _shift_clock(monkeypatch, world, minutes=10, seconds=1)
        r = _verify(world.owner, code)
        assert r.status_code == 400 and r.json()["code"] == "expired"
        assert _row().email_verified is False

    def test_code_is_valid_just_before_expiry(self, world, monkeypatch):
        _signup(world.owner)
        code = _last(world, "verify_code")["code"]
        _shift_clock(monkeypatch, world, minutes=9, seconds=50)
        assert _verify(world.owner, code).status_code == 200

    def test_five_wrong_attempts_lock_the_code(self, world):
        _signup(world.owner)
        code = _last(world, "verify_code")["code"]
        for _ in range(5):
            r = _verify(world.owner, _wrong(code))
            assert r.status_code == 400 and r.json()["code"] == "invalid"
        r = _verify(world.owner, code)                                  # even the right code is now refused
        assert r.status_code == 400 and r.json()["code"] == "locked"
        assert _row().email_verified is False
        assert _codes()[0].attempts == 5

    def test_resend_replaces_the_previous_code(self, world, monkeypatch):
        _signup(world.owner)
        first = _last(world, "verify_code")["code"]
        _shift_clock(monkeypatch, world, seconds=61)
        r = world.owner.post("/api/auth/resend-verification-code", headers=SAME, json={"email": OWNER})
        assert r.status_code == 200
        second = _last(world, "verify_code")["code"]
        rows = _codes()
        assert len(rows) == 2 and rows[0].superseded_at is not None and rows[1].superseded_at is None
        if first != second:
            assert _verify(world.owner, first).status_code == 400          # the old code no longer works
        assert _verify(world.owner, second).status_code == 200

    def test_resend_cooldown_is_sixty_seconds(self, world, monkeypatch):
        _signup(world.owner)
        n = len(world.mail)
        r = world.owner.post("/api/auth/resend-verification-code", headers=SAME, json={"email": OWNER})
        assert r.status_code == 200 and r.json()["resend_after"] == 60
        assert len(world.mail) == n                                     # silently refused inside the cooldown
        _shift_clock(monkeypatch, world, seconds=59)
        world.owner.post("/api/auth/resend-verification-code", headers=SAME, json={"email": OWNER})
        assert len(world.mail) == n
        _shift_clock(monkeypatch, world, seconds=61)
        world.owner.post("/api/auth/resend-verification-code", headers=SAME, json={"email": OWNER})
        assert len(world.mail) == n + 1

    def test_resend_answer_is_identical_for_unknown_verified_and_pending(self, world):
        _signed_up_and_verified(world)
        _signup(world.owner, email="pending@example.com")
        answers = []
        for email in ("nobody@example.com", OWNER, "pending@example.com"):
            r = world.client("198.51.100.20").post("/api/auth/resend-verification-code", headers=SAME, json={"email": email})
            answers.append((r.status_code, r.json()))
        assert answers[0] == answers[1] == answers[2]

    def test_account_guess_budget_is_not_reset_by_new_codes(self, world, monkeypatch):
        _signup(world.owner)
        guesses = 0
        for round_ in range(3):                                         # 3 codes x 4 wrong guesses = 12 > 10
            _shift_clock(monkeypatch, world, minutes=round_ * 2, seconds=1)
            if round_:
                world.owner.post("/api/auth/resend-verification-code", headers=SAME, json={"email": OWNER})
            code = _last(world, "verify_code")["code"]
            for _ in range(4):
                guesses += 1
                r = _verify(world.client(f"198.51.100.{100 + guesses}"), _wrong(code))
                if guesses <= 10:
                    assert r.status_code == 400, (guesses, r.text)
                else:
                    assert r.status_code == 429, (guesses, r.text)
        r = _verify(world.client("198.51.100.250"), _last(world, "verify_code")["code"])
        assert r.status_code == 429                                     # budget spent: even the right code waits

    def test_ip_guess_budget_spans_addresses(self, make_world, monkeypatch):
        w = make_world(RATE_LIMIT_CODE_GUESS_IP_MAX="6")
        for i in range(3):
            _signup(w.client(f"198.51.100.{10 + i}"), email=f"user{i}@example.com")
        attacker = w.client("203.0.113.9")
        statuses = []
        for i in range(8):
            email = f"user{i % 3}@example.com"
            statuses.append(_verify(attacker, "000000", email=email).status_code)
        assert statuses[:6] == [400] * 6 and statuses[6:] == [429, 429]

    def test_send_limit_per_address(self, make_world, monkeypatch):
        w = make_world(RATE_LIMIT_CODE_SEND_MAX="3")
        _signup(w.owner)                                                # 1
        codes_sent = 1
        for i in range(4):
            _shift_clock(monkeypatch, w, minutes=i + 1, seconds=5)
            r = w.client(f"198.51.100.{30 + i}").post("/api/auth/resend-verification-code", headers=SAME,
                                                      json={"email": OWNER})
            if r.status_code == 200:
                codes_sent += 1
        assert codes_sent == 3

    def test_verification_needs_the_password(self, world):
        _signup(world.owner)
        code = _last(world, "verify_code")["code"]
        r = _verify(world.owner, code, password="Not-The-Passw0rd")
        assert r.status_code == 400 and r.json()["message"] == "That code or password is incorrect."
        assert _row().email_verified is False
        assert _codes()[0].attempts == 0                                # a wrong password never touches the code

    def test_codes_are_purpose_bound(self, world):
        _signup(world.owner)
        verify_code = _last(world, "verify_code")["code"]
        world.owner.post("/api/auth/request-password-reset", headers=SAME, json={"email": OWNER})
        reset_code = _last(world, "reset_code")["code"]
        if reset_code != verify_code:
            assert _verify(world.owner, reset_code).status_code == 400   # a reset code can't verify
        r = world.owner.post("/api/auth/verify-reset-code", headers=SAME, json={"email": OWNER, "code": verify_code})
        if reset_code != verify_code:
            assert r.status_code == 400                                 # a verification code can't reset
        from backend.auth_codes import code_hmac
        assert code_hmac("verify_email", 1, OWNER, "123456") != code_hmac("reset_password", 1, OWNER, "123456")
        assert code_hmac("verify_email", 1, OWNER, "123456") != code_hmac("verify_email", 2, OWNER, "123456")
        assert code_hmac("verify_email", 1, OWNER, "123456") != code_hmac("verify_email", 1, "x@example.com", "123456")

    def test_login_before_verification_sends_to_the_code_step(self, world, monkeypatch):
        _signup(world.owner)
        r = _login(world.owner)
        assert r.status_code == 403 and r.json()["code"] == "verification_required"
        assert "zw_session" not in r.cookies
        n = len([m for m in world.mail if m[0] == "verify_code"])
        assert n == 1                                                   # inside the cooldown: no second code
        _shift_clock(monkeypatch, world, seconds=61)
        _login(world.owner)
        assert len([m for m in world.mail if m[0] == "verify_code"]) == 2

    def test_wrong_password_on_unverified_account_is_generic(self, world):
        _signup(world.owner)
        r = _login(world.owner, password="Wrong-Passw0rd")
        assert r.status_code == 401 and r.json()["message"] == "Incorrect email or password."


# ===========================================================================
# 2. Duplicate registration feedback
# ===========================================================================

class TestDuplicates:
    def test_verified_duplicate_gets_the_exact_message_and_links(self, world):
        _signed_up_and_verified(world)
        before = _row()
        r = _signup(world.attacker, password=ATTACKER_PW, name="Someone Else")
        assert r.status_code == 409
        body = r.json()
        assert body["code"] == "account_exists" and body["message"] == EXACT_DUPLICATE
        assert body["links"] == {"login": "/login", "reset": "/forgot-password.html"}
        after = _row()
        assert (after.password_hash, after.name, after.phone, after.email_verified) == \
               (before.password_hash, before.name, before.phone, before.email_verified)   # nothing overwritten

    @pytest.mark.parametrize("variant", ["OWNER@EXAMPLE.COM", "  owner@example.com  ", "Owner@Example.com"])
    def test_normalization_case_and_whitespace(self, world, variant):
        _signed_up_and_verified(world)
        r = _signup(world.attacker, email=variant.strip() if "@" in variant.strip() else variant)
        assert r.status_code == 409 and r.json()["message"] == EXACT_DUPLICATE

    def test_google_account_duplicate(self, world, monkeypatch):
        from backend.google_auth import GoogleIdentity
        monkeypatch.setattr(world.api, "verify_google_id_token",
                            lambda credential: GoogleIdentity(sub="g-1", email=OWNER, email_verified=True, name="G"))
        assert world.owner.post("/api/auth/google", headers=SAME, json={"credential": "x"}).status_code == 200
        r = _signup(world.attacker, password=ATTACKER_PW)
        assert r.status_code == 409 and r.json()["code"] == "account_exists"
        assert _row().password_hash is None and _row().google_sub == "g-1"      # no password grafted on

    def test_incomplete_registration_is_handled_separately(self, world):
        _signup(world.attacker, password=ATTACKER_PW, name="Mallory")
        before = _row()
        r = _signup(world.owner, password=OWNER_PW, name="Olivia")
        assert r.status_code == 409 and r.json()["code"] == "registration_pending"
        after = _row()
        assert after.password_hash == before.password_hash and after.name == "Mallory"   # not overwritten
        assert len([m for m in world.mail if m[0] == "verify_code"]) == 1                # no code sent by a duplicate

    def test_database_enforces_uniqueness(self, world):
        _signed_up_and_verified(world)
        from sqlalchemy.exc import IntegrityError
        from backend.database import SessionLocal, create_user
        db = SessionLocal()
        try:
            with pytest.raises(IntegrityError):
                create_user(db, email=" OWNER@example.com ", name="Dup", password_hash="x")
        finally:
            db.rollback(); db.close()

    def test_concurrent_signups_create_exactly_one_account(self, world):
        results = []
        barrier = threading.Barrier(6)

        def go(i):
            c = world.client(f"198.51.100.{60 + i}")
            barrier.wait()
            results.append(_signup(c, password=f"Racer-{i}-passw0rd").status_code)
        threads = [threading.Thread(target=go, args=(i,)) for i in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        from backend.database import SessionLocal
        from backend.models import User
        db = SessionLocal()
        try:
            assert db.query(User).filter(User.email == OWNER).count() == 1
        finally:
            db.close()
        assert results.count(200) == 1 and all(s in (200, 409, 500) for s in results)
        assert 500 not in results

    def test_duplicate_answers_are_rate_limited_per_ip(self, make_world):
        w = make_world(RATE_LIMIT_SIGNUP_DUPLICATE_MAX="3")
        _signed_up_and_verified(w)
        statuses = [_signup(w.attacker, password=ATTACKER_PW).status_code for _ in range(5)]
        assert statuses == [409, 409, 409, 429, 429]

    def test_duplicate_message_in_link_mode_too(self, make_world):
        w = make_world(AUTH_EMAIL_CODES="false")
        assert _signup(w.owner).status_code == 200
        r = _signup(w.attacker, password=ATTACKER_PW)
        assert r.status_code == 409 and r.json()["message"] == EXACT_DUPLICATE

    def test_no_automatic_linking_of_google_to_unverified_registration(self, world, monkeypatch):
        _signup(world.attacker, password=ATTACKER_PW)
        from backend.google_auth import GoogleIdentity
        monkeypatch.setattr(world.api, "verify_google_id_token",
                            lambda credential: GoogleIdentity(sub="g-owner", email=OWNER, email_verified=True, name="Real"))
        assert world.owner.post("/api/auth/google", headers=SAME, json={"credential": "x"}).status_code == 200
        row = _row()
        assert row.password_hash is None and row.email_verified is True        # registrant's password discarded
        assert _login(world.attacker, password=ATTACKER_PW).status_code == 401


# ===========================================================================
# 3. Password recovery by code
# ===========================================================================

def _request_reset(c, email=OWNER):
    return c.post("/api/auth/request-password-reset", headers=SAME, json={"email": email})


def _reset(c, code, password="Brand-New-Passw0rd", email=OWNER):
    return c.post("/api/auth/reset-password-with-code", headers=SAME,
                  json={"email": email, "code": code, "password": password, "confirm_password": password})


class TestRecovery:
    def test_generic_answer_for_existing_unknown_and_google(self, world, monkeypatch):
        _signed_up_and_verified(world)
        from backend.google_auth import GoogleIdentity
        monkeypatch.setattr(world.api, "verify_google_id_token",
                            lambda credential: GoogleIdentity(sub="g-2", email="g@example.com", email_verified=True, name="G"))
        world.client("198.51.100.70").post("/api/auth/google", headers=SAME, json={"credential": "x"})
        answers = [(_request_reset(world.client("198.51.100.71"), e).status_code,
                    _request_reset(world.client("198.51.100.72"), e).json()) for e in (OWNER, "nobody@example.com", "g@example.com")]
        bodies = [a[1] for a in answers]
        assert bodies[0] == bodies[1] == bodies[2] and bodies[0]["next"] == "code"
        assert {m[0] for m in world.mail if m[1] == "g@example.com"} == {"google_notice"}   # never a code
        assert not [m for m in world.mail if m[1] == "nobody@example.com"]

    def test_full_recovery_revokes_sessions(self, make_world, monkeypatch):
        w = make_world(SESSION_REVOCATION_ENABLED="true")
        c = _signed_up_and_verified(w)
        other_device = w.client("198.51.100.80")
        assert _login(other_device).status_code == 200
        assert c.get("/api/me").status_code == 200 and other_device.get("/api/me").status_code == 200
        _request_reset(w.client("198.51.100.81"))
        code = _last(w, "reset_code")["code"]
        r = w.client("198.51.100.81").post("/api/auth/verify-reset-code", headers=SAME, json={"email": OWNER, "code": code})
        assert r.status_code == 200
        r = _reset(w.client("198.51.100.81"), code)
        assert r.status_code == 200 and "zw_session" not in r.cookies
        assert c.get("/api/me").status_code == 401 and other_device.get("/api/me").status_code == 401
        assert _login(w.client("198.51.100.82")).status_code == 401                         # old password dead
        assert _login(w.client("198.51.100.83"), password="Brand-New-Passw0rd").status_code == 200
        from backend.database import SessionLocal
        from backend.models import UserSession
        db = SessionLocal()
        try:
            revoked = db.query(UserSession).filter(UserSession.revoked_reason == "password_reset").count()
            assert revoked >= 2
        finally:
            db.close()

    def test_sessions_die_without_server_side_revocation_too(self, world):
        c = _signed_up_and_verified(world)
        _request_reset(world.owner)
        _reset(world.client("198.51.100.84"), _last(world, "reset_code")["code"])
        assert c.get("/api/me").status_code == 401                       # pwv claim no longer matches

    def test_reset_code_is_single_use(self, world):
        _signed_up_and_verified(world)
        _request_reset(world.owner)
        code = _last(world, "reset_code")["code"]
        assert _reset(world.owner, code).status_code == 200
        r = _reset(world.owner, code, password="Another-Passw0rd")
        assert r.status_code == 400
        assert _login(world.client("198.51.100.85"), password="Brand-New-Passw0rd").status_code == 200

    def test_check_step_does_not_consume_or_spend_attempts(self, world):
        _signed_up_and_verified(world)
        _request_reset(world.owner)
        code = _last(world, "reset_code")["code"]
        for _ in range(6):
            assert world.owner.post("/api/auth/verify-reset-code", headers=SAME,
                                    json={"email": OWNER, "code": code}).status_code == 200
        assert _reset(world.owner, code).status_code == 200

    def test_reset_code_attempt_limit(self, world):
        _signed_up_and_verified(world)
        _request_reset(world.owner)
        code = _last(world, "reset_code")["code"]
        for _ in range(5):
            assert world.attacker.post("/api/auth/verify-reset-code", headers=SAME,
                                       json={"email": OWNER, "code": _wrong(code)}).status_code == 400
        r = _reset(world.owner, code)
        assert r.status_code == 400 and r.json()["code"] == "locked"

    def test_reset_code_expires(self, world, monkeypatch):
        _signed_up_and_verified(world)
        _request_reset(world.owner)
        code = _last(world, "reset_code")["code"]
        _shift_clock(monkeypatch, world, minutes=11)
        assert _reset(world.owner, code).json()["code"] == "expired"

    def test_unknown_address_gets_the_same_code_failure(self, world):
        r1 = world.owner.post("/api/auth/verify-reset-code", headers=SAME, json={"email": "nobody@example.com", "code": "123456"})
        _signed_up_and_verified(world)
        _request_reset(world.owner)
        code = _last(world, "reset_code")["code"]
        r2 = world.owner.post("/api/auth/verify-reset-code", headers=SAME, json={"email": OWNER, "code": _wrong(code)})
        assert (r1.status_code, r1.json()) == (r2.status_code, r2.json())

    def test_weak_password_is_refused_and_code_kept(self, world):
        _signed_up_and_verified(world)
        _request_reset(world.owner)
        code = _last(world, "reset_code")["code"]
        r = _reset(world.owner, code, password="short")
        assert r.status_code == 422
        assert _reset(world.owner, code).status_code == 200

    def test_recovery_claims_an_unverified_registration(self, world):
        """Pre-registration: the attacker registers the owner's address; the
        owner never learns the attacker's password, uses Forgot password,
        and ends up with a verified account under their own password while
        the attacker's password and data are gone."""
        _signup(world.attacker, password=ATTACKER_PW, name="Mallory")
        _request_reset(world.owner)
        code = _last(world, "reset_code")["code"]
        assert _reset(world.owner, code, password=OWNER_PW).status_code == 200
        row = _row()
        assert row.email_verified is True and row.phone is None and row.interests is None
        assert _login(world.attacker, password=ATTACKER_PW).status_code == 401
        assert _login(world.owner, password=OWNER_PW).status_code == 200
        assert all(c.consumed_at or c.superseded_at for c in _codes())      # the registrant's code is dead too

    def test_concurrent_correct_submissions_have_one_winner(self, world):
        _signed_up_and_verified(world)
        _request_reset(world.owner)
        code = _last(world, "reset_code")["code"]
        results, barrier = [], threading.Barrier(5)

        def go(i):
            c = world.client(f"198.51.100.{90 + i}")
            barrier.wait()
            results.append(_reset(c, code, password=f"Winner-{i}-passw0rd").status_code)
        threads = [threading.Thread(target=go, args=(i,)) for i in range(5)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert results.count(200) == 1, results


# ===========================================================================
# 4. Takeover regression with codes on
# ===========================================================================

class TestTakeoverRegression:
    def test_registrant_without_the_code_never_gets_in(self, world):
        _signup(world.attacker, password=ATTACKER_PW)
        for guess in ("000000", "123456", "999999"):
            assert _verify(world.attacker, guess, password=ATTACKER_PW).status_code == 400
        assert _login(world.attacker, password=ATTACKER_PW).status_code == 403
        assert world.attacker.get("/api/me").status_code == 401
        assert _row().email_verified is False

    def test_owner_with_the_code_but_not_the_password_cannot_activate_it(self, world):
        _signup(world.attacker, password=ATTACKER_PW)
        code = _last(world, "verify_code")["code"]
        r = _verify(world.owner, code, password=OWNER_PW)             # owner doesn't know the attacker's password
        assert r.status_code == 400 and _row().email_verified is False
        assert _verify(world.owner, code, password=OWNER_PW).status_code == 400

    def test_verification_cannot_activate_the_registrants_password_via_any_link(self, make_world):
        """A link issued before the switch keeps working only through the
        Phase 3 confirmation flow (open link + correct password, same browser)."""
        w = make_world(AUTH_EMAIL_CODES="false")
        _signup(w.attacker, password=ATTACKER_PW)
        link = _last(w, "verify_link")["verify_url"]
        token = link.split("token=")[1]
        w2 = make_world(AUTH_EMAIL_CODES="true")                      # same database file, codes switched on
        r = w2.owner.get(f"/api/auth/verify-email?token={token}", follow_redirects=False)
        assert r.status_code == 302
        assert _row().email_verified is False
        assert _login(w2.owner, password=OWNER_PW).status_code == 401  # the owner can't log in with a guess
        assert _login(w2.attacker, password=ATTACKER_PW).status_code == 403

    def test_link_issued_before_the_switch_still_verifies_its_owner(self, make_world):
        w = make_world(AUTH_EMAIL_CODES="false")
        _signup(w.owner)
        token = _last(w, "verify_link")["verify_url"].split("token=")[1]
        w2 = make_world(AUTH_EMAIL_CODES="true")
        assert w2.owner.get(f"/api/auth/verify-email?token={token}", follow_redirects=False).status_code == 302
        assert _login(w2.owner).status_code == 200 and _row().email_verified is True

    def test_existing_verified_customers_are_untouched(self, make_world):
        w = make_world(AUTH_EMAIL_CODES="false")
        from backend.database import SessionLocal, create_user
        from backend.auth import hash_password
        db = SessionLocal()
        create_user(db, email=OWNER, name="Existing", password_hash=hash_password(OWNER_PW), email_verified=True)
        db.close()
        w2 = make_world(AUTH_EMAIL_CODES="true")
        assert _login(w2.owner).status_code == 200
        assert _row().email_verified is True

    def test_verified_account_keeps_password_when_google_links(self, world, monkeypatch):
        _signed_up_and_verified(world)
        from backend.google_auth import GoogleIdentity
        monkeypatch.setattr(world.api, "verify_google_id_token",
                            lambda credential: GoogleIdentity(sub="g-3", email=OWNER, email_verified=True, name="G"))
        assert world.client("198.51.100.95").post("/api/auth/google", headers=SAME, json={"credential": "x"}).status_code == 200
        assert _login(world.client("198.51.100.96")).status_code == 200


# ===========================================================================
# 5. Switch, schema guard and fail-closed behaviour
# ===========================================================================

class TestSwitchAndSchema:
    def test_code_endpoints_do_not_exist_while_switched_off(self, make_world):
        w = make_world(AUTH_EMAIL_CODES="false")
        for path in ("/api/auth/resend-verification-code", "/api/auth/verify-email-code",
                     "/api/auth/verify-reset-code", "/api/auth/reset-password-with-code"):
            assert w.owner.post(path, headers=SAME, json={}).status_code == 404
        assert w.owner.get("/api/auth/config").json()["emailCodes"] is False
        assert _signup(w.owner).json().get("verification_method") is None   # Phase 3 link flow

    def test_auto_mode_creates_auth_codes_only_when_switched_on(self, make_world):
        from sqlalchemy import inspect
        w = make_world(AUTH_EMAIL_CODES="false")
        from backend.database import engine
        assert "auth_codes" not in inspect(engine).get_table_names()
        w = make_world(AUTH_EMAIL_CODES="true")
        from backend.database import engine as engine2
        assert "auth_codes" in inspect(engine2).get_table_names()

    def test_verify_mode_never_runs_ddl(self, make_world, tmp_path):
        w = make_world(SCHEMA_MANAGEMENT="verify", DATABASE_URL=f"sqlite:///{tmp_path / 'empty.db'}")
        from sqlalchemy import inspect
        from backend.database import engine, schema_report
        assert inspect(engine).get_table_names() == []                # nothing was created
        rep = schema_report()
        assert rep["mode"] == "verify" and "users" in rep["missing"] and "auth_codes" in rep["missing"]

    def test_postgres_defaults_to_verify(self):
        src = (Path(__file__).resolve().parent.parent / "backend" / "database.py").read_text(encoding="utf-8")
        assert 'return "auto" if engine.dialect.name == "sqlite" else "verify"' in src

    def test_missing_auth_codes_table_fails_closed(self, make_world, tmp_path):
        w = make_world(AUTH_EMAIL_CODES="false")                       # schema without auth_codes
        w2 = make_world(AUTH_EMAIL_CODES="true", SCHEMA_MANAGEMENT="verify")
        r = _signup(w2.owner)
        assert r.status_code == 503
        assert _row() is None                                          # no account half-created
        assert _request_reset(w2.owner).status_code == 503

    def test_migration_sql_matches_the_model(self):
        root = Path(__file__).resolve().parent.parent
        sql = (root / "migrations" / "2026-12-auth-codes.sql").read_text(encoding="utf-8")
        for col in ("user_id", "purpose", "code_hmac", "created_at", "expires_at", "attempts", "consumed_at",
                    "superseded_at"):
            assert col in sql
        assert "ux_auth_codes_one_live" in sql and "WHERE consumed_at IS NULL AND superseded_at IS NULL" in sql
        assert "REFERENCES users (id) ON DELETE CASCADE" in sql
        assert "DROP TABLE" not in sql.split("-- ROLLBACK")[0]           # additive only above the rollback notes


# ===========================================================================
# 6. Email transport and templates
# ===========================================================================

class TestEmail:
    def test_capture_backend_writes_eml_with_code(self, make_world, tmp_path, monkeypatch):
        w = make_world(EMAIL_BACKEND="capture", EMAIL_CAPTURE_DIR=str(tmp_path / "mail"))
        import backend.email_sender as es
        monkeypatch.setattr(w.api, "send_verification_code_email", es.send_verification_code_email)
        _signup(w.owner, name="Olivia <b>Owner</b>")
        files = list((tmp_path / "mail").glob("*.eml"))
        assert len(files) == 1
        raw = files[0].read_text(encoding="utf-8", errors="replace")
        assert "Your Zoey Wallet verification code" in raw
        import email
        msg = email.message_from_string(raw)
        html_part = [p for p in msg.walk() if p.get_content_type() == "text/html"][0].get_payload(decode=True).decode()
        text_part = [p for p in msg.walk() if p.get_content_type() == "text/plain"][0].get_payload(decode=True).decode()
        code = re.search(r"\b([0-9]{6})\b", text_part).group(1)
        assert code in html_part and "&lt;b&gt;" in html_part and "<b>Owner" not in html_part
        assert _verify(w.owner, code).status_code == 200

    def test_capture_backend_is_refused_in_production(self, monkeypatch):
        monkeypatch.setenv("EMAIL_BACKEND", "capture")
        monkeypatch.setenv("VERCEL_ENV", "production")
        import backend.email_sender as es
        assert es.email_backend() == "smtp"

    @pytest.mark.parametrize("port,env,expected", [(587, "", "starttls"), (465, "", "ssl"), (2525, "ssl", "ssl"),
                                                   (465, "starttls", "starttls")])
    def test_security_mode(self, monkeypatch, port, env, expected):
        import backend.email_sender as es
        monkeypatch.setattr(es, "SMTP_PORT", port)
        monkeypatch.setenv("SMTP_SECURITY", env)
        assert es.smtp_security() == expected

    # SMTP transport behaviour (certificate verification, implicit TLS on 465, sanitized failure logs, every
    # stage) is tested against a real local SMTP server in tests/test_smtp_transport.py, which replaced the
    # earlier mocked tests here when the transport was unified for diagnosis and delivery.

    def test_recipient_allowlist_for_staging(self, monkeypatch, tmp_path):
        import backend.email_sender as es
        monkeypatch.setenv("EMAIL_BACKEND", "capture")
        monkeypatch.setenv("EMAIL_CAPTURE_DIR", str(tmp_path))
        monkeypatch.setenv("EMAIL_ALLOWED_RECIPIENTS", "tester@example.com, other@example.com")
        assert es.send_verification_code_email(to_email="stranger@example.com", name="S", code="123456", minutes=10) is False
        assert list(tmp_path.glob("*.eml")) == []
        assert es.send_verification_code_email(to_email="Tester@Example.com", name="T", code="123456", minutes=10) is True
        assert len(list(tmp_path.glob("*.eml"))) == 1

    def test_messages_carry_date_and_message_id(self, monkeypatch, tmp_path):
        import backend.email_sender as es
        monkeypatch.setenv("EMAIL_BACKEND", "capture")
        monkeypatch.setenv("EMAIL_CAPTURE_DIR", str(tmp_path))
        monkeypatch.setattr(es, "SMTP_FROM", "Zoey Wallet <support@zoeywallet.co>")
        assert es.send_google_account_notice_email(to_email="g@example.com", name="G", login_url="https://x.test/login")
        raw = next(tmp_path.glob("*.eml")).read_text(encoding="utf-8")
        assert "Date:" in raw and re.search(r"Message-ID: <[^>]+@zoeywallet\.co>", raw)
        assert re.search(r"\b[0-9]{6}\b", raw.split("\n\n", 1)[1]) is None      # the notice holds no code


# ===========================================================================
# 7. Frontend wiring (static; the interactive preview covers behaviour)
# ===========================================================================

class TestFrontendWiring:
    ROOT = Path(__file__).resolve().parent.parent

    def _t(self, name):
        return (self.ROOT / name).read_text(encoding="utf-8")

    def test_signup_page_has_the_code_step(self):
        t = self._t("signup.html")
        for needle in ('id="suVerifyState"', 'autocomplete="one-time-code"', "/api/auth/verify-email-code",
                       "/api/auth/resend-verification-code", "registration_pending", "account_exists",
                       "showErrorWithLinks"):
            assert needle in t, needle
        assert "localStorage" not in t
        assert "sessionStorage.setItem" not in t                     # signup only reads the address login.html left

    def test_login_routes_unverified_to_code_step_without_url_data(self):
        t = self._t("login.html")
        assert "verification_required" in t and "'/signup#verify'" in t
        assert "sessionStorage.setItem('zwVerifyEmail'" in t
        assert "passwordInput.value" not in t.split("verification_required")[1].split("window.location.href")[0]

    def test_forgot_password_has_code_and_password_steps(self):
        t = self._t("forgot-password.html")
        for needle in ("/api/auth/verify-reset-code", "/api/auth/reset-password-with-code", 'id="fprCodeState"',
                       'id="fprPasswordState"', 'autocomplete="new-password"'):
            assert needle in t, needle
        assert "localStorage" not in t and "sessionStorage" not in t
