"""
Pure tests for the Phase 3 identity helpers and the existing JWT session
functions -- no FastAPI, no database. Runs under pytest, and also directly
(`python tests/test_profile_and_session.py`) for environments without pytest.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")

from backend import auth  # noqa: E402
from backend.profile import build_me_payload, initials, split_name  # noqa: E402


# ---------------------------------------------------------------------------
# Name -> greeting / initials
# ---------------------------------------------------------------------------

def test_split_name_common_cases():
    assert split_name("Abiodun Oladipo") == ("Abiodun", "Oladipo")
    assert split_name("  Abiodun   Oladipo  ") == ("Abiodun", "Oladipo")
    assert split_name("Mary-Jane van der Berg") == ("Mary-Jane", "van der Berg")
    assert split_name("Prince") == ("Prince", "")
    assert split_name("Zoë Ådahl") == ("Zoë", "Ådahl")
    assert split_name("O'Neil Smith") == ("O'Neil", "Smith")


def test_split_name_unusable_input_gives_empty_first_name():
    for bad in (None, "", "   ", "123", "### 42", "😀"):
        assert split_name(bad) == ("", ""), bad


def test_initials():
    assert initials("Abiodun Oladipo") == "AO"
    assert initials("abiodun oladipo") == "AO"
    assert initials("Mary-Jane van der Berg") == "MB"
    assert initials("Prince") == "P"
    assert initials("Zoë Ådahl") == "ZÅ"
    assert initials("Dr. Ada Lovelace") == "DL"
    assert initials(None) == ""
    assert initials("  ") == ""


def _user(**kw):
    base = dict(id=7, name="Abiodun Oladipo", email="abiodun@example.com", auth_provider="email",
                email_verified=True, password_hash="scrypt:...", google_sub=None, phone="+2348000000000",
                interests="stocks", created_at=datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc),
                email_verify_token_hash="x", password_reset_token_hash="y")
    base.update(kw)
    return SimpleNamespace(**base)


def test_me_payload_shape_and_exclusions():
    exp = datetime(2026, 10, 17, 14, 0, tzinfo=timezone.utc)
    p = build_me_payload(_user(), {"sub": "7", "exp": int(exp.timestamp())})
    assert p["first_name"] == "Abiodun" and p["last_name"] == "Oladipo" and p["initials"] == "AO"
    assert p["name"] == "Abiodun Oladipo"
    assert p["email"] == "abiodun@example.com"
    assert p["auth_provider"] == "email" and p["has_password"] is True and p["email_verified"] is True
    assert p["member_since"] == "2026-09-01T12:00:00Z"
    assert p["session_expires_at"] == "2026-10-17T14:00:00Z"
    for secret in ("id", "password_hash", "google_sub", "phone", "interests",
                   "email_verify_token_hash", "password_reset_token_hash"):
        assert secret not in p, secret


def test_me_payload_google_account_and_missing_name():
    p = build_me_payload(_user(name="", auth_provider="google", password_hash=None), {"exp": None})
    assert p["first_name"] == "" and p["initials"] == ""
    assert p["auth_provider"] == "google" and p["has_password"] is False
    assert p["session_expires_at"] is None


# ---------------------------------------------------------------------------
# Session tokens (backend/auth.py, unchanged by Phase 3)
# ---------------------------------------------------------------------------

def test_token_round_trip():
    tok = auth.create_access_token(user_id=7, email="a@example.com", name="Abiodun Oladipo")
    claims = auth.decode_access_token(tok)
    assert claims["sub"] == "7" and claims["name"] == "Abiodun Oladipo"
    assert claims["exp"] > datetime.now(timezone.utc).timestamp()


def test_expired_token_is_rejected():
    original = auth.SESSION_TTL_HOURS
    try:
        auth.SESSION_TTL_HOURS = -1.0   # issue a token that expired an hour ago
        tok = auth.create_access_token(user_id=7, email="a@example.com", name="A")
    finally:
        auth.SESSION_TTL_HOURS = original
    assert auth.decode_access_token(tok) is None


def test_tampered_or_foreign_token_is_rejected():
    tok = auth.create_access_token(user_id=7, email="a@example.com", name="A")
    head, body, sig = tok.split(".")
    assert auth.decode_access_token(f"{head}.{body}.{sig[:-2]}xx") is None
    import jwt
    forged = jwt.encode({"sub": "1", "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, "another-key", algorithm="HS256")
    assert auth.decode_access_token(forged) is None
    assert auth.decode_access_token("") is None and auth.decode_access_token(None) is None


def test_missing_secret_key_refuses_to_sign():
    original = auth.SECRET_KEY
    try:
        auth.SECRET_KEY = ""
        raised = False
        try:
            auth.create_access_token(user_id=1, email="a@example.com", name="A")
        except RuntimeError:
            raised = True
        assert raised
    finally:
        auth.SECRET_KEY = original


if __name__ == "__main__":   # plain-python runner for environments without pytest
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn(); print(f"PASS  {name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1; print(f"FAIL  {name}: {exc!r}")
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
