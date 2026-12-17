"""
Pure tests for server-side session revocation policy (backend/session_store.py)
plus the `sid` claim in backend/auth.py. No FastAPI or database needed:

    pytest tests/test_session_store.py      or      python tests/test_session_store.py
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production-0123456789abcdef")

from backend import auth  # noqa: E402
from backend.session_store import (  # noqa: E402
    InMemorySessionStore, check_session, hash_session_id, new_session_id, revocation_enabled,
)

NOW = datetime(2026, 10, 10, 12, 0, tzinfo=timezone.utc)
TTL = timedelta(days=7)


def _claims(store, user_id=7, now=NOW):
    sid = store.create(user_id, TTL, now=now)
    return {"sub": str(user_id), "sid": sid}, sid


def test_flag_defaults_off_and_reads_env_at_call_time():
    old = os.environ.pop("SESSION_REVOCATION_ENABLED", None)
    try:
        assert revocation_enabled() is False
        os.environ["SESSION_REVOCATION_ENABLED"] = "true"
        assert revocation_enabled() is True
        os.environ["SESSION_REVOCATION_ENABLED"] = "TRUE "
        assert revocation_enabled() is True
        os.environ["SESSION_REVOCATION_ENABLED"] = "1"
        assert revocation_enabled() is False   # only the literal "true" enables it
    finally:
        os.environ.pop("SESSION_REVOCATION_ENABLED", None)
        if old is not None:
            os.environ["SESSION_REVOCATION_ENABLED"] = old


def test_disabled_mode_keeps_todays_stateless_behaviour():
    assert check_session({"sub": "7"}, lambda h: None, enabled=False) == (True, "revocation_disabled")
    assert check_session(None, lambda h: None, enabled=False)[0] is False


def test_live_session_is_accepted():
    store = InMemorySessionStore()
    claims, _ = _claims(store)
    assert check_session(claims, store.get, now=NOW + timedelta(hours=1), enabled=True) == (True, "ok")


def test_copied_token_stops_working_after_logout():
    """The core property: revocation is server-side, so every copy of the
    token dies -- not just the browser cookie that was deleted."""
    store = InMemorySessionStore()
    claims, sid = _claims(store)
    stolen_copy = dict(claims)
    assert store.revoke(hash_session_id(sid), "logout", now=NOW) is True
    assert check_session(stolen_copy, store.get, now=NOW, enabled=True) == (False, "revoked")
    assert store.revoke(hash_session_id(sid), "logout") is False   # idempotent


def test_logout_on_one_device_leaves_other_devices_signed_in():
    store = InMemorySessionStore()
    laptop, laptop_sid = _claims(store)
    phone, _ = _claims(store)
    store.revoke(hash_session_id(laptop_sid), "logout", now=NOW)
    assert check_session(laptop, store.get, now=NOW, enabled=True)[0] is False
    assert check_session(phone, store.get, now=NOW, enabled=True)[0] is True


def test_password_reset_revokes_every_session_of_that_user_only():
    store = InMemorySessionStore()
    a1, _ = _claims(store, user_id=7)
    a2, _ = _claims(store, user_id=7)
    other, _ = _claims(store, user_id=8)
    assert store.revoke_all_for_user(7, "password_reset", now=NOW) == 2
    assert not check_session(a1, store.get, now=NOW, enabled=True)[0]
    assert not check_session(a2, store.get, now=NOW, enabled=True)[0]
    assert check_session(other, store.get, now=NOW, enabled=True)[0]


def test_expired_unknown_mismatched_and_legacy_tokens_are_rejected():
    store = InMemorySessionStore()
    claims, _ = _claims(store)
    assert check_session(claims, store.get, now=NOW + TTL + timedelta(seconds=1), enabled=True) == (False, "expired")
    assert check_session({"sub": "7", "sid": new_session_id()}, store.get, now=NOW, enabled=True) == (False, "unknown_session")
    assert check_session({"sub": "999", "sid": claims["sid"]}, store.get, now=NOW, enabled=True) == (False, "user_mismatch")
    assert check_session({"sub": "7"}, store.get, now=NOW, enabled=True) == (False, "no_session_id")
    assert check_session({"sub": "7", "sid": 123}, store.get, now=NOW, enabled=True) == (False, "no_session_id")


def test_only_a_hash_of_the_session_id_is_stored():
    store = InMemorySessionStore()
    _, sid = _claims(store)
    assert sid not in store.records and hash_session_id(sid) in store.records
    assert len(hash_session_id(sid)) == 64 and hash_session_id(sid) != sid
    assert len({new_session_id() for _ in range(1000)}) == 1000


def test_naive_datetimes_from_sqlite_are_treated_as_utc():
    store = InMemorySessionStore()
    claims, sid = _claims(store)
    store.records[hash_session_id(sid)].expires_at = (NOW + timedelta(hours=1)).replace(tzinfo=None)
    assert check_session(claims, store.get, now=NOW, enabled=True)[0] is True


def test_purge_removes_only_long_dead_records():
    store = InMemorySessionStore()
    _claims(store, now=NOW - timedelta(days=60))                       # expired 53 days ago
    _, revoked_sid = _claims(store, now=NOW - timedelta(days=2))
    store.revoke(hash_session_id(revoked_sid), "logout", now=NOW - timedelta(days=1))  # recently revoked: kept
    _claims(store, now=NOW)                                               # live: kept
    assert store.purge(now=NOW) == 1 and len(store.records) == 2


def test_token_carries_sid_only_when_given():
    with_sid = auth.decode_access_token(auth.create_access_token(user_id=7, email="a@example.com", name="A", session_id="abc"))
    without = auth.decode_access_token(auth.create_access_token(user_id=7, email="a@example.com", name="A"))
    assert with_sid["sid"] == "abc" and "sid" not in without


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn(); print(f"PASS  {name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1; print(f"FAIL  {name}: {exc!r}")
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
