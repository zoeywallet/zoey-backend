"""
Authentication rate limiting (Phase 3D).

WHY. The previous limiter kept its counters in one process's memory. On
Vercel every function instance has its own memory, and instances come and go,
so the real limit was "RATE_LIMIT_MAX per instance" -- an attacker spreading
requests across instances got far more attempts. It was also keyed on the
first X-Forwarded-For value, which the client controls
(see backend/request_security.client_ip for the fix).

WHAT. Two kinds of limit, applied by api/index.py:
  * per client IP, per endpoint ("scope"): every attempt counts.
      RATE_LIMIT_MAX (default 5) per RATE_LIMIT_WINDOW_MIN (default 10)
      -- the same numbers and environment variables as before.
  * per account identifier (the normalized email):
      - login, per account AND IP: RATE_LIMIT_ACCOUNT_MAX (default 5) per
        RATE_LIMIT_ACCOUNT_WINDOW_MIN (default 15). Someone guessing from one
        address is stopped there -- without locking the real owner out from
        their own devices.
      - login, per account across ALL IPs: RATE_LIMIT_ACCOUNT_GLOBAL_MAX
        (default 20) per the same window, so a distributed attack on one
        account is still capped. A browser that has signed in to that account
        successfully before (signed "known device" cookie, see
        known_device_token below) is exempt from this cross-IP cap only, so an
        attacker cannot lock the owner out by spraying wrong passwords.
      Every attempt is counted atomically BEFORE the password is checked and
      the decision uses the count that came back, so parallel requests cannot
      all slip past the check. A successful sign-in clears the account+IP
      counter; the cross-IP counter ages out on its own (a password reset
      clears it).
      - password-reset and verification e-mails: every request,
        RATE_LIMIT_EMAIL_MAX (default 3) per RATE_LIMIT_EMAIL_WINDOW_MIN
        (default 60), so nobody can flood someone's inbox.
    Account limits apply identically whether or not the email has an account,
    and the refusal is the same generic 429 used everywhere, so they reveal
    nothing about which emails are registered.

HOW. Sliding-window approximation over fixed windows: the current window's
count plus the previous window's count weighted by how much of it still
overlaps the sliding window. That avoids the burst a plain fixed window
allows at its boundary, with one small row per key per window.

STORE. RATE_LIMIT_STORE=database keeps the counters in the auth_rate_limits
table (backend/models.AuthRateLimit), shared by every instance, updated with
a single atomic INSERT ... ON CONFLICT DO UPDATE ... RETURNING on both SQLite
and Postgres. Keys are HMAC-SHA256 of "scope|kind|value" with SECRET_KEY, so
the table holds no raw IPs or emails. Rows carry an expiry and are purged
opportunistically.

The default stays RATE_LIMIT_STORE=memory (the previous behaviour, same
algorithm) until the table exists in production: creating it is a migration
that needs approval (migrations/2026-10-phase3d-auth-rate-limits.sql). If the
database store ever fails (e.g. table missing), the error is logged and that
check falls back to the in-memory store for the instance -- the request is
neither crashed nor waved through without any limit.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import random
import re
import threading
import time
from dataclasses import dataclass
from typing import Optional

from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.database import rate_limit_store
from backend.models import AuthRateLimit

logger = logging.getLogger("zoey.ratelimit")


@dataclass(frozen=True)
class Limit:
    max_hits: int
    window_seconds: int


def _env_number(name: str, default: float) -> float:
    raw = os.environ.get(name)
    try:
        value = float(raw) if raw is not None and raw.strip() else default
    except ValueError:
        value = default
    return value if value > 0 else default


def ip_limit() -> Limit:
    return Limit(int(_env_number("RATE_LIMIT_MAX", 5)), int(_env_number("RATE_LIMIT_WINDOW_MIN", 10) * 60))


def account_failure_limit() -> Limit:
    return Limit(int(_env_number("RATE_LIMIT_ACCOUNT_MAX", 5)), int(_env_number("RATE_LIMIT_ACCOUNT_WINDOW_MIN", 15) * 60))


def account_global_limit() -> Limit:
    return Limit(int(_env_number("RATE_LIMIT_ACCOUNT_GLOBAL_MAX", 20)), int(_env_number("RATE_LIMIT_ACCOUNT_WINDOW_MIN", 15) * 60))


def email_send_limit() -> Limit:
    return Limit(int(_env_number("RATE_LIMIT_EMAIL_MAX", 3)), int(_env_number("RATE_LIMIT_EMAIL_WINDOW_MIN", 60) * 60))


def normalize_account(value: Optional[str]) -> str:
    return (value or "").strip().lower()


def key_for(scope: str, kind: str, value: str) -> str:
    secret = os.environ.get("SECRET_KEY", "").encode("utf-8")
    msg = f"{scope}|{kind}|{value}".encode("utf-8")
    if secret:
        return hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return hashlib.sha256(msg).hexdigest()


# ---------------------------------------------------------------------------
# Known-device cookie (exempts the owner's browsers from the cross-IP cap)
# ---------------------------------------------------------------------------

KNOWN_DEVICE_COOKIE = "zw_device"
KNOWN_DEVICE_DAYS = 180


_SIG = re.compile(r"[0-9a-f]{32}")


def _device_sig(issued: int, account: str, password_version: str) -> str:
    secret = os.environ.get("SECRET_KEY", "")
    if not secret:
        return ""
    msg = f"zw-device-2|{issued}|{account}|{password_version}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:32]


def known_device_token(account: str, password_version: str, *, now: Optional[float] = None) -> str:
    """Value for the HttpOnly zw_device cookie set after a successful
    password sign-in: "<issued>.<HMAC(SECRET_KEY, issued|account|pwv)>".
    It proves only that this browser signed in to `account` with its CURRENT
    password; it is not a session and grants no access. Bound to the
    password version (backend/auth.password_fingerprint), so a password reset
    invalidates every device cookie, including any that were copied."""
    issued = int(time.time() if now is None else now)
    return f"{issued}.{_device_sig(issued, account, password_version)}"


def is_known_device(token: Optional[str], account: str, password_version: Optional[str], *, now: Optional[float] = None) -> bool:
    if not password_version:
        return False
    try:
        issued_s, sig = (token or "").split(".", 1)
        issued = int(issued_s)
    except ValueError:
        return False
    if not _SIG.fullmatch(sig):                 # client-supplied: reject anything but 32 hex chars
        return False
    now = time.time() if now is None else now
    expected = _device_sig(issued, account, password_version)
    return bool(expected) and 0 <= now - issued <= KNOWN_DEVICE_DAYS * 86400 and hmac.compare_digest(sig, expected)


def _effective(current: int, previous: int, now: float, window_start: int, window: int) -> float:
    overlap = max(0.0, 1.0 - (now - window_start) / window)
    return current + previous * overlap


# ---------------------------------------------------------------------------
# In-memory store (default, and fallback)
# ---------------------------------------------------------------------------

class _MemoryStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[tuple[str, int], tuple[int, int]] = {}   # (key, window_start) -> (hits, expires_at)

    def _purge(self, now: float) -> None:
        if len(self._rows) > 10000 or random.random() < 0.01:
            for k in [k for k, (_, exp) in self._rows.items() if exp < now]:
                del self._rows[k]

    def hit(self, key: str, ws: int, window: int, now: float) -> tuple[int, int]:
        with self._lock:
            hits, _ = self._rows.get((key, ws), (0, 0))
            self._rows[(key, ws)] = (hits + 1, ws + 2 * window)
            prev = self._rows.get((key, ws - window), (0, 0))[0]
            self._purge(now)
            return hits + 1, prev

    def peek(self, key: str, ws: int, window: int) -> tuple[int, int]:
        with self._lock:
            return self._rows.get((key, ws), (0, 0))[0], self._rows.get((key, ws - window), (0, 0))[0]

    def clear(self, key: str) -> None:
        with self._lock:
            for k in [k for k in self._rows if k[0] == key]:
                del self._rows[k]


_memory = _MemoryStore()


# ---------------------------------------------------------------------------
# Database store
# ---------------------------------------------------------------------------

_T = AuthRateLimit.__table__


def _insert_for(db: Session):
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:
        raise SQLAlchemyError(f"rate limiting: unsupported database dialect {dialect!r}")
    return insert


def _db_hit(db: Session, key: str, ws: int, window: int, now: float) -> tuple[int, int]:
    insert = _insert_for(db)
    stmt = (insert(_T).values(key_hash=key, window_start=ws, hits=1, expires_at=ws + 2 * window)
            .on_conflict_do_update(index_elements=[_T.c.key_hash, _T.c.window_start], set_={"hits": _T.c.hits + 1})
            .returning(_T.c.hits))
    current = int(db.execute(stmt).scalar_one())
    previous = db.execute(select(_T.c.hits).where(_T.c.key_hash == key, _T.c.window_start == ws - window)).scalar()
    if random.random() < 0.01:
        db.execute(delete(_T).where(_T.c.expires_at < int(now)))
    db.commit()
    return current, int(previous or 0)


def _db_peek(db: Session, key: str, ws: int, window: int) -> tuple[int, int]:
    rows = dict(db.execute(select(_T.c.window_start, _T.c.hits)
                           .where(_T.c.key_hash == key, _T.c.window_start.in_([ws, ws - window]))).all())
    db.commit()
    return int(rows.get(ws, 0)), int(rows.get(ws - window, 0))


def _db_clear(db: Session, key: str) -> None:
    db.execute(delete(_T).where(_T.c.key_hash == key))
    db.commit()


def _use_db(db: Optional[Session]) -> bool:
    return db is not None and rate_limit_store() == "database"


def _db_failed(db: Session, action: str, exc: Exception) -> None:
    try:
        db.rollback()
    except Exception:   # noqa: BLE001
        pass
    logger.error("rate limit %s: database store unavailable, using this instance's memory instead: %s",
                 action, exc.__class__.__name__)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def hit(db: Optional[Session], scope: str, kind: str, value: str, limit: Limit, *, now: Optional[float] = None) -> bool:
    """Record one attempt. Returns True when this attempt is over the limit
    (the caller answers 429)."""
    now = time.time() if now is None else now
    window = max(1, limit.window_seconds)
    ws = int(now) - int(now) % window
    key = key_for(scope, kind, value)
    if _use_db(db):
        try:
            current, previous = _db_hit(db, key, ws, window, now)
            return _effective(current, previous, now, ws, window) > limit.max_hits
        except SQLAlchemyError as exc:
            _db_failed(db, "hit", exc)
    current, previous = _memory.hit(key, ws, window, now)
    return _effective(current, previous, now, ws, window) > limit.max_hits


def is_limited(db: Optional[Session], scope: str, kind: str, value: str, limit: Limit, *, now: Optional[float] = None) -> bool:
    """Read-only: True when the NEXT attempt would be over the limit."""
    now = time.time() if now is None else now
    window = max(1, limit.window_seconds)
    ws = int(now) - int(now) % window
    key = key_for(scope, kind, value)
    if _use_db(db):
        try:
            current, previous = _db_peek(db, key, ws, window)
            return _effective(current, previous, now, ws, window) >= limit.max_hits
        except SQLAlchemyError as exc:
            _db_failed(db, "check", exc)
    current, previous = _memory.peek(key, ws, window)
    return _effective(current, previous, now, ws, window) >= limit.max_hits


def clear(db: Optional[Session], scope: str, kind: str, value: str) -> None:
    key = key_for(scope, kind, value)
    if _use_db(db):
        try:
            _db_clear(db, key)
            return
        except SQLAlchemyError as exc:
            _db_failed(db, "clear", exc)
    _memory.clear(key)


def reset_memory_store() -> None:
    """Tests only."""
    global _memory
    _memory = _MemoryStore()
