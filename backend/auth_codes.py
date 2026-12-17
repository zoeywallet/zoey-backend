"""
One-time 6-digit email codes (auth release, Option B).

Two purposes, never interchangeable:
  * "verify_email"   -- proves a manual signup controls its email address.
  * "reset_password" -- proves control of the address before a password reset.

Rules (each enforced here or by the auth_codes table itself):
  * Codes come from the OS CSPRNG (secrets.randbelow) and are never stored:
    only HMAC-SHA256(key, "purpose|user_id|email|code"), key derived from
    SECRET_KEY. Binding the purpose, the account and the address means a code
    can't be used for anything other than what it was mailed for.
  * Valid for CODE_TTL_MINUTES (default 10), single use.
  * At most one live code per (user, purpose): issuing a new one supersedes
    the previous one first (and a partial unique index backs this up against
    concurrent requests).
  * A new code can't be issued for the same (user, purpose) within
    CODE_RESEND_COOLDOWN_SECONDS (default 60).
  * At most CODE_MAX_ATTEMPTS (default 5) wrong guesses per code. An attempt
    is RESERVED atomically in the database (UPDATE ... WHERE attempts < max)
    BEFORE the guess is compared, so parallel requests can't get more than
    the allowed number of comparisons.
  * Account-level and IP-level limits on guesses across ALL codes live in
    api/index.py (backend/rate_limit.py counters), so requesting new codes
    never resets an attacker's budget.

The comparison is constant-time (hmac.compare_digest).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.models import AuthCode, User

VERIFY_EMAIL = "verify_email"
RESET_PASSWORD = "reset_password"
PURPOSES = (VERIFY_EMAIL, RESET_PASSWORD)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    try:
        value = int(raw) if raw is not None and raw.strip() else default
    except ValueError:
        value = default
    return value if value > 0 else default


def code_ttl() -> timedelta:
    return timedelta(minutes=_env_int("CODE_TTL_MINUTES", 10))


def resend_cooldown_seconds() -> int:
    return _env_int("CODE_RESEND_COOLDOWN_SECONDS", 60)


def max_attempts() -> int:
    return _env_int("CODE_MAX_ATTEMPTS", 5)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is not None and dt.tzinfo is None:          # SQLite returns naive datetimes
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _key() -> bytes:
    secret = os.environ.get("SECRET_KEY", "")
    if not secret:
        # Fail closed: an unkeyed hash of a 6-digit code is brute-forced instantly.
        raise RuntimeError("SECRET_KEY is not set; refusing to issue or check one-time codes.")
    return hmac.new(secret.encode("utf-8"), b"zw-auth-code-v1", hashlib.sha256).digest()


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def code_hmac(purpose: str, user_id: int, email: str, code: str) -> str:
    if purpose not in PURPOSES:
        raise ValueError(f"unknown code purpose {purpose!r}")
    msg = f"{purpose}|{user_id}|{normalize_email(email)}|{code}".encode("utf-8")
    return hmac.new(_key(), msg, hashlib.sha256).hexdigest()


def generate_code() -> str:
    return f"{secrets.randbelow(10 ** 6):06d}"


def clean_code(raw: object) -> Optional[str]:
    """Accepts "123456", "123 456", "123-456"; anything else -> None."""
    if not isinstance(raw, str):
        return None
    digits = "".join(ch for ch in raw if not ch.isspace() and ch != "-")
    return digits if len(digits) == 6 and digits.isascii() and digits.isdigit() else None


# ---------------------------------------------------------------------------
# Issuing
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Issued:
    code: Optional[str]            # None when refused (cooldown)
    retry_after: int = 0           # seconds, when refused


def _live(user_id: int, purpose: str):
    return and_(AuthCode.user_id == user_id, AuthCode.purpose == purpose,
                AuthCode.consumed_at.is_(None), AuthCode.superseded_at.is_(None))


def issue_code(db: Session, user: User, purpose: str, *, now: Optional[datetime] = None) -> Issued:
    """Creates a new code for (user, purpose) and returns it (to be emailed,
    never logged), superseding any earlier live code. Refused while the
    previous code for this (user, purpose) is younger than the cooldown."""
    if purpose not in PURPOSES:
        raise ValueError(f"unknown code purpose {purpose!r}")
    now = now or _now()
    latest = db.execute(
        select(AuthCode.created_at).where(AuthCode.user_id == user.id, AuthCode.purpose == purpose)
        .order_by(AuthCode.created_at.desc(), AuthCode.id.desc()).limit(1)
    ).scalar()
    cooldown = resend_cooldown_seconds()
    if latest is not None:
        age = (now - _aware(latest)).total_seconds()
        if age < cooldown:
            db.rollback()
            return Issued(code=None, retry_after=max(1, int(cooldown - age + 0.999)))
    code = generate_code()
    try:
        db.execute(update(AuthCode).where(_live(user.id, purpose)).values(superseded_at=now).execution_options(synchronize_session=False))
        db.add(AuthCode(user_id=user.id, purpose=purpose, code_hmac=code_hmac(purpose, user.id, user.email, code),
                        created_at=now, expires_at=now + code_ttl(), attempts=0))
        db.commit()
    except IntegrityError:
        # A concurrent request issued a code a moment ago (one live code per
        # user and purpose): that one stands, this one is refused like a resend.
        db.rollback()
        return Issued(code=None, retry_after=cooldown)
    return Issued(code=code)


def supersede_all(db: Session, user_id: int, purpose: Optional[str] = None, *, now: Optional[datetime] = None) -> int:
    """Invalidates every live code for the user (optionally one purpose)."""
    now = now or _now()
    cond = [AuthCode.user_id == user_id, AuthCode.consumed_at.is_(None), AuthCode.superseded_at.is_(None)]
    if purpose:
        cond.append(AuthCode.purpose == purpose)
    n = db.execute(update(AuthCode).where(*cond).values(superseded_at=now).execution_options(synchronize_session=False)).rowcount or 0
    db.commit()
    return n


# ---------------------------------------------------------------------------
# Checking
# ---------------------------------------------------------------------------

OK = "ok"
INVALID = "invalid"        # wrong code, or no live code at all
EXPIRED = "expired"
LOCKED = "locked"          # this code has used up its attempts; request a new one


def check_code(db: Session, user: User, purpose: str, code: str, *, consume: bool,
               now: Optional[datetime] = None) -> str:
    """Checks `code` against the user's live code for `purpose`.

    consume=True  -> on success the code is marked used (atomically: only one
                     of several concurrent correct submissions can win).
    consume=False -> a "check only" step (password-reset step 2): a correct
                     guess does not use up an attempt or the code.

    Every comparison first reserves one attempt in the database, so the number
    of comparisons per code can never exceed max_attempts(), even under
    concurrency."""
    now = now or _now()
    row = db.execute(select(AuthCode).where(_live(user.id, purpose))).scalar_one_or_none()
    if row is None:
        db.rollback()
        return INVALID
    if _aware(row.expires_at) <= now:
        db.rollback()
        return EXPIRED
    limit = max_attempts()
    reserved = db.execute(
        update(AuthCode).where(AuthCode.id == row.id, AuthCode.attempts < limit,
                               AuthCode.consumed_at.is_(None), AuthCode.superseded_at.is_(None))
        .values(attempts=AuthCode.attempts + 1).execution_options(synchronize_session=False)
    ).rowcount
    db.commit()
    if not reserved:
        return LOCKED
    expected = row.code_hmac
    given = code_hmac(purpose, user.id, user.email, code) if clean_code(code) == code else "0" * 64
    if not hmac.compare_digest(expected, given):
        db.rollback()
        return INVALID
    if consume:
        won = db.execute(
            update(AuthCode).where(AuthCode.id == row.id, AuthCode.consumed_at.is_(None),
                                   AuthCode.superseded_at.is_(None), AuthCode.expires_at > now)
            .values(consumed_at=now).execution_options(synchronize_session=False)
        ).rowcount
        db.commit()
        return OK if won else INVALID
    # Check only: give back the attempt a correct guess reserved.
    db.execute(update(AuthCode).where(AuthCode.id == row.id, AuthCode.attempts > 0)
               .values(attempts=AuthCode.attempts - 1).execution_options(synchronize_session=False))
    db.commit()
    return OK


def purge_dead_codes(db: Session, *, older_than_days: int = 7, now: Optional[datetime] = None) -> int:
    """Housekeeping: delete codes that expired long ago."""
    from sqlalchemy import delete
    now = now or _now()
    n = db.execute(delete(AuthCode).where(AuthCode.expires_at < now - timedelta(days=older_than_days))).rowcount or 0
    db.commit()
    return n
