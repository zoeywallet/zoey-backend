"""
Server-side session revocation (Phase 3C) -- policy and helpers.

PROBLEM. Sessions are signed JWTs in an HttpOnly cookie (backend/auth.py).
They are stateless: POST /api/logout deletes the cookie from *this* browser,
but a copy of the token taken earlier (malware, a shared machine's devtools,
a leaked log) keeps verifying until its `exp`, up to 7 days.

DESIGN. Each login creates a server-side session record and puts a random
session id in the token (`sid` claim). Every authenticated request must then
pass BOTH checks:
  1. the JWT signature and `exp` (unchanged, backend/auth.decode_access_token)
  2. a live session record: it exists, belongs to the token's user, isn't
     revoked and hasn't expired (check_session below).
Logout revokes the record, so the token dies everywhere at once, not just in
this browser. A password reset revokes all of the user's records.

STORAGE. Only a SHA-256 hash of the session id is stored (sid_hash), never the
id itself. A database leak therefore can't be replayed as a session; the
token's own signature is still required too.

ROLLOUT. Gated by SESSION_REVOCATION_ENABLED (default "false"). While false,
nothing changes: no table is created (backend/database.init_db skips it), no
`sid` is issued, and nothing extra is checked -- so merging this code alone
changes nothing in production. Turning it on is a deliberate, approved step:
create the table (migrations/*.sql), then set the variable. Tokens issued
before that have no `sid` and are refused, so everyone signs in once more.

This module is pure Python (no FastAPI, no SQLAlchemy): the API, the Alpaca
router, the dev harness and the tests all use the same check_session().
"""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional


def revocation_enabled() -> bool:
    """Read at call time (not import time) so tests and a deploy-time
    environment change take effect without code changes."""
    return os.environ.get("SESSION_REVOCATION_ENABLED", "false").strip().lower() == "true"


def new_session_id() -> str:
    """256 bits from the OS CSPRNG, URL-safe."""
    return secrets.token_urlsafe(32)


def hash_session_id(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


@dataclass
class SessionRecord:
    sid_hash: str
    user_id: int
    created_at: datetime
    expires_at: datetime
    revoked_at: Optional[datetime] = None
    revoked_reason: Optional[str] = None


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)   # SQLite returns naive datetimes


def check_session(
    claims: Optional[dict],
    lookup: Callable[[str], Optional[object]],
    *,
    now: Optional[datetime] = None,
    enabled: Optional[bool] = None,
) -> tuple[bool, str]:
    """Decide whether already-signature-verified `claims` belong to a live
    session. `lookup(sid_hash)` returns a record with user_id / expires_at /
    revoked_at attributes, or None. Returns (ok, reason) -- the reason is for
    logs and tests only, never shown to the client."""
    if claims is None:
        return False, "no_token"
    if not (revocation_enabled() if enabled is None else enabled):
        return True, "revocation_disabled"
    sid = claims.get("sid")
    if not sid or not isinstance(sid, str):
        return False, "no_session_id"          # token minted before revocation was enabled
    record = lookup(hash_session_id(sid))
    if record is None:
        return False, "unknown_session"
    if getattr(record, "revoked_at", None) is not None:
        return False, "revoked"
    now = now or datetime.now(timezone.utc)
    if _aware(record.expires_at) <= now:
        return False, "expired"
    if str(getattr(record, "user_id", "")) != str(claims.get("sub")):
        return False, "user_mismatch"
    return True, "ok"


@dataclass
class InMemorySessionStore:
    """Same contract as the SQLAlchemy functions in backend/database.py. Used
    by the dev harness and the pure tests -- never by the deployed app."""
    records: dict = field(default_factory=dict)

    def create(self, user_id: int, ttl: timedelta, *, now: Optional[datetime] = None) -> str:
        now = now or datetime.now(timezone.utc)
        sid = new_session_id()
        h = hash_session_id(sid)
        self.records[h] = SessionRecord(sid_hash=h, user_id=user_id, created_at=now, expires_at=now + ttl)
        return sid

    def get(self, sid_hash: str) -> Optional[SessionRecord]:
        return self.records.get(sid_hash)

    def revoke(self, sid_hash: str, reason: str, *, now: Optional[datetime] = None) -> bool:
        rec = self.records.get(sid_hash)
        if rec is None or rec.revoked_at is not None:
            return False
        rec.revoked_at, rec.revoked_reason = now or datetime.now(timezone.utc), reason
        return True

    def revoke_all_for_user(self, user_id: int, reason: str, *, now: Optional[datetime] = None) -> int:
        n = 0
        for rec in self.records.values():
            if rec.user_id == user_id and rec.revoked_at is None:
                rec.revoked_at, rec.revoked_reason = now or datetime.now(timezone.utc), reason
                n += 1
        return n

    def purge(self, *, older_than: timedelta = timedelta(days=30), now: Optional[datetime] = None) -> int:
        """Drop records that expired or were revoked more than `older_than` ago."""
        cutoff = (now or datetime.now(timezone.utc)) - older_than
        dead = [h for h, r in self.records.items()
                if _aware(r.expires_at) < cutoff or (r.revoked_at is not None and _aware(r.revoked_at) < cutoff)]
        for h in dead:
            del self.records[h]
        return len(dead)
