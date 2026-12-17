"""
The single place a request's session cookie is turned into trusted claims.

Used by api/index.py's get_current_claims and by backend/routes/alpaca.py, so
every protected route applies the same rules:
  1. valid signature and expiry (backend/auth.py);
  2. when SESSION_REVOCATION_ENABLED, a live, unrevoked server-side session
     record (backend/session_store.check_session);
  3. Phase 3D: the token's password-version claim (`pwv`) still matches the
     account's current password (backend/auth.password_fingerprint), so a
     password reset ends every earlier session even with revocation off.
     Tokens without `pwv` (issued before this change) are refused, which asks
     everyone to sign in once more after the rollout.
Never raises; returns None for "not signed in".
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import Cookie, Depends
from sqlalchemy.orm import Session

import hmac

from backend.auth import decode_access_token, password_fingerprint
from backend.database import get_db, get_user_by_id, get_user_session
from backend.session_store import check_session, revocation_enabled

logger = logging.getLogger("zoey.session")


def check_password_version(claims: dict, db: Session) -> tuple[bool, str]:
    pwv = claims.get("pwv")
    if not pwv or not isinstance(pwv, str):
        return False, "no_password_version"
    try:
        user_id = int(claims.get("sub"))
    except (TypeError, ValueError):
        return False, "malformed_subject"
    user = get_user_by_id(db, user_id)
    if user is None:
        return False, "no_such_user"        # deleted account: refused on every route
    if not hmac.compare_digest(pwv, password_fingerprint(user.password_hash)):
        return False, "password_changed"
    return True, "ok"


def resolve_claims(token: Optional[str], db: Session) -> Optional[dict]:
    claims = decode_access_token(token)
    if claims is None:
        return None
    if revocation_enabled():
        ok, reason = check_session(claims, lambda sid_hash: get_user_session(db, sid_hash), enabled=True)
        if not ok:
            logger.info("session rejected: reason=%s", reason)   # never logs the token or session id
            return None
    ok, reason = check_password_version(claims, db)
    if not ok:
        logger.info("session rejected: reason=%s", reason)
        return None
    return claims


def current_claims(zw_session: Optional[str] = Cookie(default=None), db: Session = Depends(get_db)) -> Optional[dict]:
    """FastAPI dependency form of resolve_claims."""
    return resolve_claims(zw_session, db)
