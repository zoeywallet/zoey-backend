"""
What the authenticated dashboard is allowed to know about the signed-in user.

Pure functions -- no FastAPI, no SQLAlchemy -- so GET /api/me (api/index.py)
and the tests share exactly one implementation of:

  * splitting the single stored `users.name` column into a first and last
    name (the schema has no separate first/last columns, and this module
    deliberately doesn't add any -- see split_name),
  * building avatar initials, and
  * deciding which account fields are exposed to the browser at all.

Nothing here reads cookies or tokens; the caller passes in already-verified
JWT claims (backend/auth.decode_access_token) and the current database row.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

# A "word" must contain at least one letter in any script; this drops stray
# punctuation, digits or emoji someone typed into the name field.
_LETTER = re.compile(r"[^\W\d_]", re.UNICODE)


def _name_words(full_name: Optional[str]) -> list[str]:
    return [w for w in (full_name or "").split() if _LETTER.search(w)]


def split_name(full_name: Optional[str]) -> tuple[str, str]:
    """('Abiodun', 'Oladipo') from 'Abiodun Oladipo'. The first word is the
    first name; everything after it is the last name ('van der Berg' stays
    together). One word -> ('Prince', ''). Nothing usable -> ('', '').

    This is a display heuristic over the single `name` column the signup
    form and Google sign-in already populate -- not a claim about anyone's
    legal name. Users can't yet edit it from the dashboard."""
    words = _name_words(full_name)
    if not words:
        return "", ""
    first = re.sub(r"[^\w'\-’]", "", words[0], flags=re.UNICODE) or words[0]
    return first, " ".join(words[1:])


def initials(full_name: Optional[str]) -> str:
    """'AO' from 'Abiodun Oladipo'; 'MB' from 'Mary-Jane van der Berg'
    (first letter of the first and last word); 'P' from 'Prince'; '' when
    there is no usable name (the UI then shows a neutral person icon)."""
    words = _name_words(full_name)
    if not words:
        return ""
    def first_letter(w: str) -> str:
        m = _LETTER.search(w)
        return m.group(0) if m else ""
    a = first_letter(words[0])
    b = first_letter(words[-1]) if len(words) > 1 else ""
    return (a + b).upper()


def _iso(dt: Any) -> Optional[str]:
    if dt is None:
        return None
    if isinstance(dt, (int, float)):
        dt = datetime.fromtimestamp(dt, tz=timezone.utc)
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return None


def build_me_payload(user: Any, claims: Mapping[str, Any]) -> dict:
    """The JSON body of GET /api/me for a signed-in user.

    `user` is the CURRENT database row (so a renamed account shows its new
    name without waiting for the 7-day token to roll over); `claims` are the
    verified session claims, used only for the session's own expiry.

    Deliberately excluded: the numeric user id, password/verification/reset
    hashes and expiries, google_sub, phone, interests. `email` is kept
    because the existing dashboard.html and tests already rely on it and the
    Profile screen shows the account's own address -- the header never
    renders it."""
    name = getattr(user, "name", None) or ""
    first, last = split_name(name)
    return {
        "name": name,
        "first_name": first,
        "last_name": last,
        "initials": initials(name),
        "email": getattr(user, "email", None),
        "auth_provider": getattr(user, "auth_provider", None) or "email",
        "email_verified": bool(getattr(user, "email_verified", False)),
        "has_password": getattr(user, "password_hash", None) is not None,
        "member_since": _iso(getattr(user, "created_at", None)),
        "session_expires_at": _iso(claims.get("exp")),
    }
