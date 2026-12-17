"""
The FastAPI application — this single module IS the backend. Vercel's
Python runtime finds the `app` object below and calls it directly as an
ASGI application (the same interface `uvicorn` uses to run it locally) —
there is no `app.listen()`, no port number, and no long-running process:
Vercel starts a fresh instance of this module, calls `app` once per
incoming request (or a short-lived batch of them on a warm instance), and
throws the instance away when it's done. That's what "serverless" means in
practice, and it's why backend/database.py never assumes anything is still
in memory between requests, and why sessions here are signed JWTs
(backend/auth.py) rather than a lookup table.

Routes:
    GET  /api/healthz                     liveness check
    POST /api/leads                       "Get started" form submissions
    POST /api/auth/signup                 real account creation (unverified) -> no session cookie yet
    GET  /api/auth/verify-email           emailed link target -> confirms the link in this browser; the account
                                          is verified when the password is entered here (POST /api/login)
    POST /api/auth/resend-verification    re-sends a fresh verification email
    POST /api/auth/request-password-reset re-sends a neutral response + emails a reset link if the account exists
    POST /api/auth/reset-password         consumes a reset token -> sets a new password (no session cookie)
    POST /api/auth/google                 "Continue with Google" -> sets the session cookie
    POST /api/login                       email + password (must be verified) -> sets the session cookie
    POST /api/logout                      clears the session cookie
    GET  /api/me                           who's currently logged in: name, first/last name, initials, sign-in method,
                                          verification, member-since, session expiry (401 if nobody; no-store)
    GET  /api/dashboard                    the authenticated user's own account data from Neon (401 if not logged in)
    GET  /app                              development only: the new seven-module dashboard (app.html), same guard as /dashboard

Local development also serves the static pages (index.html, login.html,
dashboard.html) directly from this same app, purely for convenience so
`uvicorn api.index:app --reload` is a complete local server on its own.
In production on Vercel, those files are served straight from the static
file host per vercel.json — this app is only ever invoked for /api/*
there, so the static routes below are simply unused (and harmless) in
production.
"""

from __future__ import annotations

import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

# Load variables from a local .env file into os.environ, for local
# development only (the same job src/loadEnv.js did in the old Node
# backend). This MUST run before importing anything from backend/ below —
# those modules read os.environ.get(...) at *import time* (DATABASE_URL,
# SECRET_KEY, etc.), so if .env were loaded any later, this app would start
# up having already missed those values. On Vercel this call is a no-op:
# there is no .env file deployed, and Vercel injects real environment
# variables directly, before your code ever runs.
from dotenv import load_dotenv

load_dotenv()

from fastapi import Cookie, Depends, FastAPI, Request, Response  # noqa: E402
from fastapi.concurrency import run_in_threadpool  # noqa: E402  (RC-auth-2: SMTP off the event loop)
from fastapi.encoders import jsonable_encoder  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import ValidationError  # noqa: E402
from sqlalchemy.exc import IntegrityError  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from backend.auth import (  # noqa: E402
    COOKIE_NAME,
    SESSION_TTL_HOURS,
    create_access_token,
    decode_access_token,
    hash_password,
    password_fingerprint,
    verify_password,
)
from backend.dashboard_data import get_dashboard_data
from backend.profile import build_me_payload
from backend.rate_limit import (  # noqa: E402
    KNOWN_DEVICE_COOKIE,
    KNOWN_DEVICE_DAYS,
    Limit,
    account_failure_limit,
    account_global_limit,
    email_send_limit,
    ip_limit,
    is_known_device,
    known_device_token,
    normalize_account,
)
from backend.rate_limit import clear as rl_clear  # noqa: E402
from backend.rate_limit import hit as rl_hit  # noqa: E402
from backend.request_security import check_request, client_ip
from backend.session_guard import resolve_claims
from backend.session_store import hash_session_id, new_session_id, revocation_enabled
from backend.database import (
    clear_password_reset_token,
    create_google_user,
    create_lead,
    create_user,
    find_user_by_email,
    find_user_by_google_sub,
    find_user_by_reset_token_hash,
    find_user_by_verification_token_hash,
    get_db,
    get_user_by_id,
    init_db,
    claim_unverified_account_after_reset,
    claim_unverified_account_for_google,
    create_user_session,
    purge_dead_user_sessions,
    revoke_all_user_sessions,
    revoke_user_session,
    link_google_identity,
    set_email_verification_token,
    set_email_verified,
    set_password_reset_token,
    update_user_password,
)
from backend.email_sender import (
    send_google_account_notice_email,
    send_password_reset_code_email,
    send_password_reset_email,
    send_verification_code_email,
    send_verification_email,
)
from backend import auth_codes
from backend.database import auth_codes_enabled, table_available
from backend.email_verification import (  # noqa: E402
    VERIFY_CONFIRM_COOKIE,
    VERIFY_CONFIRM_MINUTES,
    confirms_verification,
    generate_verification_token,
    hash_token,
    is_expired,
    verification_confirmation,
)
from backend.google_auth import GOOGLE_CLIENT_ID, GoogleAuthError, verify_google_id_token
from backend.services.market_data import get_market_snapshot
from backend.routes.alpaca import router as alpaca_router
from backend.services.alpaca import ALPACA_ENABLED
from backend.schemas import (
    GoogleAuthIn,
    LeadIn,
    LoginIn,
    RequestPasswordResetIn,
    ResendVerificationIn,
    ResetPasswordIn,
    ResetPasswordWithCodeIn,
    SignupIn,
    EmailOnlyIn,
    VerifyEmailCodeIn,
    VerifyResetCodeIn,
)

logger = logging.getLogger("zoey.api")

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = FastAPI(title="Zoey Wallet API")


@app.middleware("http")
async def _api_responses_are_not_cached(request: Request, call_next):
    """Phase 3C: any /api/* response that doesn't set its own Cache-Control is
    marked no-store, so a private response added later can't be cached by a
    browser or shared proxy just because someone forgot the header."""
    response = await call_next(request)
    if request.url.path.startswith("/api/") and "cache-control" not in response.headers:
        response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


@app.middleware("http")
async def _refuse_cross_site_state_changes(request: Request, call_next):
    """Phase 3D: CSRF / login-CSRF protection for every POST, PUT, PATCH and
    DELETE -- same-origin requests only, JSON bodies only. See
    backend/request_security.py for the rules and why each one exists."""
    refusal = check_request(request)
    if refusal is not None:
        return refusal
    return await call_next(request)

# Tables are created (if missing) once, at module import time — this runs
# once per cold start, which is exactly the right frequency: cheap, and
# `CREATE TABLE IF NOT EXISTS` is a no-op on every subsequent warm
# invocation that reuses this same module instance.
init_db()

# Alpaca Broker API Sandbox integration (Day 1 scope: read-only
# connectivity + sanitized account listing only -- see
# backend/services/alpaca.py and backend/routes/alpaca.py). Included
# only when ALPACA_ENABLED is true (default: false), so with the flag
# unset these two routes do not exist in the route table at all, not
# merely disabled -- the safest form of a feature flag for something
# that must stay inaccessible to ordinary production users until
# explicitly turned on.
if ALPACA_ENABLED:
    app.include_router(alpaca_router)


# ---------------------------------------------------------------------------
# Rate limiting (Phase 3D: shared, database-backed -- see backend/rate_limit.py)
# ---------------------------------------------------------------------------
# Per client IP and endpoint, plus per account identifier where an email is
# involved. The client IP comes from backend/request_security.client_ip, which
# never trusts a client-supplied X-Forwarded-For.

def _env_number(name: str, default: float, *, cast):
    """Reads a numeric environment variable, falling back to `default` when
    it's absent, blank, or not a valid number -- a misconfigured value in
    Vercel's env vars should degrade to the default, not raise and crash
    the whole app at import time (this is what happened when RATE_LIMIT_MAX
    was set but not a valid integer)."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return cast(raw)
    except ValueError:
        return default


# When set (production), this pins verification-email links to the public
# domain instead of whatever host the request happened to arrive on --
# see _issue_and_send_verification_email() below. Left blank in Preview
# (and locally) on purpose, so Preview/local keep deriving the link from
# request.base_url exactly as before.
APP_BASE_URL = os.environ.get("APP_BASE_URL", "").rstrip("/")

# How long a freshly-issued password-reset link stays valid. Same
# env-var-with-sane-default pattern as EMAIL_VERIFY_TTL_HOURS
# (backend/email_verification.py) -- 30 minutes by default, deliberately
# much shorter than email verification's 24 hours, since a reset link
# grants control over the account's password, not just proof of address
# ownership.
PASSWORD_RESET_TTL_MINUTES = _env_number("PASSWORD_RESET_TTL_MINUTES", 30, cast=float)
_PASSWORD_RESET_TOKEN_BYTES = 32  # 256 bits -- same entropy as the email-verification token.

# Phase 3D recovery guidance. Signup already answers 409 for a taken address
# (unchanged); it now also points to the recovery route. The sign-in message
# below is only ever shown AFTER the correct password, so it reveals nothing.
# The public recovery endpoints (request-password-reset, resend-verification)
# keep their identical generic answers whether or not an account exists.
# Auth release: the exact duplicate-registration copy. Shown for an address
# that already has a verified (or Google) account; the response also carries
# the two links. Incomplete registrations get PENDING_REGISTRATION_MESSAGE.
SIGNUP_EXISTS_MESSAGE = ("An account already exists with this email address. "
                         "Please sign in or reset your password to access your account.")
SIGNUP_EXISTS_LINKS = {"login": "/login", "reset": "/forgot-password.html"}
PENDING_REGISTRATION_MESSAGE = ("A registration for this email address is waiting for verification. Enter the "
                                "6-digit code we emailed, or request a new one. If you didn\u2019t start this "
                                "registration, use \u201cForgot password?\u201d to take control of the address.")
VERIFY_FIRST_MESSAGE = ("Please verify your email before signing in. Open the link we emailed you in this browser, "
                        "then log in here. Lost the link? Use \u201cForgot password?\u201d.")

_TOO_MANY = "Too many attempts. Please try again in a few minutes."


def _too_many(limit: Limit) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={"ok": False, "success": False, "message": _TOO_MANY},
        headers={"Retry-After": str(int(limit.window_seconds)), "Cache-Control": "no-store, max-age=0"},
    )


def _ip_limited(db: Session, scope: str, request: Request) -> JSONResponse | None:
    """Counts this request against the per-IP limit for `scope`; returns the
    429 response when over it."""
    limit = ip_limit()
    ip = client_ip(request)
    if ip == "unknown":
        # No usable client address (misconfigured proxy header): a shared
        # "unknown" bucket would rate-limit the whole site as one client.
        # Per-account limits still apply. Set CLIENT_IP_HEADER (see
        # backend/request_security.py).
        _warn_unknown_ip_once()
        return None
    if rl_hit(db, scope, "ip", ip, limit):
        return _too_many(limit)
    return None


_unknown_ip_warned = False


def _warn_unknown_ip_once() -> None:
    global _unknown_ip_warned
    if not _unknown_ip_warned:
        _unknown_ip_warned = True
        logger.error("rate limit: client IP unavailable; per-IP limits are skipped on this instance. "
                     "Set CLIENT_IP_HEADER (e.g. x-vercel-forwarded-for).")


def _client_ip(request: Request) -> str:
    return client_ip(request)


# Verifying a password against this when the email has no account keeps the
# response time the same as a wrong password, so timing doesn't reveal which
# emails are registered.
_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(16))


def _password_matches(given: str, stored_hash: str | None) -> bool:
    """Signup has always stored the password with leading/trailing whitespace removed (SignupIn strips every
    string field, as production 03efe96 does), while sign-in and code verification received it exactly as typed.
    A password typed with a leading or trailing space therefore never matched again. Accept the exact form, or --
    only when it differs -- the form signup stored. Every other character must match; nothing else is relaxed."""
    if verify_password(given, stored_hash):
        return True
    trimmed = given.strip()
    return bool(trimmed) and trimmed != given and verify_password(trimmed, stored_hash)


# ---------------------------------------------------------------------------
# Auth dependency
# ---------------------------------------------------------------------------

def get_current_claims(zw_session: str | None = Cookie(default=None), db: Session = Depends(get_db)) -> dict | None:
    """FastAPI dependency: decodes the session cookie (if any) and returns
    its claims dict, or None if there's no cookie / it's invalid / expired --
    or, when SESSION_REVOCATION_ENABLED, if its server-side session record is
    missing, revoked or expired (backend/session_guard.resolve_claims).
    Route handlers decide for themselves whether None means "401" (protected
    routes) — this dependency never raises on its own, it just reports."""
    return resolve_claims(zw_session, db)


def _start_session(response: Response, db: Session, user, *, remember: bool) -> None:
    """Issue the session cookie for `user`. With revocation enabled, first
    record a server-side session (only its id's hash is stored) and embed the
    id in the token, and tidy this user's long-dead session rows."""
    session_id = None
    if revocation_enabled():
        session_id = new_session_id()
        create_user_session(
            db, user_id=user.id, sid_hash=hash_session_id(session_id),
            expires_at=datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS),
        )
        purge_dead_user_sessions(db, user_id=user.id)
    token = create_access_token(user_id=user.id, email=user.email, name=user.name, remember=remember,
                                session_id=session_id, password_version=password_fingerprint(user.password_hash))
    _set_session_cookie(response, token, remember=remember)


def _set_session_cookie(response: Response, token: str, *, remember: bool) -> None:
    cookie_kwargs = dict(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=os.environ.get("COOKIE_SECURE", "true").lower() != "false",
        path="/",
    )
    if remember:
        # Persistent cookie: survives closing the browser, for
        # SESSION_TTL_HOURS (same window the JWT itself is valid for).
        cookie_kwargs["max_age"] = int(SESSION_TTL_HOURS * 3600)
    response.set_cookie(**cookie_kwargs)


def _issue_and_send_verification_email(request: Request, db: Session, user) -> bool:
    """Generates a fresh verification token for `user`, stores its hash
    (see backend/email_verification.py + backend/database.py's
    set_email_verification_token), and emails the link. Returns whether the
    email was actually sent -- callers (signup, resend-verification) use
    this to decide what to tell the user, but NEVER to decide whether the
    request itself succeeded: account creation must not fail just because
    mail delivery is unavailable (e.g. SMTP_HOST/SMTP_USER/SMTP_PASSWORD/
    SMTP_FROM are still blank in this project's .env today -- see
    backend/email_sender.py).

    The verify URL is built from THIS request's own base_url (not a
    hardcoded/env-configured domain) so it's automatically correct in every
    environment this app runs in -- http://127.0.0.1:8000 locally,
    whatever preview/production domain Vercel serves it from later -- since
    vercel.json already routes every /api/* path (including this new one)
    to this same app in both places.
    """
    raw_token, token_hash, expires_at = generate_verification_token()
    set_email_verification_token(db, user, token_hash=token_hash, expires_at=expires_at)
    base = APP_BASE_URL or str(request.base_url).rstrip("/")
    verify_url = f"{base}/api/auth/verify-email?token={quote(raw_token)}"
    return send_verification_email(to_email=user.email, name=user.name, verify_url=verify_url)


def _generate_password_reset_token() -> tuple[str, str, datetime]:
    """Returns (raw_token, token_hash, expires_at) for a password-reset
    link -- deliberately its own function rather than reusing
    generate_verification_token(), even though the mechanics are
    identical, because the two token types must never be generated from
    the same call site (keeps "reset" and "verify" token issuance
    independently auditable/greppable). Reuses hash_token() from
    backend/email_verification.py -- that function is already fully
    generic (SHA-256 of a random token), not specific to email
    verification, so this is the "use the existing token utilities where
    appropriate" the audit called for, without conflating the two
    features' own token columns."""
    raw_token = secrets.token_urlsafe(_PASSWORD_RESET_TOKEN_BYTES)
    token_hash = hash_token(raw_token)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=PASSWORD_RESET_TTL_MINUTES)
    return raw_token, token_hash, expires_at


def _issue_and_send_password_reset_email(request: Request, db: Session, user) -> bool:
    """Generates a fresh password-reset token for `user`, stores its hash
    (backend/database.py's set_password_reset_token), and emails the
    link. Returns whether the email was actually sent -- the caller
    (POST /api/auth/request-password-reset) deliberately never branches
    its PUBLIC response on this value, for the same account-enumeration
    reason _issue_and_send_verification_email's callers don't either: a
    delivery failure must look identical to "no such account" from the
    outside.

    The reset URL uses APP_BASE_URL when set (pinning it to
    https://zoeywallet.co in production, same as the email-verification
    link), falling back to this request's own base_url otherwise -- the
    exact same mechanism _issue_and_send_verification_email already uses,
    reused unchanged here rather than re-implemented.

    Points at /reset-password.html (a plain static file, like
    contact.html/legal.html) rather than a vercel.json-rewritten clean URL
    like /login -- this intentionally avoids touching vercel.json for this
    feature; see the accompanying report for why.
    """
    raw_token, token_hash, expires_at = _generate_password_reset_token()
    set_password_reset_token(db, user, token_hash=token_hash, expires_at=expires_at)
    base = APP_BASE_URL or str(request.base_url).rstrip("/")
    reset_url = f"{base}/reset-password.html?token={quote(raw_token)}"
    return send_password_reset_email(to_email=user.email, name=user.name, reset_url=reset_url)


# ---------------------------------------------------------------------------
# Auth release (Option B): one-time 6-digit email codes -- helpers
# ---------------------------------------------------------------------------
# Switched on by AUTH_EMAIL_CODES=true (backend/database.auth_codes_enabled),
# only after migrations/2026-12-auth-codes.sql has been applied. With it off,
# every endpoint behaves exactly as the accepted Phase 3 baseline.

CODE_INVALID_MESSAGE = "That code is incorrect or has expired. Check the latest email from us, or request a new code."
CODE_EXPIRED_MESSAGE = "This code has expired. Request a new code and try again."
CODE_LOCKED_MESSAGE = "Too many incorrect attempts for this code. Request a new code and try again."
CODE_OR_PASSWORD_MESSAGE = "That code or password is incorrect."
VERIFY_BY_CODE_MESSAGE = "Please verify your email to continue. Enter the 6-digit code we emailed you."
CODES_UNAVAILABLE_MESSAGE = "This service is temporarily unavailable. Please try again shortly."


def _code_limit(name: str, default_max: int, default_window_min: int) -> Limit:
    return Limit(int(_env_number(f"{name}_MAX", default_max, cast=float)),
                 int(_env_number(f"{name}_WINDOW_MIN", default_window_min, cast=float) * 60))


def code_send_limit() -> Limit:
    """Codes emailed per address per purpose (signup + resends + logins)."""
    return _code_limit("RATE_LIMIT_CODE_SEND", 5, 60)


def code_guess_account_limit() -> Limit:
    """Code guesses per address per purpose, across ALL codes: requesting new
    codes never refills this budget."""
    return _code_limit("RATE_LIMIT_CODE_GUESS", 10, 60)


def code_guess_ip_limit() -> Limit:
    """Code guesses per client IP across every address and both purposes."""
    return _code_limit("RATE_LIMIT_CODE_GUESS_IP", 30, 60)


def duplicate_signup_limit() -> Limit:
    """"Account already exists" answers per client IP, so the signup form
    can't be used to test addresses in bulk."""
    return _code_limit("RATE_LIMIT_SIGNUP_DUPLICATE", 10, 60)


def _codes_unavailable() -> JSONResponse | None:
    if table_available("auth_codes"):
        return None
    logger.error("auth codes: AUTH_EMAIL_CODES is on but the auth_codes table is missing; refusing (fail closed)")
    return JSONResponse(status_code=503, content={"ok": False, "success": False, "message": CODES_UNAVAILABLE_MESSAGE},
                        headers={"Cache-Control": "no-store, max-age=0", "Retry-After": "300"})


def _issue_and_send_code(db: Session, user, purpose: str) -> tuple[bool, int]:
    """Issues a code (respecting the per-(user, purpose) cooldown) and emails
    it. Returns (sent, retry_after). The code itself never leaves this
    function except inside the email."""
    issued = auth_codes.issue_code(db, user, purpose)
    if issued.code is None:
        return False, issued.retry_after
    minutes = int(auth_codes.code_ttl().total_seconds() // 60)
    if purpose == auth_codes.VERIFY_EMAIL:
        sent = send_verification_code_email(to_email=user.email, name=user.name, code=issued.code, minutes=minutes)
    else:
        sent = send_password_reset_code_email(to_email=user.email, name=user.name, code=issued.code, minutes=minutes)
    return sent, auth_codes.resend_cooldown_seconds()


def _guess_limited(db: Session, request: Request, purpose: str, account: str) -> JSONResponse | None:
    """Counts one code guess against the account and IP budgets."""
    over = rl_hit(db, f"code-guess-{purpose}", "account", account, code_guess_account_limit())
    ip = client_ip(request)
    if ip != "unknown":
        over = rl_hit(db, "code-guess", "ip", ip, code_guess_ip_limit()) or over
    return _too_many(code_guess_account_limit()) if over else None


def _code_failure(result: str, *, message: str | None = None) -> JSONResponse:
    text = message or {auth_codes.EXPIRED: CODE_EXPIRED_MESSAGE,
                       auth_codes.LOCKED: CODE_LOCKED_MESSAGE}.get(result, CODE_INVALID_MESSAGE)
    return JSONResponse(status_code=400, content={"ok": False, "success": False, "code": result, "message": text},
                        headers={"Cache-Control": "no-store, max-age=0"})


def _duplicate_signup_response(db: Session, request: Request, existing) -> JSONResponse:
    """Signup for an address that already has an account. Never deletes,
    merges, overwrites or links anything."""
    ip = client_ip(request)
    if ip != "unknown" and rl_hit(db, "signup-duplicate", "ip", ip, duplicate_signup_limit()):
        return _too_many(duplicate_signup_limit())
    pending = (auth_codes_enabled() and not existing.email_verified and existing.password_hash is not None)
    if pending:
        return JSONResponse(status_code=409, content={
            "ok": False, "success": False, "code": "registration_pending",
            "message": PENDING_REGISTRATION_MESSAGE, "verification_method": "code",
            "errors": {"email": PENDING_REGISTRATION_MESSAGE}, "links": SIGNUP_EXISTS_LINKS,
            "resend_after": auth_codes.resend_cooldown_seconds(),
        })
    return JSONResponse(status_code=409, content={
        "ok": False, "success": False, "code": "account_exists", "message": SIGNUP_EXISTS_MESSAGE,
        "errors": {"email": SIGNUP_EXISTS_MESSAGE}, "links": SIGNUP_EXISTS_LINKS,
    })


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

@app.get("/api/healthz")
def healthz() -> dict:
    return {"ok": True}


@app.get("/api/markets/ticker")
def markets_ticker(db: Session = Depends(get_db)) -> dict:
    """Public, unauthenticated snapshot for the landing-page floating
    market-ticker cards (index.html .ticker-section). Backed by a durable
    snapshot in Neon/Postgres (backend/services/market_data.py +
    backend/database.py) so visitor traffic never translates 1:1 into
    Twelve Data API calls, Vercel cold starts/concurrent instances can't
    duplicate a refresh, and the Twelve Data API key never leaves this
    backend."""
    return {"tickers": get_market_snapshot(db)}


@app.post("/api/leads")
async def api_create_lead(request: Request, db: Session = Depends(get_db)):
    limited = _ip_limited(db, "leads", request)
    if limited is not None:
        return limited

    try:
        body = await request.json()
    except Exception:
        body = {}

    try:
        lead_in = LeadIn.model_validate(body)
    except ValidationError as exc:
        # Turn Pydantic's error list into the {field: message} shape the
        # existing frontend already knows how to render as inline errors
        # (see index.html's submitLead()/catch handler).
        errors: dict[str, str] = {}
        for err in exc.errors():
            field = str(err["loc"][0]) if err.get("loc") else "form"
            errors.setdefault(field, err["msg"])
        return JSONResponse(
            status_code=422,
            content={"ok": False, "success": False, "message": "Please check the highlighted fields.", "errors": errors},
        )

    lead, is_new = create_lead(
        db,
        name=lead_in.name,
        email=lead_in.email,
        phone=lead_in.phone,
        interest=lead_in.interest,
        country=lead_in.country,
        country_code=lead_in.country_code,
        source=lead_in.source,
    )

    message = "You're on the list." if is_new else "You're already on the list — we've updated your info."
    return {
        "ok": True,
        "success": True,
        "status": "created" if is_new else "duplicate",
        "message": message,
    }


@app.get("/api/auth/config")
def api_auth_config() -> dict:
    """Tells the frontend (index.html/login.html) whether real Google
    sign-in is configured, and with which client ID -- fetched at page load
    instead of hardcoding GOOGLE_CLIENT_ID into the static HTML files, so
    the same deployed page works correctly in every environment (local,
    Vercel preview, Vercel production) without a manual per-environment
    HTML edit, exactly like GET /api/auth/verify-email already builds its
    link from the current request instead of a hardcoded domain.

    A Google OAuth client ID is not a secret -- Google's own documentation
    describes it as safe to expose in client-side code (it identifies
    which app is asking, not a credential that authorizes anything by
    itself); see backend/google_auth.py's own docstring. An empty string
    means Google sign-in isn't configured yet, and the frontend shows its
    existing "isn't connected yet" fallback button instead.
    """
    return {"googleClientId": GOOGLE_CLIENT_ID, "emailCodes": auth_codes_enabled()}


@app.post("/api/auth/signup")
async def api_auth_signup(request: Request, response: Response, db: Session = Depends(get_db)):
    """Creates a real login account from the homepage's "Create your Zoey
    account" modal.

    IMPORTANT: this does NOT authenticate the new user. The account is
    created with email_verified=False (see backend/database.create_user's
    default) and a verification email is sent, but no session cookie is
    ever set here -- POST /api/login already refuses to authenticate an
    unverified email/password account (see its "Please verify your email
    before signing in." gate), so auto-logging in here would just hand out
    a session that /api/me and /api/dashboard would otherwise never accept
    for this same account yet. The person must click the emailed
    verification link and then log in normally, same as any other
    unverified account.

    This is a distinct endpoint from /api/leads on purpose -- the waitlist
    form's existing behavior (upsert-by-email into `leads`, no password)
    must keep working completely unchanged. This endpoint only ever writes
    to the `users` table; it never reads or writes `leads` at all, so an
    existing waitlist submission is untouched (and not required) for a new
    account to be created here.
    """
    limited = _ip_limited(db, "signup", request)
    if limited is not None:
        return limited

    try:
        body = await request.json()
    except Exception:
        body = {}

    try:
        signup_in = SignupIn.model_validate(body)
    except ValidationError as exc:
        # Same {field: message} error shape /api/leads already uses, so the
        # existing frontend error-rendering code can be reused as-is.
        errors: dict[str, str] = {}
        for err in exc.errors():
            field = str(err["loc"][0]) if err.get("loc") else "form"
            errors.setdefault(field, err["msg"])
        return JSONResponse(
            status_code=422,
            content={"ok": False, "success": False, "message": "Please check the highlighted fields.", "errors": errors},
        )

    # Checked up front so a duplicate email gets a clear, specific error
    # (rather than a generic 500) in the common case. The unique constraint
    # on User.email (see backend/models.py) is still the real guarantee --
    # the IntegrityError handler below catches the rare race where two
    # signups for the same email land at almost the same instant.
    # Auth release: the existing account is never deleted, merged,
    # overwritten or linked -- see _duplicate_signup_response.
    if auth_codes_enabled():
        unavailable = _codes_unavailable()
        if unavailable is not None:
            return unavailable
    existing = find_user_by_email(db, signup_in.email)
    if existing is not None:
        return _duplicate_signup_response(db, request, existing)

    password_hash = hash_password(signup_in.password)
    try:
        user = create_user(
            db,
            email=signup_in.email,
            name=signup_in.name,
            password_hash=password_hash,
            phone=signup_in.phone,
            interests=signup_in.interest,
        )
    except IntegrityError:
        db.rollback()
        existing = find_user_by_email(db, signup_in.email)
        if existing is not None:
            return _duplicate_signup_response(db, request, existing)
        return JSONResponse(status_code=409, content={
            "ok": False, "success": False, "code": "account_exists", "message": SIGNUP_EXISTS_MESSAGE,
            "errors": {"email": SIGNUP_EXISTS_MESSAGE}, "links": SIGNUP_EXISTS_LINKS})

    # Deliberately NOT auto-authenticated: no create_access_token /
    # _set_session_cookie call here. The account is created with
    # email_verified=False (create_user's default), and POST /api/login
    # already refuses to authenticate an unverified email/password account
    # -- so issuing a session cookie here would leave the browser holding a
    # cookie that represents an account /api/login itself wouldn't yet
    # allow in, and /api/me / /api/dashboard would suddenly need their own
    # separate opinion about it. The single source of truth for "is this
    # session allowed" stays POST /api/login's existing gate. The person
    # verifies their email, then logs in normally, same as any other
    # unverified account (see TestSignupDoesNotAutoLogin in
    # tests/test_api.py for the exact contract this endpoint promises).
    if auth_codes_enabled():
        # Auth release: a 6-digit code instead of a link. The account stays
        # unverified and unauthenticated until the code AND this password
        # are entered together (POST /api/auth/verify-email-code).
        rl_hit(db, f"code-send-{auth_codes.VERIFY_EMAIL}", "account", normalize_account(user.email), code_send_limit())
        code_sent, resend_after = await run_in_threadpool(_issue_and_send_code, db, user, auth_codes.VERIFY_EMAIL)
        return {
            "ok": True,
            "success": True,
            "message": ("Account created. We've sent a 6-digit code to your email. Enter it to finish."
                        if code_sent else
                        "Account created, but we couldn't send the code right now. Request a new code in a moment."),
            "verification_email_sent": code_sent,
            "requires_verification": True,
            "verification_method": "code",
            "code_ttl_minutes": int(auth_codes.code_ttl().total_seconds() // 60),
            "resend_after": resend_after,
            "user": {"name": user.name, "email": user.email},
        }

    email_sent = await run_in_threadpool(_issue_and_send_verification_email, request, db, user)
    message = (
        "Account created. We've sent a verification link to your email. "
        "Please verify your email before signing in."
        if email_sent
        else "Account created, but we couldn't send the verification email. "
        "You can request a new one anytime from the login page, then verify "
        "before signing in."
    )

    return {
        "ok": True,
        "success": True,
        "message": message,
        "verification_email_sent": email_sent,
        "requires_verification": True,
        "user": {"name": user.name, "email": user.email},
    }


@app.get("/api/auth/verify-email")
async def api_auth_verify_email(request: Request, token: str = "", db: Session = Depends(get_db)):
    """The link target inside the verification email
    (_issue_and_send_verification_email above). Never returns raw JSON to
    the browser here -- this is always reached by a person clicking a link
    in their inbox, so it redirects to the existing login page with a
    query param, and login.html (unchanged in layout, see task #48) shows a
    small banner from it -- no new page to build, nothing about the login
    page's design changes.

    Three distinct outcomes, each a different query param, matching the
    task's required distinct copy:
      - ?verified=1        newly verified just now
      - ?verify_error=expired        token found, but past its expiry
      - ?verify_error=used_or_invalid    token not found at all (already
        used and cleared by a previous click, superseded by a later resend,
        or simply never existed / was tampered with) -- these are
        indistinguishable from each other by design (see
        find_user_by_verification_token_hash's own docstring), so they
        share the "Your email is already verified." message, which is
        accurate for the common real case and harmless otherwise.
    """
    if _ip_limited(db, "verify-email", request) is not None:
        return Response(status_code=302, headers={"Location": "/login?verify_error=rate_limited"})

    if not token:
        return Response(status_code=302, headers={"Location": "/login?verify_error=used_or_invalid"})

    token_hash = hash_token(token)
    user = find_user_by_verification_token_hash(db, token_hash)
    if user is None:
        return Response(status_code=302, headers={"Location": "/login?verify_error=used_or_invalid"})

    if is_expired(user.email_verify_expires_at):
        return Response(status_code=302, headers={"Location": "/login?verify_error=expired"})

    if user.email_verified:          # already verified another way: just retire the token
        set_email_verified(db, user)
        return Response(status_code=302, headers={"Location": "/login?verified=1"})

    # Phase 3D: opening the link no longer verifies the account by itself --
    # someone else may have registered this address with a password of their
    # own. This browser gets a short-lived signed confirmation, and the
    # account is verified when the password is entered here (POST /api/login).
    # See backend/email_verification.py. The token stays valid until then.
    resp = Response(status_code=302, headers={"Location": "/login?verified=1", **_NO_STORE})
    resp.set_cookie(
        key=VERIFY_CONFIRM_COOKIE, value=verification_confirmation(user.id, user.email_verify_token_hash),
        max_age=VERIFY_CONFIRM_MINUTES * 60, path="/api/login", httponly=True, samesite="lax",
        secure=os.environ.get("COOKIE_SECURE", "true").lower() != "false",
    )
    return resp


@app.post("/api/auth/resend-verification")
async def api_auth_resend_verification(request: Request, db: Session = Depends(get_db)):
    """Re-sends a fresh verification email. Always returns the SAME
    generic success message regardless of whether the address belongs to
    an account, is already verified, or is a Google-only account -- the
    same non-enumeration principle /api/login already uses for "incorrect
    email or password" (see that endpoint's own comment), extended here so
    this endpoint can't be used to probe which emails have Zoey accounts.
    """
    if auth_codes_enabled():
        return await api_auth_resend_verification_code(request, db)
    limited = _ip_limited(db, "resend-verification", request)
    if limited is not None:
        return limited

    try:
        body = await request.json()
    except Exception:
        body = {}

    try:
        resend_in = ResendVerificationIn.model_validate(body)
    except ValidationError:
        return JSONResponse(
            status_code=422,
            content={"ok": False, "success": False, "message": "Enter a valid email address."},
        )

    generic_response = {
        "ok": True,
        "success": True,
        "message": "If an account with that email exists and isn't verified yet, we've sent a new verification link.",
    }

    # Per-address cap, applied whether or not the address has an account.
    email_limit = email_send_limit()
    if rl_hit(db, "resend-verification", "account", normalize_account(resend_in.email), email_limit):
        return _too_many(email_limit)

    user = find_user_by_email(db, resend_in.email)
    if user is not None and not user.email_verified:
        await run_in_threadpool(_issue_and_send_verification_email, request, db, user)
        # Deliberately not branching the response on whether the send
        # itself succeeded -- doing so would let a caller distinguish
        # "exists and unverified" from "doesn't exist" by watching for a
        # delivery-failure message, defeating the whole point of this
        # generic response.

    return generic_response


@app.post("/api/auth/request-password-reset")
async def api_auth_request_password_reset(request: Request, db: Session = Depends(get_db)):
    """Starts the "Forgot password?" flow. Always returns the SAME
    generic response regardless of whether the address belongs to an
    account, is Google-only (no Zoey password to reset), or mail delivery
    itself fails -- the exact non-enumeration principle
    api_auth_resend_verification above already establishes for this
    codebase, applied here to a more sensitive action (this one can lead
    to changing a password, not just re-sending a link)."""
    limited = _ip_limited(db, "request-password-reset", request)
    if limited is not None:
        return limited

    try:
        body = await request.json()
    except Exception:
        body = {}

    try:
        reset_in = RequestPasswordResetIn.model_validate(body)
    except ValidationError:
        return JSONResponse(
            status_code=422,
            content={"ok": False, "success": False, "message": "Enter a valid email address."},
        )

    generic_response = {
        "ok": True,
        "success": True,
        "message": "If an account exists for this email address, we've sent password reset instructions.",
    }

    # Per-address cap, applied whether or not the address has an account, so
    # nobody can flood someone's inbox with reset emails.
    email_limit = email_send_limit()
    if rl_hit(db, "request-password-reset", "account", normalize_account(reset_in.email), email_limit):
        return _too_many(email_limit)

    user = find_user_by_email(db, reset_in.email)
    if auth_codes_enabled():
        # Auth release: a 6-digit code (then a new password, then every
        # session revoked). The public answer is identical whether the
        # address has a password account, a Google-only account or none.
        unavailable = _codes_unavailable()
        if unavailable is not None:
            return unavailable
        if user is not None and user.password_hash is not None:
            if not rl_hit(db, f"code-send-{auth_codes.RESET_PASSWORD}", "account", normalize_account(user.email),
                          code_send_limit()):
                await run_in_threadpool(_issue_and_send_code, db, user, auth_codes.RESET_PASSWORD)
        elif user is not None and user.google_sub:
            # Google-only: nothing to reset; tell the mailbox owner how to sign in.
            base = APP_BASE_URL or str(request.base_url).rstrip("/")
            await run_in_threadpool(send_google_account_notice_email, to_email=user.email, name=user.name,
                                    login_url=f"{base}/login")
        return {**generic_response, "next": "code", "verification_method": "code",
                "code_ttl_minutes": int(auth_codes.code_ttl().total_seconds() // 60),
                "resend_after": auth_codes.resend_cooldown_seconds()}

    # Only issue/send a reset token for an account that actually has a
    # Zoey password to reset -- a Google-only account (password_hash is
    # None; see backend/models.py) has nothing for this flow to change,
    # and silently skipping it here (while still returning the identical
    # generic response below) keeps Google OAuth completely untouched by
    # this feature, rather than teaching it to grow a Zoey password as a
    # side effect of a reset request.
    if user is not None and user.password_hash is not None:
        await run_in_threadpool(_issue_and_send_password_reset_email, request, db, user)
        # Deliberately not branching the response on whether the send
        # itself succeeded -- same reasoning as resend-verification above.

    return generic_response


@app.post("/api/auth/reset-password")
async def api_auth_reset_password(request: Request, db: Session = Depends(get_db)):
    """Consumes a password-reset token and sets a new password. Does NOT
    issue a session cookie -- consistent with POST /api/auth/signup's own
    documented decision to keep POST /api/login as the single source of
    truth for session issuance; the person is sent back to a normal login
    with their new password, not silently logged in here."""
    limited = _ip_limited(db, "reset-password", request)
    if limited is not None:
        return limited

    try:
        body = await request.json()
    except Exception:
        body = {}

    try:
        reset_in = ResetPasswordIn.model_validate(body)
    except ValidationError as exc:
        # Surface the first validator's message (e.g. "Passwords do not
        # match.", the password-strength message) the same way the
        # frontend's own SignupIn-backed form already expects to read it,
        # rather than a generic 422 -- these are messages the person is
        # meant to see and act on.
        errors = exc.errors()
        message = errors[0]["msg"] if errors else "Enter a valid password."
        if message.startswith("Value error, "):
            message = message[len("Value error, "):]
        return JSONResponse(status_code=422, content={"ok": False, "success": False, "message": message})

    token_hash = hash_token(reset_in.token)
    user = find_user_by_reset_token_hash(db, token_hash)
    # Deliberately indistinguishable, same ambiguity
    # find_user_by_verification_token_hash's own docstring describes:
    # "never existed", "already used and cleared", and "superseded by a
    # newer request" all look identical from here, and all get the same
    # "invalid or expired" response.
    if user is None:
        return JSONResponse(
            status_code=400,
            content={"ok": False, "success": False, "message": "This password reset link is invalid or has expired.", "code": "invalid_or_expired"},
        )

    if is_expired(user.password_reset_expires_at):
        return JSONResponse(
            status_code=400,
            content={"ok": False, "success": False, "message": "This password reset link is invalid or has expired.", "code": "invalid_or_expired"},
        )

    new_hash = hash_password(reset_in.password)
    update_user_password(db, user.id, new_hash)
    clear_password_reset_token(db, user)
    # Phase 3D: completing a mailed reset proves control of the address; an
    # account that was never verified becomes verified with the owner's new
    # password, and registrant-supplied contact data is dropped.
    if claim_unverified_account_after_reset(db, user):
        logger.warning("POST /api/auth/reset-password: unverified account claimed by its mailbox owner (user_id=%s)", user.id)
    # A password change must not leave old sessions (possibly the attacker's)
    # signed in. Phase 3D: the new password hash alone already invalidates
    # every earlier token (`pwv` claim, backend/session_guard.py); with
    # server-side revocation on, the session records are revoked as well.
    if revocation_enabled():
        revoke_all_user_sessions(db, user.id, reason="password_reset")
    # The owner just proved control of the mailbox: lift the cross-IP lockout
    # and this address's own lockout so they can use the new password now.
    reset_account = normalize_account(user.email)
    rl_clear(db, "login", "account", reset_account)
    rl_clear(db, "login", "account-ip", f"{reset_account}|{client_ip(request)}")

    return {"ok": True, "success": True, "message": "Your Zoey Wallet password has been successfully reset."}


# ---------------------------------------------------------------------------
# Auth release (Option B): code endpoints. All answer 404 while
# AUTH_EMAIL_CODES is off, so the Phase 3 baseline is unchanged.
# ---------------------------------------------------------------------------

def _codes_off() -> JSONResponse:
    return JSONResponse(status_code=404, content={"ok": False, "message": "Not found."})


async def _json_body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        return {}
    return body if isinstance(body, dict) else {}


def _first_error(exc: ValidationError, fallback: str) -> str:
    errors = exc.errors()
    message = errors[0]["msg"] if errors else fallback
    return message[len("Value error, "):] if message.startswith("Value error, ") else message


@app.post("/api/auth/resend-verification-code")
async def api_auth_resend_verification_code(request: Request, db: Session = Depends(get_db)):
    """Sends a new signup code. Same generic answer whether or not the
    address has a registration waiting for verification; nothing is sent for
    a verified or Google account. Cooldown, per-address and per-IP limits
    apply in every case."""
    if not auth_codes_enabled():
        return _codes_off()
    unavailable = _codes_unavailable()
    if unavailable is not None:
        return unavailable
    limited = _ip_limited(db, "resend-verification-code", request)
    if limited is not None:
        return limited
    try:
        data = EmailOnlyIn.model_validate(await _json_body(request))
    except ValidationError:
        return JSONResponse(status_code=422, content={"ok": False, "success": False, "message": "Enter a valid email address."})
    account = normalize_account(data.email)
    if rl_hit(db, f"code-send-{auth_codes.VERIFY_EMAIL}", "account", account, code_send_limit()):
        return _too_many(code_send_limit())
    user = find_user_by_email(db, data.email)
    if user is not None and not user.email_verified and user.password_hash is not None:
        await run_in_threadpool(_issue_and_send_code, db, user, auth_codes.VERIFY_EMAIL)   # cooldown refusals are silent
    return {"ok": True, "success": True,
            "message": "If this address has a registration waiting for verification, we've sent a new code.",
            "resend_after": auth_codes.resend_cooldown_seconds()}


@app.post("/api/auth/verify-email-code")
async def api_auth_verify_email_code(request: Request, response: Response, db: Session = Depends(get_db)):
    """Completes a manual signup: email + password + 6-digit code together.

    Requiring the password is what stops an unauthorized registrant's
    password from ever being activated: the registrant knows the password but
    never receives the code; the mailbox owner receives the code but doesn't
    know the registrant's password (they use "Forgot password?" instead,
    which replaces it). Only someone holding both verifies -- and is then
    signed in."""
    if not auth_codes_enabled():
        return _codes_off()
    unavailable = _codes_unavailable()
    if unavailable is not None:
        return unavailable
    limited = _ip_limited(db, "verify-email-code", request)
    if limited is not None:
        return limited
    try:
        data = VerifyEmailCodeIn.model_validate(await _json_body(request))
    except ValidationError as exc:
        return JSONResponse(status_code=422, content={"ok": False, "success": False,
                                                      "message": _first_error(exc, "Check the highlighted fields.")})
    account = normalize_account(data.email)
    limited = _guess_limited(db, request, auth_codes.VERIFY_EMAIL, account)
    if limited is not None:
        return limited

    user = find_user_by_email(db, data.email)
    if user is None or user.password_hash is None:
        verify_password(data.password, _DUMMY_PASSWORD_HASH)      # equal timing
        return _code_failure(auth_codes.INVALID, message=CODE_OR_PASSWORD_MESSAGE)
    if not _password_matches(data.password, user.password_hash):
        return _code_failure(auth_codes.INVALID, message=CODE_OR_PASSWORD_MESSAGE)
    if user.email_verified:
        return JSONResponse(status_code=409, content={
            "ok": False, "success": False, "code": "already_verified",
            "message": "This email address is already verified. Please log in.", "links": SIGNUP_EXISTS_LINKS})

    result = auth_codes.check_code(db, user, auth_codes.VERIFY_EMAIL, data.code, consume=True)
    if result != auth_codes.OK:
        return _code_failure(result, message=CODE_OR_PASSWORD_MESSAGE if result == auth_codes.INVALID else None)

    set_email_verified(db, user)                     # also retires any old verification link
    auth_codes.supersede_all(db, user.id, auth_codes.VERIFY_EMAIL)
    rl_clear(db, f"code-guess-{auth_codes.VERIFY_EMAIL}", "account", account)
    logger.info("POST /api/auth/verify-email-code: email verified by code (user_id=%s)", user.id)
    _start_session(response, db, user, remember=False)
    user_pwv = password_fingerprint(user.password_hash)
    response.set_cookie(
        key=KNOWN_DEVICE_COOKIE, value=known_device_token(account, user_pwv), max_age=KNOWN_DEVICE_DAYS * 86400,
        path="/api/login", httponly=True, samesite="lax",
        secure=os.environ.get("COOKIE_SECURE", "true").lower() != "false",
    )
    return {"ok": True, "success": True, "verified": True, "message": "Your email is verified.",
            "redirect": "/dashboard", "user": {"name": user.name, "email": user.email}}


@app.post("/api/auth/verify-reset-code")
async def api_auth_verify_reset_code(request: Request, db: Session = Depends(get_db)):
    """Password recovery step 2: checks the code without using it up, so the
    page can move on to "choose a new password". A wrong guess uses one of
    the code's attempts and the address's and IP's guess budgets. Same
    answer for an unknown address as for a wrong code."""
    if not auth_codes_enabled():
        return _codes_off()
    unavailable = _codes_unavailable()
    if unavailable is not None:
        return unavailable
    limited = _ip_limited(db, "verify-reset-code", request)
    if limited is not None:
        return limited
    try:
        data = VerifyResetCodeIn.model_validate(await _json_body(request))
    except ValidationError as exc:
        return JSONResponse(status_code=422, content={"ok": False, "success": False,
                                                      "message": _first_error(exc, "Enter the 6-digit code from your email.")})
    account = normalize_account(data.email)
    limited = _guess_limited(db, request, auth_codes.RESET_PASSWORD, account)
    if limited is not None:
        return limited
    user = find_user_by_email(db, data.email)
    if user is None or user.password_hash is None:
        return _code_failure(auth_codes.INVALID)
    result = auth_codes.check_code(db, user, auth_codes.RESET_PASSWORD, data.code, consume=False)
    if result != auth_codes.OK:
        return _code_failure(result)
    return {"ok": True, "success": True, "message": "Code confirmed. Choose a new password."}


@app.post("/api/auth/reset-password-with-code")
async def api_auth_reset_password_with_code(request: Request, db: Session = Depends(get_db)):
    """Password recovery step 3: code + new password. The code is consumed
    atomically (one winner under concurrency); then the password is replaced,
    every outstanding code and legacy reset link is retired, an unverified
    registration is claimed by its mailbox owner (registrant data dropped),
    and every session is revoked. No session is issued here: the person
    signs in with the new password."""
    if not auth_codes_enabled():
        return _codes_off()
    unavailable = _codes_unavailable()
    if unavailable is not None:
        return unavailable
    limited = _ip_limited(db, "reset-password-with-code", request)
    if limited is not None:
        return limited
    try:
        data = ResetPasswordWithCodeIn.model_validate(await _json_body(request))
    except ValidationError as exc:
        return JSONResponse(status_code=422, content={"ok": False, "success": False,
                                                      "message": _first_error(exc, "Enter a valid password.")})
    account = normalize_account(data.email)
    limited = _guess_limited(db, request, auth_codes.RESET_PASSWORD, account)
    if limited is not None:
        return limited
    user = find_user_by_email(db, data.email)
    if user is None or user.password_hash is None:
        return _code_failure(auth_codes.INVALID)
    result = auth_codes.check_code(db, user, auth_codes.RESET_PASSWORD, data.code, consume=True)
    if result != auth_codes.OK:
        return _code_failure(result)

    update_user_password(db, user.id, hash_password(data.password))
    db.refresh(user)
    clear_password_reset_token(db, user)
    auth_codes.supersede_all(db, user.id)
    if claim_unverified_account_after_reset(db, user):
        logger.warning("POST /api/auth/reset-password-with-code: unverified account claimed by its mailbox owner "
                       "(user_id=%s)", user.id)
    # The new password hash already invalidates every earlier token (pwv claim);
    # with server-side revocation on, the session records are revoked too.
    if revocation_enabled():
        revoke_all_user_sessions(db, user.id, reason="password_reset")
    rl_clear(db, "login", "account", account)
    rl_clear(db, "login", "account-ip", f"{account}|{client_ip(request)}")
    rl_clear(db, f"code-guess-{auth_codes.RESET_PASSWORD}", "account", account)
    return {"ok": True, "success": True, "message": "Your Zoey Wallet password has been successfully reset.",
            "redirect": "/login"}


@app.post("/api/auth/google")
async def api_auth_google(request: Request, response: Response, db: Session = Depends(get_db)):
    """"Continue with Google" -- verifies the credential Google's Identity
    Services JS library handed the frontend (backend/google_auth.py does
    the actual signature/issuer/audience/expiry verification), then finds
    or creates the matching Zoey user and issues the SAME kind of session
    cookie /api/login and /api/auth/signup already issue -- there is no
    separate "Google session" system.

    Account matching, in order (see backend/database.py for each):
      1. An existing user already linked to this exact Google account
         (google_sub) -- the common case for a returning Google user.
      2. An existing email/password account whose email matches Google's
         OWN VERIFIED email claim -- linked (not duplicated). Never linked on
         an unverified Google email claim (checked below).
           a. account email already verified: link_google_identity, the
              existing password keeps working;
           b. account email never verified (Phase 3D): anyone could have
              registered it, so claim_unverified_account_for_google discards
              its password and profile data, and earlier sessions die with
              it -- the Google-verified owner gets a clean, Google-only
              account.
      3. Otherwise, a brand-new Google-only account (no Zoey password).
    """
    limited = _ip_limited(db, "google-auth", request)
    if limited is not None:
        return limited

    try:
        body = await request.json()
    except Exception:
        body = {}

    try:
        google_in = GoogleAuthIn.model_validate(body)
    except ValidationError:
        return JSONResponse(
            status_code=422,
            content={"ok": False, "success": False, "message": "We couldn't complete Google sign-in. Please try again."},
        )

    try:
        identity = verify_google_id_token(google_in.credential)
    except GoogleAuthError as exc:
        # The specific reason (bad signature, wrong audience, expired,
        # server not configured, package missing) is for server-side logs
        # only -- the user only ever sees the one generic message, same
        # posture as backend/email_sender.py's SMTP errors.
        logger.warning("POST /api/auth/google: verification failed: %s", exc)
        return JSONResponse(
            status_code=401,
            content={"ok": False, "success": False, "message": "We couldn't complete Google sign-in. Please try again."},
        )

    if not identity.email_verified:
        # Google itself is telling us it cannot vouch for this address --
        # never create or link an account off the back of that. This is
        # rare in practice (most Google accounts have a verified email),
        # but the one case this actually protects against is real: linking
        # or creating a Zoey account on an email Google won't stand behind.
        logger.warning("POST /api/auth/google: Google reported email_verified=False for sub=%s", identity.sub)
        return JSONResponse(
            status_code=401,
            content={
                "ok": False,
                "success": False,
                "message": "Google couldn't verify your email address. Try signing up with email and password instead.",
            },
        )

    user = find_user_by_google_sub(db, identity.sub)
    if user is None:
        existing_by_email = find_user_by_email(db, identity.email)
        try:
            if existing_by_email is not None and existing_by_email.google_sub and existing_by_email.google_sub != identity.sub:
                # Phase 3D: this address already belongs to a DIFFERENT Google
                # account (e.g. a Workspace address deleted and re-issued to
                # someone else). Never silently re-point the account at the
                # new Google identity -- that would hand it to whoever holds
                # the address now. The owner can still use their password.
                logger.warning("POST /api/auth/google: email matches user_id=%s already linked to another Google account; "
                               "refused", existing_by_email.id)
                return JSONResponse(
                    status_code=401,
                    content={"ok": False, "success": False, "message": "We couldn't complete Google sign-in. Please try again."},
                )
            if existing_by_email is not None and existing_by_email.email_verified:
                # Verified email/password account: its password was set by
                # someone who proved control of this mailbox -- keep it.
                user = link_google_identity(db, existing_by_email, identity.sub)
            elif existing_by_email is not None:
                # Phase 3D: never-verified account. Whoever registered it may
                # not own this address (pre-registration attack), so nothing
                # they set is kept: see claim_unverified_account_for_google.
                user = claim_unverified_account_for_google(
                    db, existing_by_email, google_sub=identity.sub, name=identity.name)
                if revocation_enabled():
                    revoke_all_user_sessions(db, user.id, reason="account_claimed")
                logger.warning("POST /api/auth/google: unverified email/password account claimed by its "
                               "Google-verified owner; untrusted password and profile data discarded (user_id=%s)", user.id)
            else:
                user = create_google_user(db, email=identity.email, name=identity.name, google_sub=identity.sub)
        except IntegrityError:
            # Rare race: two concurrent Google sign-ins for the same brand
            # new account, or a google_sub that got linked elsewhere a
            # moment ago. Roll back and re-read rather than guessing.
            db.rollback()
            user = find_user_by_google_sub(db, identity.sub)
            if user is None:
                logger.exception("POST /api/auth/google: IntegrityError with no resolvable user for sub=%s", identity.sub)
                return JSONResponse(
                    status_code=401,
                    content={"ok": False, "success": False, "message": "We couldn't complete Google sign-in. Please try again."},
                )

    _start_session(response, db, user, remember=True)

    return {
        "ok": True,
        "success": True,
        "message": "Signed in with Google.",
        "user": {"name": user.name, "email": user.email},
    }


@app.post("/api/login")
async def api_login(request: Request, response: Response, db: Session = Depends(get_db)):
    limited = _ip_limited(db, "login", request)
    if limited is not None:
        return limited

    try:
        body = await request.json()
    except Exception:
        body = {}

    try:
        login_in = LoginIn.model_validate(body)
    except ValidationError:
        return JSONResponse(
            status_code=422,
            content={"ok": False, "success": False, "message": "Enter a valid email and password."},
        )

    # Phase 3D: attempts are also capped per account -- per account+IP, and
    # across all IPs (that one is waived for a browser that has signed in to
    # this account before, so nobody can lock the owner out). Counted
    # atomically BEFORE the password is checked, deciding on the returned
    # count, so parallel requests can't all slip through. Applied the same
    # way to emails with and without an account. See backend/rate_limit.py.
    account = normalize_account(login_in.email)
    user = find_user_by_email(db, login_in.email)
    user_pwv = password_fingerprint(user.password_hash) if user is not None and user.password_hash else None
    ip = client_ip(request)
    account_ip_key = f"{account}|{ip}"
    over = False
    if ip != "unknown":   # a shared "unknown" bucket would let one client lock out everyone
        over = rl_hit(db, "login", "account-ip", account_ip_key, account_failure_limit())
    if not is_known_device(request.cookies.get(KNOWN_DEVICE_COOKIE), account, user_pwv):
        over = rl_hit(db, "login", "account", account, account_global_limit()) or over
    if over:
        return _too_many(account_failure_limit())

    # Same generic message whether the email doesn't exist or the password
    # is wrong — never reveal which one it was (that would let an attacker
    # enumerate real accounts by trying emails one at a time).
    generic_failure = JSONResponse(
        status_code=401,
        content={"ok": False, "success": False, "message": "Incorrect email or password."},
    )
    if user is None or user.password_hash is None:
        verify_password(login_in.password, _DUMMY_PASSWORD_HASH)   # equal timing
        return generic_failure
    if not _password_matches(login_in.password, user.password_hash):
        return generic_failure

    # Email/password accounts must verify their address before they can
    # authenticate into the dashboard -- checked only AFTER the password
    # has already been confirmed correct (so this can never be used to
    # probe which emails have Zoey accounts; someone who doesn't already
    # know the password sees the same generic "Incorrect email or
    # password." above, same as always). This does not apply to Google
    # sign-in at all: POST /api/auth/google never calls this function, and
    # every Google-authenticated account already starts email_verified=True
    # the moment it's created/linked (see backend/database.py's
    # create_google_user / link_google_identity).
    completed_verification = False
    if not user.email_verified:
        # Phase 3D: an unverified account is verified only when the person
        # who knows the password is also the one who opened the emailed link
        # (confirmation cookie in this browser). A registrant who doesn't
        # control the mailbox never gets past this; an owner who clicked the
        # link but doesn't know the registrant's password never gets here.
        if not confirms_verification(request.cookies.get(VERIFY_CONFIRM_COOKIE), user) and auth_codes_enabled():
            # Auth release: the correct password alone never verifies. A code
            # is (re)sent to the mailbox -- respecting the cooldown and the
            # per-address send limit -- and the page moves to the code step.
            resend_after = auth_codes.resend_cooldown_seconds()
            if table_available("auth_codes") and not rl_hit(
                    db, f"code-send-{auth_codes.VERIFY_EMAIL}", "account", account, code_send_limit()):
                _, resend_after = await run_in_threadpool(_issue_and_send_code, db, user, auth_codes.VERIFY_EMAIL)
            return JSONResponse(status_code=403, content={
                "ok": False, "success": False, "code": "verification_required", "verification_method": "code",
                "message": VERIFY_BY_CODE_MESSAGE, "resend_after": resend_after})
        if not confirms_verification(request.cookies.get(VERIFY_CONFIRM_COOKIE), user):
            return JSONResponse(
                status_code=403,
                content={
                    "ok": False,
                    "success": False,
                    "message": VERIFY_FIRST_MESSAGE,
                },
            )
        set_email_verified(db, user)
        completed_verification = True
        logger.info("POST /api/login: email verification completed by sign-in (user_id=%s)", user.id)

    # Clears this address's counter only. The cross-IP counter is left to
    # age out, so the owner signing in can't reset an ongoing attack's count.
    rl_clear(db, "login", "account-ip", account_ip_key)
    _start_session(response, db, user, remember=login_in.remember)
    if completed_verification:
        response.delete_cookie(VERIFY_CONFIRM_COOKIE, path="/api/login", httponly=True, samesite="lax",
                               secure=os.environ.get("COOKIE_SECURE", "true").lower() != "false")
    response.set_cookie(
        key=KNOWN_DEVICE_COOKIE, value=known_device_token(account, user_pwv), max_age=KNOWN_DEVICE_DAYS * 86400,
        path="/api/login", httponly=True, samesite="lax",
        secure=os.environ.get("COOKIE_SECURE", "true").lower() != "false",
    )

    # Deliberately excludes password_hash and the internal integer id —
    # only what the frontend actually needs to render (name, email).
    return {"ok": True, "success": True, "message": "Logged in successfully.", "user": {"name": user.name, "email": user.email}}


# Identity responses must never be stored by a browser or shared cache: a
# cached /api/me would show the previous person's name after a logout/login
# on a shared machine.
_NO_STORE = {"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"}


def _clear_session_cookie(response: Response) -> None:
    """Same attributes the cookie was set with (see _set_session_cookie), so
    every browser matches and removes it."""
    response.delete_cookie(
        COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=os.environ.get("COOKIE_SECURE", "true").lower() != "false",
    )


def _not_signed_in(*, clear_cookie: bool = False) -> JSONResponse:
    resp = JSONResponse(status_code=401, content={"ok": False, "message": "Not signed in."}, headers=_NO_STORE)
    if clear_cookie:
        _clear_session_cookie(resp)
    return resp


def _current_user(db: Session, claims: dict):
    """The database row behind a verified session, or None if the token's
    subject is malformed or the account no longer exists."""
    try:
        user_id = int(claims["sub"])
    except (KeyError, TypeError, ValueError):
        return None
    return get_user_by_id(db, user_id)


@app.post("/api/logout")
def api_logout(response: Response, zw_session: str | None = Cookie(default=None), db: Session = Depends(get_db)) -> dict:
    """Removes the cookie from this browser and, when SESSION_REVOCATION_ENABLED,
    revokes the server-side session so a copy of the token stops working too.
    Idempotent: no cookie, an expired token or an already-revoked session all
    still answer 200."""
    if revocation_enabled():
        claims = decode_access_token(zw_session)
        session_id = claims.get("sid") if claims else None
        if session_id:
            revoke_user_session(db, hash_session_id(session_id), reason="logout")
    _clear_session_cookie(response)
    response.headers.update(_NO_STORE)
    return {"ok": True, "success": True}


@app.get("/api/me")
def api_me(claims: dict | None = Depends(get_current_claims), db: Session = Depends(get_db),
           zw_session: str | None = Cookie(default=None)):
    """Who is signed in, for the dashboard header, Profile and Settings.

    Expired, tampered or missing cookie -> 401 (decode_access_token returns
    None). A valid token whose account has since been deleted -> 401 and the
    stale cookie is cleared, so the browser stops presenting it. Otherwise
    the CURRENT database row is used (a rename shows immediately), shaped by
    backend/profile.build_me_payload -- which never includes ids, hashes,
    tokens, google_sub, phone or interests."""
    if claims is None:
        # A cookie was sent but refused (expired, revoked, password changed,
        # account deleted): tell the browser to drop it.
        return _not_signed_in(clear_cookie=bool(zw_session))
    user = _current_user(db, claims)
    if user is None:
        return _not_signed_in(clear_cookie=True)
    return JSONResponse(content={"ok": True, "user": build_me_payload(user, claims)}, headers=_NO_STORE)


@app.get("/api/dashboard")
def api_dashboard(claims: dict | None = Depends(get_current_claims), db: Session = Depends(get_db),
                  zw_session: str | None = Cookie(default=None)):
    """Returns the CURRENTLY AUTHENTICATED user's own dashboard data --
    never a shared/demo fixture. Identity comes only from the signed
    session cookie's claims (get_current_claims) -- never from anything
    the browser could supply directly -- so this can never return one
    user's data to a different user. See backend/dashboard_data.py for
    why every financial figure here is either real (queried from Neon) or
    honestly zero/empty; DriveWealth is not integrated yet, so nothing
    here is invented.
    """
    if claims is None:
        return _not_signed_in(clear_cookie=bool(zw_session))
    # Phase 3B: resolve the account the same way GET /api/me does, so a
    # malformed `sub` or a since-deleted account gets a 401 (and its stale
    # cookie cleared) instead of an empty-but-200 dashboard.
    user = _current_user(db, claims)
    if user is None:
        return _not_signed_in(clear_cookie=True)
    return JSONResponse(content=jsonable_encoder({"ok": True, "data": get_dashboard_data(db, user.id)}), headers=_NO_STORE)


# ---------------------------------------------------------------------------
# Local-dev-only static routes (see module docstring — unused in production)
# ---------------------------------------------------------------------------

def _serve(filename: str) -> FileResponse:
    return FileResponse(PROJECT_ROOT / filename)


@app.get("/")
def serve_index():
    return _serve("index.html")


@app.get("/login")
def serve_login(claims: dict | None = Depends(get_current_claims)):
    if claims is not None:
        return Response(status_code=302, headers={"Location": "/dashboard"})
    return _serve("login.html")


@app.get("/dashboard")
def serve_dashboard(claims: dict | None = Depends(get_current_claims)):
    if claims is None:
        return Response(status_code=302, headers={"Location": "/login"})
    return _serve("dashboard.html")


@app.get("/app")
def serve_app(claims: dict | None = Depends(get_current_claims)):
    """Development only: the new seven-module Zoey Wallet dashboard (app.html),
    signed in through the existing login page and the real auth endpoints
    (/api/me, /api/logout). Same server-side guard as /dashboard. Not
    reachable in production: vercel.json has no rewrite for /app, and adding
    one is a separate, approved step. Portfolio, funding, conversion and
    brokerage figures in app.html are simulated until those services exist."""
    if claims is None:
        return Response(status_code=302, headers={"Location": "/login", **_NO_STORE})
    resp = _serve("app.html")
    resp.headers.update(_NO_STORE)
    return resp


# forgot-password.html / reset-password.html are plain static files (like
# contact.html/legal.html, which also have no route here and no
# vercel.json rewrite) -- served directly by Vercel's static host in
# production by filename, with these two routes existing purely for local
# `uvicorn api.index:app --reload` convenience, same as serve_login /
# serve_dashboard above are for login.html / dashboard.html. Unlike those
# two, no auth-based redirect applies here -- the recovery flow must stay
# reachable whether or not someone currently has a session cookie.
@app.get("/forgot-password.html")
def serve_forgot_password():
    return _serve("forgot-password.html")


@app.get("/reset-password.html")
def serve_reset_password():
    return _serve("reset-password.html")


_assets_dir = PROJECT_ROOT / "assets"
if _assets_dir.is_dir():
    app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")
