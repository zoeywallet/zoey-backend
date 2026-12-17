"""
Database access layer — every database operation the app is allowed to
perform lives here, as an explicitly-named function. Nothing outside this
file ever writes raw SQL or touches a SQLAlchemy Session directly.

This is a deliberate reaction to the exact bug that broke the previous
deployment: server.js called `db.listUsers()`, a function that had never
been defined anywhere in db.js. Because JavaScript doesn't check at
"compile time" that a function exists, that typo only surfaced when a real
request hit it in production, as a crash. Python doesn't fully save you
from that (it's not statically typed either at runtime), but by keeping
every DB operation as one clearly-named, single-purpose function in one
file, it becomes trivial to `grep` for a name before calling it, and the
test suite (tests/test_api.py) exercises every one of them.

Functions defined here:
    create_user(db, email, name, password_hash, phone=None, interests=None)
    find_user_by_email(db, email)
    get_user_by_id(db, user_id)
    update_user_password(db, user_id, password_hash)
    list_users(db)
    find_user_by_google_sub(db, google_sub)
    create_google_user(db, email, name, google_sub)
    link_google_identity(db, user, google_sub)
    set_email_verification_token(db, user, token_hash, expires_at)
    find_user_by_verification_token_hash(db, token_hash)
    set_email_verified(db, user)
    create_lead(db, name, email, phone, interest, country, country_code, source)
    list_leads(db, limit, offset)
    count_leads(db)
    get_brokerage_account_for_user(db, user_id)
    list_cash_balances(db, brokerage_account_id)
    list_positions(db, brokerage_account_id)

Every one of these takes a SQLAlchemy `Session` as its first argument
(conventionally named `db`) — see get_db() below for where that comes from.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import create_engine, delete, func, inspect, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from backend.models import (
    AuthCode,
    AuthRateLimit,
    Base,
    BrokerageAccount,
    CashBalance,
    Lead,
    MarketTickerCache,
    MarketTickerCreditLog,
    Position,
    User,
    UserSession,
)
from backend.session_store import revocation_enabled


def rate_limit_store() -> str:
    """'database' or 'memory' (default). Read at call time. See backend/rate_limit.py."""
    return "database" if os.environ.get("RATE_LIMIT_STORE", "memory").strip().lower() == "database" else "memory"

# ---------------------------------------------------------------------------
# Engine setup
# ---------------------------------------------------------------------------
#
# DATABASE_URL controls everything:
#
#   - Not set at all (local dev, zero setup)
#       -> falls back to a SQLite file (./local.db) next to the project.
#          Fine for developing on your own laptop. NOT used in production —
#          Vercel's filesystem is read-only outside of /tmp, and /tmp is
#          wiped between invocations, so SQLite there would silently lose
#          data (or corrupt under concurrent requests). This is exactly the
#          "assume a persistent SQLite database inside the Vercel deployment
#          filesystem" mistake the migration spec called out to avoid.
#
#   - Set to a real Postgres URL (production, i.e. on Vercel)
#       e.g. postgresql+psycopg://user:password@host:5432/dbname
#       Any managed Postgres works: Vercel Postgres / Neon / Supabase all
#       hand you a connection string in this shape. Set it as an
#       environment variable in the Vercel project settings — never commit
#       it to the repo.
#
# SQLAlchemy's engine is what actually knows how to talk to either database
# through the *same* Python code above (backend/database.py never needs an
# `if postgres: ... else: ...` branch) — that's the whole point of using an
# ORM/Core layer instead of hand-rolling sqlite3 vs. psycopg calls.

DATABASE_URL = os.environ.get("DATABASE_URL") or "sqlite:///./local.db"

# RC-auth-2: staging-only database target guard. Opt-in: inactive unless DATABASE_EXPECTED_ENDPOINT is set, so
# production behaviour is unchanged. When set (staging: ep-billowing-wind-avrrml2g), this module refuses to load --
# before any engine or connection exists, so before any database read or write -- unless DATABASE_URL is a
# postgresql:// URI for exactly that Neon endpoint (pooled or direct host on *.neon.tech), database
# DATABASE_EXPECTED_NAME (default neondb), sslmode require/verify-ca/verify-full, and no host/hostaddr/port/options/
# service overrides. The production endpoint is refused outright whenever the guard is on.
_PRODUCTION_ENDPOINT = "ep-bitter-credit-avt4jkt2"
_EXPECTED_ENDPOINT = os.environ.get("DATABASE_EXPECTED_ENDPOINT", "").strip().lower()
if _EXPECTED_ENDPOINT:
    _raw = os.environ.get("DATABASE_URL", "").strip()
    try:
        _u = make_url("postgresql://" + _raw.split("://", 1)[1]) if _raw.split("://", 1)[0] in ("postgres", "postgresql") else None
    except Exception:  # noqa: BLE001
        _u = None
    _host = ((_u.host if _u is not None else "") or "").lower()
    _label = _host.split(".", 1)[0]
    _endpoint = _label[: -len("-pooler")] if _label.endswith("-pooler") else _label
    if not (_u is not None and _host.endswith(".neon.tech") and _endpoint == _EXPECTED_ENDPOINT
            and _EXPECTED_ENDPOINT != _PRODUCTION_ENDPOINT and _PRODUCTION_ENDPOINT not in _raw.lower()
            and _u.database == (os.environ.get("DATABASE_EXPECTED_NAME", "").strip() or "neondb")
            and _u.query.get("sslmode") in ("require", "verify-ca", "verify-full")
            and not ({"host", "hostaddr", "port", "options", "service"} & set(_u.query))):
        raise RuntimeError("DATABASE_URL is not the expected database target (DATABASE_EXPECTED_ENDPOINT); refusing "
                           "to start. No connection was made.")

# Vercel's Neon integration (and most managed-Postgres providers) hand back
# DATABASE_URL in Postgres' own native URI form -- "postgres://..." or bare
# "postgresql://..." -- not SQLAlchemy's dialect+driver spelling. SQLAlchemy
# resolves the driver from the URL scheme the moment create_engine() is
# called, so left as-is this fails immediately at import time: "postgres://"
# isn't a dialect SQLAlchemy knows at all, and bare "postgresql://" defaults
# to the psycopg2 driver, which isn't installed (this project uses psycopg 3
# -- see requirements.txt). Rewriting just the scheme/driver here -- leaving
# the host, credentials, database name, and query string (e.g. Neon's
# ?sslmode=require) untouched -- points SQLAlchemy at the psycopg 3 driver
# that's actually installed, without touching DATABASE_URL itself as Vercel
# set it.
if DATABASE_URL.startswith("postgres://") or DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = make_url(DATABASE_URL).set(drivername="postgresql+psycopg").render_as_string(hide_password=False)

_connect_args = {}
_engine_kwargs: dict = {}
if DATABASE_URL.startswith("sqlite"):
    # SQLite's default driver refuses to share a connection across threads;
    # FastAPI/Starlette can (and does) run request handlers on different
    # worker threads, so this flag is required for local dev to work at all.
    _connect_args["check_same_thread"] = False
elif DATABASE_URL.startswith("postgresql+psycopg://"):
    # Vercel's Neon integration hands back a *pooled* connection string
    # (PgBouncer, in transaction-pooling mode). psycopg 3 uses server-side
    # prepared statements by default, but a transaction-pooling PgBouncer
    # can route consecutive statements from the same "prepared" session to
    # different backend Postgres connections -- the prepared statement isn't
    # there on the connection PgBouncer picks next, which surfaces as
    # errors like "prepared statement ... does not exist" or
    # "DuplicatePreparedStatement". Setting prepare_threshold=None tells
    # psycopg to never promote a statement to a server-side prepared one,
    # which is the documented fix for using psycopg 3 behind a
    # transaction-pooling PgBouncer (i.e. Neon's pooled DATABASE_URL).
    _connect_args["prepare_threshold"] = None

    # Vercel's Python runtime sometimes reuses a "warm" function instance
    # (and therefore this same module-level `engine`) across multiple
    # invocations, minutes apart. SQLAlchemy's default pool (QueuePool)
    # would then hand a *previously opened* connection back to a later
    # request -- but Neon (and/or the PgBouncer pooler in front of it)
    # closes idle server-side connections after its own timeout, so that
    # reused connection's TLS session is already dead by the time the next
    # request tries to use it. That's exactly this bug's traceback:
    # "psycopg.OperationalError: consuming input failed: SSL connection
    # has been closed unexpectedly", raised the moment a stale pooled
    # connection is reused.
    #
    # NullPool makes every checkout open a brand-new physical connection
    # and closes it again as soon as the request finishes -- nothing is
    # ever kept alive (or reused) between invocations, so there is no
    # stale connection left for a later request to trip over. This is the
    # standard fix for SQLAlchemy + Postgres on serverless platforms.
    #
    # pool_pre_ping adds a second, cheaper line of defense: right before a
    # connection is handed out, SQLAlchemy pings it with a trivial query
    # and transparently reconnects if that fails (e.g. Neon's compute
    # briefly suspending/resuming mid-request), instead of surfacing the
    # error to the caller. With NullPool every connection is already new,
    # so this mostly matters for that suspend/resume edge case, not for
    # the stale-reuse bug above -- but it's a cheap, appropriate safety
    # net on top of NullPool, not a replacement for it.
    _engine_kwargs["poolclass"] = NullPool
    _engine_kwargs["pool_pre_ping"] = True

engine = create_engine(DATABASE_URL, connect_args=_connect_args, future=True, **_engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def auth_codes_enabled() -> bool:
    """AUTH_EMAIL_CODES=true switches manual signup verification and password
    recovery to 6-digit emailed codes (backend/auth_codes.py). Off by default:
    the code can be deployed first and the switch flipped only after the
    auth_codes migration has been applied. Read at call time."""
    return os.environ.get("AUTH_EMAIL_CODES", "false").strip().lower() == "true"


def schema_management_mode() -> str:
    """'auto' or 'verify'. Auth release: application startup must never
    silently change a production schema.

      auto   -- init_db() creates missing tables/columns (the historical
                behaviour). The default ONLY for a local SQLite database.
      verify -- init_db() changes nothing; it inspects the schema read-only and
                logs any table the enabled features need but which is missing.
                The default for every other database (Neon/Postgres), so new
                tables arrive only through the reviewed SQL files in
                migrations/. SCHEMA_MANAGEMENT=auto overrides this explicitly
                (e.g. a disposable test database)."""
    raw = os.environ.get("SCHEMA_MANAGEMENT", "").strip().lower()
    if raw in ("auto", "verify"):
        return raw
    return "auto" if engine.dialect.name == "sqlite" else "verify"


def _optional_tables_enabled() -> dict[str, bool]:
    return {
        UserSession.__tablename__: revocation_enabled(),
        AuthRateLimit.__tablename__: rate_limit_store() == "database",
        AuthCode.__tablename__: auth_codes_enabled(),
    }


_schema_report: dict = {}


def schema_report() -> dict:
    """What the last init_db() found (mode, missing tables). Used by tests and
    by features that must fail closed when their table is absent."""
    return dict(_schema_report)


def table_available(name: str) -> bool:
    missing = _schema_report.get("missing")
    return missing is None or name not in missing


def init_db() -> None:
    """Prepare the schema at cold start.

    'auto' mode (local SQLite): create missing tables (CREATE TABLE IF NOT
    EXISTS semantics) and the historical _ensure_* columns, as before.
    Optional tables are only created while their feature is switched on:
    user_sessions (SESSION_REVOCATION_ENABLED, Phase 3C), auth_rate_limits
    (RATE_LIMIT_STORE=database, Phase 3D), auth_codes (AUTH_EMAIL_CODES).

    'verify' mode (Postgres/Neon by default): NO DDL at all. Read-only
    inspection only; anything missing is logged and reported through
    schema_report(), and the features that need it fail closed."""
    optional = _optional_tables_enabled()
    wanted = [t for t in Base.metadata.sorted_tables if optional.get(t.name, True)]
    mode = schema_management_mode()
    _schema_report.clear()
    _schema_report["mode"] = mode
    if mode == "auto":
        Base.metadata.create_all(bind=engine, tables=wanted)
        _ensure_user_columns()
        _ensure_google_and_verification_columns()
        _ensure_password_reset_columns()
        _schema_report["missing"] = []
        return
    try:
        existing = set(inspect(engine).get_table_names())
    except Exception as exc:   # noqa: BLE001 -- never crash the import on a transient DB error
        logging.getLogger("zoey.schema").error("schema verify: could not inspect database (%s)", exc.__class__.__name__)
        _schema_report["missing"] = None
        return
    missing = sorted(t.name for t in wanted if t.name not in existing)
    _schema_report["missing"] = missing
    for name in missing:
        logging.getLogger("zoey.schema").error(
            "schema verify: table %r is required by an enabled feature but does not exist; "
            "apply its migration in migrations/ (startup never creates it)", name)


def _ensure_user_columns() -> None:
    """Adds the `phone` and `interests` columns to an ALREADY-EXISTING
    `users` table if they aren't there yet.

    create_all() above only issues CREATE TABLE IF NOT EXISTS -- it never
    alters a table that already exists. These two columns were added to
    the User model alongside the self-serve signup flow (POST
    /api/auth/signup), after Neon's `users` table had already been created
    by an earlier deployment, so a plain create_all() would silently never
    add them. This is a small, additive, non-destructive ALTER TABLE that
    only runs when a column is actually missing -- it never touches
    existing rows, the `leads` table, or drops/recreates anything."""
    inspector = inspect(engine)
    if "users" not in inspector.get_table_names():
        # Table doesn't exist yet -- create_all() just created it (with
        # these columns already included via the model), so there's
        # nothing to add.
        return
    existing_columns = {col["name"] for col in inspector.get_columns("users")}
    for column_name in ("phone", "interests"):
        if column_name in existing_columns:
            continue
        with engine.begin() as conn:
            conn.execute(text(f"ALTER TABLE users ADD COLUMN {column_name} VARCHAR(200)"))


def _ensure_google_and_verification_columns() -> None:
    """Adds the Google sign-in + email verification columns to an
    ALREADY-EXISTING `users` table if they aren't there yet -- the same
    additive, non-destructive pattern as `_ensure_user_columns` above, run
    right after it. Never touches existing rows beyond backfilling the new
    columns themselves, never touches `leads`, never drops/recreates
    anything.

    Two things here need more care than a plain `ADD COLUMN`:

    1. `email_verified` is backfilled to TRUE for every row that already
       exists at the moment this migration runs. That is deliberate, not
       an oversight: those are real accounts created under the OLD signup
       flow, before email verification existed at all, and none of them
       ever got a verification email to click. Treating them as verified
       (rather than suddenly locking real people out of accounts they've
       already been using) is the safe default -- see backend/models.py's
       User.email_verified docstring. Only accounts created AFTER this
       migration, through the new signup flow, start out False (that
       value comes from the ORM's own insert, not from this column's
       database-level default, which only matters for the backfill and
       for any row inserted by raw SQL outside the ORM).

    2. `password_hash` drops its NOT NULL constraint, because a Google-only
       account (see backend/models.py) is never given one. Postgres can do
       this with a plain ALTER TABLE ... ALTER COLUMN. SQLite cannot --
       there is no ALTER COLUMN at all, so the only way to drop a NOT NULL
       constraint is SQLite's own documented rebuild pattern (new table,
       copy rows, drop old, rename) -- see `_sqlite_make_password_hash_nullable`
       below. This matters even for a "disposable" local dev database: a
       developer who already has a local.db from BEFORE this feature was
       added would otherwise hit a NOT NULL crash the first time a
       Google-only account is created locally, which is exactly the
       scenario the user's own "test locally first" requirement needs to
       actually work.
    """
    inspector = inspect(engine)
    if "users" not in inspector.get_table_names():
        return

    dialect = engine.dialect.name  # "sqlite" or "postgresql"
    existing_columns = {col["name"] for col in inspector.get_columns("users")}

    if "google_sub" not in existing_columns:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE users ADD COLUMN google_sub VARCHAR(255)"))
    # A UNIQUE index (rather than a UNIQUE column constraint added via a
    # separate ALTER) so this is one statement that works the same way on
    # both dialects, and so multiple rows with google_sub=NULL (i.e. every
    # email/password account that never used Google) don't conflict with
    # each other -- both Postgres and SQLite treat NULL as distinct from
    # every other NULL in a unique index.
    existing_indexes = {ix["name"] for ix in inspector.get_indexes("users")}
    if "ix_users_google_sub_unique" not in existing_indexes:
        with engine.begin() as conn:
            conn.execute(text("CREATE UNIQUE INDEX ix_users_google_sub_unique ON users (google_sub)"))

    if "auth_provider" not in existing_columns:
        with engine.begin() as conn:
            # Every row that already exists was, definitionally, created
            # through the email/password flow (Google sign-in is what
            # this migration is adding), so backfilling 'email' here is
            # simply the true, correct value for those rows -- not a
            # policy choice like email_verified below.
            conn.execute(text("ALTER TABLE users ADD COLUMN auth_provider VARCHAR(20) NOT NULL DEFAULT 'email'"))

    if "email_verified" not in existing_columns:
        with engine.begin() as conn:
            if dialect == "postgresql":
                conn.execute(text("ALTER TABLE users ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT true"))
            else:
                # SQLite has no native BOOLEAN type -- it stores 0/1 via
                # integer affinity, which is exactly what SQLAlchemy's
                # Boolean type already reads/writes for this dialect.
                conn.execute(text("ALTER TABLE users ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT 1"))

    if "email_verify_token_hash" not in existing_columns:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE users ADD COLUMN email_verify_token_hash VARCHAR(64)"))

    if "email_verify_expires_at" not in existing_columns:
        with engine.begin() as conn:
            column_type = "TIMESTAMP WITH TIME ZONE" if dialect == "postgresql" else "DATETIME"
            conn.execute(text(f"ALTER TABLE users ADD COLUMN email_verify_expires_at {column_type}"))

    password_hash_col = next((c for c in inspector.get_columns("users") if c["name"] == "password_hash"), None)
    if password_hash_col is not None and not password_hash_col["nullable"]:
        if dialect == "postgresql":
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL"))
        else:
            _sqlite_make_password_hash_nullable()


def _ensure_password_reset_columns() -> None:
    """Adds the "Forgot password?" reset-token columns to an
    ALREADY-EXISTING `users` table if they aren't there yet -- the same
    additive, non-destructive ALTER TABLE pattern as
    `_ensure_google_and_verification_columns` above (which this mirrors
    for email_verify_token_hash/email_verify_expires_at). Both new columns
    are simply nullable from the start -- there is no NOT NULL constraint
    to ever drop, unlike password_hash -- so unlike that function this one
    needs no dialect-specific ALTER COLUMN handling, only the same
    dialect-aware TIMESTAMP/DATETIME column type already used just above.
    Never touches existing rows, never touches any other table."""
    inspector = inspect(engine)
    if "users" not in inspector.get_table_names():
        return

    dialect = engine.dialect.name  # "sqlite" or "postgresql"
    existing_columns = {col["name"] for col in inspector.get_columns("users")}

    if "password_reset_token_hash" not in existing_columns:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE users ADD COLUMN password_reset_token_hash VARCHAR(64)"))

    if "password_reset_expires_at" not in existing_columns:
        with engine.begin() as conn:
            column_type = "TIMESTAMP WITH TIME ZONE" if dialect == "postgresql" else "DATETIME"
            conn.execute(text(f"ALTER TABLE users ADD COLUMN password_reset_expires_at {column_type}"))


def _sqlite_make_password_hash_nullable() -> None:
    """SQLite has no ALTER COLUMN, so the only way to drop a NOT NULL
    constraint is SQLite's own documented rebuild recipe: create a new table
    with the desired schema, copy every existing row across via an explicit
    column list (safer than `SELECT *`, which depends on column order),
    drop the old table, and rename the new one into its place. All of it
    runs inside one transaction (engine.begin()), so a failure partway
    through rolls back completely rather than leaving the table half
    migrated -- no row is ever lost or duplicated.

    The column list/types mirror backend/models.py's User table exactly (as
    of the Google sign-in + email verification columns being added, all of
    which are already present on `users` by the time this runs -- the
    earlier ADD COLUMN steps in `_ensure_google_and_verification_columns`
    always run first). If User ever gains another column, this hardcoded
    list needs updating too -- it intentionally does not try to generate
    the new table's DDL generically from the inspector, since SQLite's type
    affinity makes that more fragile than just mirroring the model, which
    is the single source of truth anyway.
    """
    column_names = [
        "id", "email", "name", "password_hash", "phone", "interests",
        "google_sub", "auth_provider", "email_verified",
        "email_verify_token_hash", "email_verify_expires_at",
        "created_at", "updated_at",
    ]
    cols_sql = ", ".join(column_names)
    with engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=OFF"))
        conn.execute(
            text(
                """
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email VARCHAR(320) UNIQUE NOT NULL,
                    name VARCHAR(200) NOT NULL,
                    password_hash VARCHAR(300),
                    phone VARCHAR(200),
                    interests VARCHAR(200),
                    google_sub VARCHAR(255) UNIQUE,
                    auth_provider VARCHAR(20) NOT NULL DEFAULT 'email',
                    email_verified BOOLEAN NOT NULL DEFAULT 1,
                    email_verify_token_hash VARCHAR(64),
                    email_verify_expires_at DATETIME,
                    created_at DATETIME NOT NULL,
                    updated_at DATETIME NOT NULL
                )
                """
            )
        )
        conn.execute(text(f"INSERT INTO users_new ({cols_sql}) SELECT {cols_sql} FROM users"))
        conn.execute(text("DROP TABLE users"))
        conn.execute(text("ALTER TABLE users_new RENAME TO users"))
        # The inline `UNIQUE` on google_sub above creates SQLite's own
        # auto-named index, not one named "ix_users_google_sub_unique" --
        # drop whatever SQLite made and recreate the explicitly-named index
        # so later runs of this migration (which check for that exact name)
        # still recognize it as already present.
        conn.execute(text("DROP INDEX IF EXISTS ix_users_google_sub_unique"))
        conn.execute(text("CREATE UNIQUE INDEX ix_users_google_sub_unique ON users (google_sub)"))
        conn.execute(text("PRAGMA foreign_keys=ON"))


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency: `db: Session = Depends(get_db)` in a route handler
    gets you a fresh Session for that one request, and this generator closes
    it afterwards no matter what (success or exception) via the `finally`.
    This is the standard FastAPI + SQLAlchemy pattern — if you've used
    Flask's `g` object or Django's implicit per-request connection, this
    `Depends(get_db)` is doing the same job, just explicit."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

def create_user(
    db: Session,
    *,
    email: str,
    name: str,
    password_hash: str,
    phone: str | None = None,
    interests: str | None = None,
    email_verified: bool = False,
) -> User:
    """Insert a new user row. Raises sqlalchemy.exc.IntegrityError if the
    email is already taken (the `unique=True` on User.email enforces this at
    the database level, not just in Python).

    `phone`/`interests` are optional and default to None so this stays
    backward compatible with backend/create_user.py's CLI usage, which
    doesn't collect either.

    `email_verified` defaults to False, matching the public self-serve
    signup flow (POST /api/auth/signup, which relies on this default and
    does not pass the argument) -- a real address that nobody has clicked
    a verification link for yet must not be trusted. backend/create_user.py
    (the CLI provisioning script) explicitly passes True instead: an
    account created directly against the database by the app's own owner
    is already a trusted, deliberate action, same trust level as Google's
    own verified-email claim -- there is no public form step to verify
    against, and requiring one would make the CLI create permanently
    unusable accounts under POST /api/login's verification gate."""
    user = User(
        email=email.lower().strip(),
        name=name,
        password_hash=password_hash,
        phone=phone,
        interests=interests,
        email_verified=email_verified,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def find_user_by_email(db: Session, email: str) -> Optional[User]:
    """Returns the User row for this email, or None if no such account
    exists. Callers must not assume the return value is not None."""
    stmt = select(User).where(User.email == email.lower().strip())
    return db.execute(stmt).scalar_one_or_none()


def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    return db.get(User, user_id)


def update_user_password(db: Session, user_id: int, password_hash: str) -> None:
    user = db.get(User, user_id)
    if user is None:
        raise ValueError(f"No user with id={user_id}")
    user.password_hash = password_hash
    db.commit()


def list_users(db: Session) -> list[User]:
    stmt = select(User).order_by(User.created_at.desc())
    return list(db.execute(stmt).scalars().all())


# ---- Google sign-in + email verification -----------------------------------
#
# These all operate on the columns added by
# `_ensure_google_and_verification_columns` above. See backend/models.py's
# User class for the full rationale behind each column; the short version
# repeated at each function below is just the part that matters for THIS
# function's own behavior.

def find_user_by_google_sub(db: Session, google_sub: str) -> Optional[User]:
    """Returns the User already linked to this Google account (identified by
    Google's own stable `sub` claim), or None if no Zoey user has ever signed
    in with this Google account before."""
    stmt = select(User).where(User.google_sub == google_sub)
    return db.execute(stmt).scalar_one_or_none()


def create_google_user(db: Session, *, email: str, name: str, google_sub: str) -> User:
    """Insert a brand-new account created via "Continue with Google" --
    used only when no existing Zoey user is linked to this Google sub AND no
    existing Zoey user has this (verified) email either (see
    link_google_identity below for that second case).

    password_hash stays None: nothing to hash, this account has no Zoey
    password (see backend/models.py's User.password_hash docstring).
    email_verified starts True because Google's own verified `email_verified`
    claim already established that the address belongs to this person --
    callers must only pass an email that came from that verified claim, never
    an unverified one (see backend/google_auth.py)."""
    user = User(
        email=email.lower().strip(),
        name=name,
        password_hash=None,
        google_sub=google_sub,
        auth_provider="google",
        email_verified=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def link_google_identity(db: Session, user: User, google_sub: str) -> User:
    """Attaches a Google identity to an EXISTING account instead of creating
    a duplicate -- used when a Google sign-in's verified email matches an
    account that was originally created through the email/password flow.

    Deliberately does NOT change auth_provider (it records how the account
    ORIGINATED, not every method it can currently authenticate with) and does
    NOT clear password_hash (the person keeps being able to log in with
    their original Zoey password too, alongside Google from now on).

    Phase 3D: only for accounts whose email is ALREADY verified. A
    never-verified account may have been registered by someone other than the
    address's owner, so keeping its password would hand that person the
    owner's account -- those go through claim_unverified_account_for_google
    instead, and this function refuses them."""
    if not user.email_verified:
        raise ValueError("link_google_identity: unverified account; use claim_unverified_account_for_google")
    user.google_sub = google_sub
    user.email_verified = True
    db.commit()
    db.refresh(user)
    return user


def claim_unverified_account_for_google(db: Session, user: User, *, google_sub: str, name: Optional[str]) -> User:
    """Phase 3D account-takeover fix (pre-registration attack).

    Used instead of link_google_identity when Google's VERIFIED email matches
    an email/password account whose address was NEVER verified. Anyone can
    create such an account for someone else's email; until now, linking kept
    that stranger's password, so after the real owner signed in with Google
    the stranger could sign in to the owner's account with it.

    Nothing the unverified registrant supplied is trusted here:
      - password_hash -> None (the account becomes Google-only);
      - name -> Google's name; phone and interests -> cleared (a
        registrant-supplied phone must never become a contact or recovery
        channel for the owner's account);
      - outstanding email-verification and password-reset tokens -> cleared;
      - auth_provider -> "google" (the owner's real way in).
    Clearing the password also changes the account's password version, so
    every token or known-device cookie issued for it before now stops
    working (backend/session_guard.py, backend/rate_limit.py); the caller
    additionally revokes server-side sessions when SESSION_REVOCATION_ENABLED.

    VERIFIED accounts never come here: their password was set by someone who
    proved control of the mailbox, and link_google_identity keeps it."""
    if user.email_verified:
        raise ValueError("claim_unverified_account_for_google: account is already verified")
    user.google_sub = google_sub
    user.password_hash = None
    user.name = ((name or "").strip() or user.email.split("@", 1)[0])[:200]
    user.phone = None
    user.interests = None
    user.auth_provider = "google"
    user.email_verified = True
    user.email_verify_token_hash = None
    user.email_verify_expires_at = None
    user.password_reset_token_hash = None
    user.password_reset_expires_at = None
    db.commit()
    db.refresh(user)
    return user


def set_email_verification_token(db: Session, user: User, *, token_hash: str, expires_at: datetime) -> None:
    """Stores a freshly-generated verification token's hash (never the raw
    token itself -- see backend/models.py's User.email_verify_token_hash)
    and its expiry. Overwrites any previous token, which is exactly what a
    "resend verification email" action should do: only the newest link
    still works, the old one is superseded (find_user_by_verification_token_hash
    below simply won't find it anymore, once this call has replaced it)."""
    user.email_verify_token_hash = token_hash
    user.email_verify_expires_at = expires_at
    db.commit()


def find_user_by_verification_token_hash(db: Session, token_hash: str) -> Optional[User]:
    """Returns the user this (already-hashed) verification token currently
    belongs to, or None if no user has this exact hash on file right now.

    Deliberately does NOT decide "expired" vs "already used" itself -- the
    caller (GET /api/auth/verify-email) needs to tell those apart to show two
    different messages ("link expired" vs "already verified"), and a None
    result here is ambiguous between "token never existed", "already used and
    cleared", and "superseded by a resend". Callers should look the token up
    fresh, and if this returns None, show the "already verified / invalid
    link" message rather than "expired"."""
    stmt = select(User).where(User.email_verify_token_hash == token_hash)
    return db.execute(stmt).scalar_one_or_none()


def set_email_verified(db: Session, user: User) -> None:
    """Marks the account verified and invalidates the token that was just
    used, so the same emailed link can't be replayed a second time -- a
    repeat click will find email_verify_token_hash already cleared (None)
    and the caller can return the "already verified" message instead of
    silently re-verifying (harmless) or erroring (confusing)."""
    user.email_verified = True
    user.email_verify_token_hash = None
    user.email_verify_expires_at = None
    db.commit()


# ---------------------------------------------------------------------------
# Password reset ("Forgot password?") -- same hash-only, single-use,
# supersede-on-resend pattern as the email-verification functions just
# above. Deliberately separate columns/functions rather than reusing the
# email-verification ones: a reset token and a verification token must
# never be interchangeable (a verification link must never double as a
# way to change someone's password, and vice versa).
# ---------------------------------------------------------------------------

def set_password_reset_token(db: Session, user: User, *, token_hash: str, expires_at: datetime) -> None:
    """Stores a freshly-generated password-reset token's hash (never the
    raw token -- see backend/models.py's User.password_reset_token_hash)
    and its expiry. Overwrites any previous reset token on this account,
    so requesting a new reset link supersedes an older, still-unused one --
    only the newest link works, mirroring set_email_verification_token's
    own "resend" semantics."""
    user.password_reset_token_hash = token_hash
    user.password_reset_expires_at = expires_at
    db.commit()


def find_user_by_reset_token_hash(db: Session, token_hash: str) -> Optional[User]:
    """Returns the user this (already-hashed) reset token currently
    belongs to, or None if no user has this exact hash on file right now
    -- the same three-way ambiguity as
    find_user_by_verification_token_hash (never existed / already used and
    cleared / superseded by a newer request), and callers should treat a
    None result the same way: a generic "invalid or expired" message,
    never distinguishing which case it was."""
    stmt = select(User).where(User.password_reset_token_hash == token_hash)
    return db.execute(stmt).scalar_one_or_none()


def clear_password_reset_token(db: Session, user: User) -> None:
    """Invalidates this account's outstanding reset token without changing
    anything else -- called once a reset has been completed successfully
    (see POST /api/auth/reset-password in api/index.py), so the same
    emailed link can never be replayed a second time. Does not touch
    password_hash itself; the caller is expected to have already set the
    new password hash via update_user_password() before calling this."""
    user.password_reset_token_hash = None
    user.password_reset_expires_at = None
    db.commit()


def claim_unverified_account_after_reset(db: Session, user: User) -> bool:
    """Phase 3D (same pre-registration risk, password-reset path). Called
    after a successful password reset. The reset link was delivered to the
    account's address, so completing it proves control of that mailbox just
    as the verification link does, and the NEW password was set by that
    owner. For an account that was never verified this:
      - marks the address verified, so the owner's own new password is
        trusted from now on (otherwise a later "Continue with Google" would
        treat the account as unverified and discard it);
      - clears registrant-supplied phone and interests, and any outstanding
        verification token (a link mailed for the registrant's signup).
    The registrant's old password is already gone (replaced by the reset),
    and every session or device cookie tied to it already fails the
    password-version check. Verified accounts are untouched. Returns whether
    anything changed."""
    if user.email_verified:
        return False
    user.email_verified = True
    user.phone = None
    user.interests = None
    user.email_verify_token_hash = None
    user.email_verify_expires_at = None
    db.commit()
    return True


# ---------------------------------------------------------------------------
# Leads
# ---------------------------------------------------------------------------

def create_lead(
    db: Session,
    *,
    name: str,
    email: str,
    phone: str | None = None,
    interest: str | None = None,
    country: str | None = None,
    country_code: str | None = None,
    source: str | None = None,
) -> tuple[Lead, bool]:
    """Insert a new lead, or — if this email has already submitted before —
    update the existing row with the latest info and bump duplicate_count.

    Returns (lead, is_new). is_new is False for a resubmission from an
    email already on file; the frontend still shows the same success
    screen either way (a returning visitor should never see an error), but
    it lets a caller decide whether e.g. a notification email is warranted.
    """
    email = email.lower().strip()
    existing = db.execute(select(Lead).where(Lead.email == email)).scalar_one_or_none()

    if existing is None:
        lead = Lead(
            name=name,
            email=email,
            phone=phone,
            interest=interest,
            country=country,
            country_code=country_code,
            source=source,
            duplicate_count=0,
        )
        db.add(lead)
        db.commit()
        db.refresh(lead)
        return lead, True

    existing.name = name
    existing.phone = phone or existing.phone
    existing.interest = interest or existing.interest
    existing.country = country or existing.country
    existing.country_code = country_code or existing.country_code
    existing.source = source or existing.source
    existing.duplicate_count += 1
    db.commit()
    db.refresh(existing)
    return existing, False


def list_leads(db: Session, *, limit: int = 500, offset: int = 0) -> list[Lead]:
    stmt = select(Lead).order_by(Lead.created_at.desc()).limit(limit).offset(offset)
    return list(db.execute(stmt).scalars().all())


def count_leads(db: Session) -> int:
    return db.execute(select(func.count()).select_from(Lead)).scalar_one()


# ---------------------------------------------------------------------------
# Brokerage data foundation (read-only helpers -- see backend/models.py's
# BrokerageAccount/CashBalance/Position docstrings)
# ---------------------------------------------------------------------------
#
# Nothing writes to these three tables yet (no signup/onboarding flow
# creates a BrokerageAccount row -- DriveWealth isn't integrated). These
# read helpers exist so backend/dashboard_data.py has one honest place to
# ask "does this authenticated user actually have brokerage data" instead
# of ever fabricating an answer -- see that module for how the answer is
# "no" for every user today, and will simply start being "yes" for a given
# user the moment something real creates a row here, with no other code
# needing to change.


def get_brokerage_account_for_user(db: Session, user_id: int) -> Optional[BrokerageAccount]:
    """The authenticated user's own brokerage account, if any. Scoped
    strictly by user_id -- the same server-side-claims-derived id every
    other authenticated lookup in this file uses -- so this can never
    return a different user's account."""
    stmt = select(BrokerageAccount).where(BrokerageAccount.user_id == user_id)
    return db.execute(stmt).scalars().first()


def list_cash_balances(db: Session, brokerage_account_id: int) -> list[CashBalance]:
    """All currency balances for one brokerage account (e.g. its USDT and
    USDC rows). Callers must have already checked that brokerage_account_id
    belongs to the authenticated user -- see get_brokerage_account_for_user."""
    stmt = select(CashBalance).where(CashBalance.brokerage_account_id == brokerage_account_id)
    return list(db.execute(stmt).scalars().all())


def list_positions(db: Session, brokerage_account_id: int) -> list[Position]:
    """All held positions for one brokerage account. Same ownership
    precondition as list_cash_balances above."""
    stmt = select(Position).where(Position.brokerage_account_id == brokerage_account_id)
    return list(db.execute(stmt).scalars().all())


# ---------------------------------------------------------------------------
# Market ticker (landing-page floating ticker -- backend/services/
# market_data.py, GET /api/markets/ticker). See backend/models.py's
# MarketTickerCache/MarketTickerCreditLog docstrings for the schema this
# works against, and claim_market_ticker_refresh's own docstring below for
# the concurrency design.
# ---------------------------------------------------------------------------

# The one (symbol, kind) row every claim attempt locks first, to serialize
# claims across every concurrent request and every Vercel instance through
# a single database row rather than through Python process memory. Chosen
# because it is always the first row ensure_market_ticker_rows() creates,
# so it exists from the very first call onward.
_ANCHOR_SYMBOL = "AAPL"
_ANCHOR_KIND = "quote"


def ensure_market_ticker_rows(db: Session, tickers: list[dict], now: datetime) -> None:
    """Idempotently makes sure a MarketTickerCache row exists for every
    (symbol, kind) in `tickers` (kind in "quote"/"sparkline"), inserting
    only whichever ones are missing. A newly-inserted row's
    next_eligible_at defaults to `now` (see that column's docstring), so a
    brand-new/empty table seeds itself progressively through the normal
    claim_market_ticker_refresh rate limit -- never a burst requesting all
    11 symbols' worth of credits at once. Already-existing rows (and their
    cached values / schedule) are left untouched.

    `tickers` is a list of {"symbol": ..., "group": ...} dicts (see
    backend/services/market_data.py's TICKERS)."""
    existing = {
        (row.symbol, row.kind)
        for row in db.execute(select(MarketTickerCache.symbol, MarketTickerCache.kind)).all()
    }
    to_add = []
    for t in tickers:
        for kind in ("quote", "sparkline"):
            if (t["symbol"], kind) not in existing:
                to_add.append(
                    MarketTickerCache(
                        symbol=t["symbol"],
                        kind=kind,
                        group_name=t["group"],
                        next_eligible_at=now,
                    )
                )
    if to_add:
        db.add_all(to_add)
        db.commit()


def claim_market_ticker_refresh(
    db: Session,
    *,
    now: datetime,
    max_credits_per_window: int,
    window_seconds: int,
    quote_interval_seconds: int,
    sparkline_interval_seconds: int,
) -> list[dict]:
    """Atomically claims EVERY due (group_name, kind) refresh that still
    fits within the durable rolling-window credit budget, in one locked
    pass -- not just the first one. Returns a list of
    {"group_name": ..., "kind": ..., "symbols": [...]} claims (possibly
    empty) -- the caller should call Twelve Data for each claim returned
    and record the result with record_market_ticker_quote /
    record_market_ticker_sparkline below. An empty list means nothing is
    currently due, or everything that's due would exceed the credit
    budget right now; either way the caller just serves the existing
    snapshot. This function never calls Twelve Data itself.

    Why a list instead of "at most one": with one claim per
    /api/markets/ticker request, a cold/empty cache could take as many as
    8 separate requests (4 groups x 2 kinds) to fully populate, even
    though a single request's 6-credit budget is usually big enough for
    more than one of those claims at once (see module docstring's credit
    budget). Claiming everything that still fits -- not stopping after
    the first success -- lets cold-start convergence happen in roughly
    half as many requests, without changing the budget itself: the same
    rolling-window check below still gates every claim, so the total
    credits claimed in this call (and in any rolling 60-second window) can
    never exceed `max_credits_per_window`.

    Concurrency: every attempt first locks the one fixed, always-present
    anchor row (_ANCHOR_SYMBOL/_ANCHOR_KIND) with SELECT ... FOR UPDATE.
    Postgres (and, via SQLite's whole-database write lock, SQLite too)
    then serializes every claim attempt -- from every concurrent request,
    on every Vercel instance, cold-started or warm -- through that one
    row, not through anything in Python process memory. The lock is held
    for the ENTIRE pass below (not released between individual claims),
    and everything claimed this call is committed together at the end --
    so two concurrent requests can never both believe they have budget
    for the same credits, no matter how many claims either of them makes.

    The rolling window itself is computed from MarketTickerCreditLog, not
    a fixed/resetting bucket -- SUM(credits) for every claim logged in the
    last `window_seconds`, plus every claim already made earlier in this
    same pass, so a claim is only ever allowed if adding it would keep
    that true rolling sum at or under `max_credits_per_window`. Due groups
    are tried most-overdue-first; if the most-overdue one would exceed the
    remaining budget, the next-most-overdue (possibly smaller) one is
    tried instead, so a bit of budget doesn't go unused just because the
    largest due group doesn't fit -- and the loop keeps going afterward
    instead of stopping.
    """
    anchor = db.execute(
        select(MarketTickerCache)
        .where(MarketTickerCache.symbol == _ANCHOR_SYMBOL, MarketTickerCache.kind == _ANCHOR_KIND)
        .with_for_update()
    ).scalar_one_or_none()
    if anchor is None:
        # Not seeded yet -- ensure_market_ticker_rows() handles seeding and
        # is always called before this function (see
        # backend/services/market_data.py's get_market_snapshot).
        db.rollback()
        return []

    window_start = now - timedelta(seconds=window_seconds)
    used = db.execute(
        select(func.coalesce(func.sum(MarketTickerCreditLog.credits), 0)).where(
            MarketTickerCreditLog.claimed_at > window_start
        )
    ).scalar_one()

    due_groups = db.execute(
        select(
            MarketTickerCache.group_name,
            MarketTickerCache.kind,
            func.count(MarketTickerCache.id).label("n"),
            func.min(MarketTickerCache.next_eligible_at).label("due_at"),
        )
        .where(MarketTickerCache.next_eligible_at <= now)
        .group_by(MarketTickerCache.group_name, MarketTickerCache.kind)
        .order_by("due_at", MarketTickerCache.group_name, MarketTickerCache.kind)
    ).all()

    claims: list[dict] = []
    for group_name, kind, n, _due_at in due_groups:
        credits = int(n)  # Twelve Data: 1 credit per symbol in the request, batched or not
        if used + credits > max_credits_per_window:
            continue  # would blow the rolling budget right now -- try the next-most-overdue group instead

        interval = quote_interval_seconds if kind == "quote" else sparkline_interval_seconds
        db.execute(
            update(MarketTickerCache)
            .where(MarketTickerCache.group_name == group_name, MarketTickerCache.kind == kind)
            .values(next_eligible_at=now + timedelta(seconds=interval))
            .execution_options(synchronize_session=False)
        )
        db.add(MarketTickerCreditLog(claimed_at=now, credits=credits, group_name=group_name, kind=kind))
        db.flush()

        symbols = [
            row.symbol
            for row in db.execute(
                select(MarketTickerCache.symbol).where(
                    MarketTickerCache.group_name == group_name, MarketTickerCache.kind == kind
                )
            ).all()
        ]
        claims.append({"group_name": group_name, "kind": kind, "symbols": symbols})
        used += credits  # count this claim against the budget for the rest of THIS pass too

    if claims:
        # Opportunistic cleanup -- once per call (not once per claim),
        # after every claim in this pass. Keeps this append-only log tiny;
        # nothing outside the current rolling window is ever needed again.
        # synchronize_session=False: SQLite doesn't round-trip timezone
        # info on DateTime(timezone=True) columns, so a naive claimed_at
        # read back from a prior flush can't be compared in Python against
        # the timezone-aware `window_start` below -- a plain SQL DELETE
        # (no in-session Python-side comparison) sidesteps that entirely,
        # and nothing in this function needs the ORM identity map updated
        # for rows this old anyway.
        db.execute(
            delete(MarketTickerCreditLog)
            .where(MarketTickerCreditLog.claimed_at <= window_start)
            .execution_options(synchronize_session=False)
        )
        db.commit()  # one commit for the whole pass -- releases the FOR UPDATE lock
    else:
        db.rollback()  # release the FOR UPDATE lock; nothing claimed this time
    return claims


def record_market_ticker_quote(
    db: Session,
    *,
    symbol: str,
    price: float,
    change_percent: float,
    currency: str,
    now: datetime,
) -> None:
    """Writes a successful Twelve Data /quote result for one symbol. Only
    called after a successful upstream fetch -- a failure never calls
    this, so the row's previous (still-valid) values are left untouched."""
    db.execute(
        update(MarketTickerCache)
        .where(MarketTickerCache.symbol == symbol, MarketTickerCache.kind == "quote")
        .values(price=price, change_percent=change_percent, currency=currency, fetched_at=now)
        .execution_options(synchronize_session=False)
    )
    db.commit()


def record_market_ticker_sparkline(db: Session, *, symbol: str, values: list[float], now: datetime) -> None:
    """Writes a successful Twelve Data /time_series result for one symbol.
    Only called after a successful upstream fetch, same as
    record_market_ticker_quote above."""
    db.execute(
        update(MarketTickerCache)
        .where(MarketTickerCache.symbol == symbol, MarketTickerCache.kind == "sparkline")
        .values(sparkline_values=",".join(repr(v) for v in values), fetched_at=now)
        .execution_options(synchronize_session=False)
    )
    db.commit()


def get_market_ticker_cache_rows(db: Session) -> list[MarketTickerCache]:
    """Every current MarketTickerCache row (both kinds, all symbols) --
    the full durable snapshot, read fresh on every /api/markets/ticker
    request. backend/services/market_data.py turns this into the
    frontend-facing shape."""
    return list(db.execute(select(MarketTickerCache)).scalars().all())


# ---------------------------------------------------------------------------
# Phase 3C: server-side sessions (only used when SESSION_REVOCATION_ENABLED)
# ---------------------------------------------------------------------------

def create_user_session(db: Session, *, user_id: int, sid_hash: str, expires_at: datetime) -> UserSession:
    row = UserSession(user_id=user_id, sid_hash=sid_hash, expires_at=expires_at)
    db.add(row)
    db.commit()
    return row


def get_user_session(db: Session, sid_hash: str) -> Optional[UserSession]:
    return db.query(UserSession).filter(UserSession.sid_hash == sid_hash).one_or_none()


def revoke_user_session(db: Session, sid_hash: str, *, reason: str) -> bool:
    row = get_user_session(db, sid_hash)
    if row is None or row.revoked_at is not None:
        return False
    row.revoked_at = datetime.now(timezone.utc)
    row.revoked_reason = reason
    db.commit()
    return True


def revoke_all_user_sessions(db: Session, user_id: int, *, reason: str) -> int:
    now = datetime.now(timezone.utc)
    rows = db.query(UserSession).filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None)).all()
    for row in rows:
        row.revoked_at = now
        row.revoked_reason = reason
    db.commit()
    return len(rows)


def purge_dead_user_sessions(db: Session, *, user_id: Optional[int] = None, older_than_days: int = 30) -> int:
    """Delete rows that expired, or were revoked, more than `older_than_days`
    ago. Called opportunistically for the signing-in user on each login, so
    the table can't grow without bound even without a scheduled job."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=older_than_days)
    q = db.query(UserSession).filter(
        (UserSession.expires_at < cutoff) | ((UserSession.revoked_at.isnot(None)) & (UserSession.revoked_at < cutoff))
    )
    if user_id is not None:
        q = q.filter(UserSession.user_id == user_id)
    n = q.delete(synchronize_session=False)
    db.commit()
    return n
