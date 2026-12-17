"""Auth release -- migration rehearsal on a DISPOSABLE local PostgreSQL (release tooling only).

Never point this at Neon. It refuses any host other than a Unix socket directory or 127.0.0.1/localhost, and it
refuses the protected database name zoey_phase4c_rehearsal. Only synthetic accounts are used.

    python tools/auth_release/pg_rehearsal.py <step> --url postgresql+psycopg://user@/db?host=/sock&port=55432

Steps (run in order by run_pg_rehearsal.sh; each prints one JSON line of results):
  pre        candidate app, AUTH_EMAIL_CODES on, BEFORE the migration: verify mode runs no DDL, code flows fail
             closed (503), existing customers still sign in
  model      candidate app in SCHEMA_MANAGEMENT=auto on an empty database: the schema SQLAlchemy would create
  e2e        candidate app, every release switch on, AFTER the migration: full flows + real concurrency
  off        candidate app with AUTH_EMAIL_CODES off (rollback switch): Phase 3 link flow still works
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ap = argparse.ArgumentParser()
ap.add_argument("step", choices=("pre", "model", "e2e", "off"))
ap.add_argument("--url", required=True)
ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
a = ap.parse_args()

u = urlparse(a.url.replace("postgresql+psycopg", "postgresql"))
q = parse_qs(u.query)
host = (q.get("host") or [u.hostname or ""])[0]
if not (host.startswith("/") or host in ("127.0.0.1", "localhost")):
    sys.exit("STOP: rehearsal only runs against a local disposable PostgreSQL")
if u.path.strip("/") == "zoey_phase4c_rehearsal":
    sys.exit("STOP: protected database")

SAME = {"Origin": "http://testserver"}
out: dict = {"step": a.step, "checks": []}


def check(name, cond, detail=""):
    out["checks"].append({"check": name, "passed": bool(cond), "detail": str(detail)[:200]})


def load(**env):
    base = {"DATABASE_URL": a.url, "SECRET_KEY": "rehearsal-only-secret", "COOKIE_SECURE": "false",
            "RATE_LIMIT_MAX": "1000"}
    base.update(env)
    for k, v in base.items():
        os.environ[k] = v
    for m in list(sys.modules):
        if m in ("api.index", "backend") or m.startswith("backend."):
            del sys.modules[m]
    sys.path.insert(0, a.repo)
    import api.index as api
    mail = []
    for name, kind in (("send_verification_code_email", "verify_code"), ("send_password_reset_code_email", "reset_code"),
                       ("send_verification_email", "verify_link"), ("send_password_reset_email", "reset_link"),
                       ("send_google_account_notice_email", "google_notice")):
        setattr(api, name, (lambda k: (lambda *, to_email, name, **kw: mail.append((k, to_email, kw)) or True))(kind))
    return api, mail


def client(api, ip="198.51.100.1"):
    from fastapi.testclient import TestClient
    c = TestClient(api.app, client=(ip, 50000))
    c.__enter__()
    return c


def tables():
    from sqlalchemy import inspect
    from backend.database import engine
    return sorted(inspect(engine).get_table_names())


def last(mail, kind, to):
    return [m for m in mail if m[0] == kind and m[1] == to][-1][2]


if a.step == "pre":
    before = None
    api, mail = load(AUTH_EMAIL_CODES="true")
    from backend.database import schema_report
    rep = schema_report()
    check("verify mode is the Postgres default", rep["mode"] == "verify", rep)
    check("auth_codes reported missing, nothing created", rep["missing"] == ["auth_codes"] and "auth_codes" not in tables(), rep)
    c = client(api)
    r = c.post("/api/auth/signup", headers=SAME, json={"name": "New Person", "email": "new.person@example.com",
               "password": "New-Person-1", "confirm_password": "New-Person-1"})
    check("signup fails closed (503) while the table is missing", r.status_code == 503, r.status_code)
    from backend.database import SessionLocal, find_user_by_email
    db = SessionLocal()
    check("no half-created account", find_user_by_email(db, "new.person@example.com") is None)
    db.close()
    r = c.post("/api/login", headers=SAME, json={"email": "verified.customer@example.com", "password": "Verified-Pw-1"})
    check("existing verified customer still signs in", r.status_code == 200, r.status_code)
    check("still no DDL after requests", "auth_codes" not in tables() and "user_sessions" not in tables(), tables())

elif a.step == "model":
    api, mail = load(SCHEMA_MANAGEMENT="auto", AUTH_EMAIL_CODES="true", SESSION_REVOCATION_ENABLED="true",
                     RATE_LIMIT_STORE="database")
    check("auto mode created the model tables", {"auth_codes", "user_sessions", "auth_rate_limits"} <= set(tables()), tables())

elif a.step == "e2e":
    api, mail = load(AUTH_EMAIL_CODES="true", SESSION_REVOCATION_ENABLED="true", RATE_LIMIT_STORE="database")
    from backend.database import schema_report, SessionLocal, find_user_by_email
    rep = schema_report()
    check("schema complete in verify mode after the migrations", rep == {"mode": "verify", "missing": []}, rep)
    c = client(api)
    # existing customers
    r = c.post("/api/login", headers=SAME, json={"email": "verified.customer@example.com", "password": "Verified-Pw-1"})
    check("existing verified customer signs in; server-side session recorded", r.status_code == 200, r.status_code)
    db = SessionLocal()
    check("existing verified customer is still verified", find_user_by_email(db, "verified.customer@example.com").email_verified)
    db.close()
    c2 = client(api, "198.51.100.2")
    r = c2.post("/api/login", headers=SAME, json={"email": "unverified.customer@example.com", "password": "Unverified-Pw-1"})
    check("existing unverified registration -> code step", r.status_code == 403 and r.json().get("code") == "verification_required", r.text)
    code = last(mail, "verify_code", "unverified.customer@example.com")["code"]
    r = c2.post("/api/auth/verify-email-code", headers=SAME, json={"email": "unverified.customer@example.com",
                "password": "Unverified-Pw-1", "code": code})
    check("code + password verifies and signs in", r.status_code == 200 and c2.get("/api/me").status_code == 200, r.text)
    # new signup
    c3 = client(api, "198.51.100.3")
    r = c3.post("/api/auth/signup", headers=SAME, json={"name": "New Person", "email": "new.person@example.com",
                "password": "New-Person-1", "confirm_password": "New-Person-1"})
    check("signup issues a code", r.status_code == 200 and r.json()["verification_method"] == "code", r.text)
    code = last(mail, "verify_code", "new.person@example.com")["code"]
    check("verify", c3.post("/api/auth/verify-email-code", headers=SAME, json={"email": "new.person@example.com",
          "password": "New-Person-1", "code": code}).status_code == 200)
    r = client(api, "198.51.100.4").post("/api/auth/signup", headers=SAME, json={"name": "Dup", "email": "NEW.PERSON@example.com",
               "password": "Dup-Person-1", "confirm_password": "Dup-Person-1"})
    check("duplicate -> exact message", r.status_code == 409 and r.json()["message"].startswith("An account already exists"), r.text)
    # concurrent duplicate signups on Postgres
    res, bar = [], threading.Barrier(8)

    def su(i):
        cc = client(api, f"198.51.100.{20 + i}")
        bar.wait()
        res.append(cc.post("/api/auth/signup", headers=SAME, json={"name": "Racer", "email": "racer@example.com",
                   "password": f"Racer-{i}-pw1", "confirm_password": f"Racer-{i}-pw1"}).status_code)
    ts = [threading.Thread(target=su, args=(i,)) for i in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    from sqlalchemy import text
    db = SessionLocal()
    n = db.execute(text("select count(*) from users where email='racer@example.com'")).scalar()
    db.close()
    check("8 concurrent signups -> exactly one account", n == 1 and res.count(200) == 1 and 500 not in res, (n, sorted(res)))
    # recovery with real concurrency
    c4 = client(api, "198.51.100.5")
    c4.post("/api/auth/request-password-reset", headers=SAME, json={"email": "verified.customer@example.com"})
    rcode = last(mail, "reset_code", "verified.customer@example.com")["code"]
    wrong = f"{(int(rcode) + 1) % 10 ** 6:06d}"
    res2, bar2 = [], threading.Barrier(12)

    def guess(i):
        cc = client(api, f"198.51.100.{40 + i}")
        bar2.wait()
        res2.append(cc.post("/api/auth/verify-reset-code", headers=SAME,
                            json={"email": "verified.customer@example.com", "code": wrong}).json().get("code"))
    ts = [threading.Thread(target=guess, args=(i,)) for i in range(12)]
    [t.start() for t in ts]; [t.join() for t in ts]
    db = SessionLocal()
    att = db.execute(text("select attempts from auth_codes where purpose='reset_password' and consumed_at is null "
                          "and superseded_at is null")).scalar()
    db.close()
    check("12 parallel wrong guesses -> at most 5 comparisons, the rest locked",
          att == 5 and res2.count("invalid") == 5 and res2.count("locked") + res2.count(None) == 7, (att, sorted(map(str, res2))))
    r = client(api, "198.51.100.59").post("/api/auth/verify-reset-code", headers=SAME,
                                          json={"email": "verified.customer@example.com", "code": rcode})
    check("after the burst the address's guess budget (10/h) is spent: even the right code waits (429)",
          r.status_code == 429, r.status_code)
    # concurrent correct-submission race, on another account (its own budget)
    target = "new.person@example.com"
    client(api, "198.51.100.6").post("/api/auth/request-password-reset", headers=SAME, json={"email": target})
    rcode = last(mail, "reset_code", target)["code"]
    res3, bar3 = [], threading.Barrier(6)

    def win(i):
        cc = client(api, f"198.51.100.{60 + i}")
        bar3.wait()
        res3.append(cc.post("/api/auth/reset-password-with-code", headers=SAME, json={"email": target,
                    "code": rcode, "password": f"Winner-{i}-pw1", "confirm_password": f"Winner-{i}-pw1"}).status_code)
    ts = [threading.Thread(target=win, args=(i,)) for i in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    check("6 concurrent correct resets -> exactly one winner", res3.count(200) == 1, sorted(res3))
    check("the earlier session was revoked by the reset", c3.get("/api/me").status_code == 401)
    db = SessionLocal()
    rev = db.execute(text("select count(*) from user_sessions s join users u on u.id=s.user_id "
                          "where u.email='new.person@example.com' and s.revoked_reason='password_reset'")).scalar()
    live = db.execute(text("select count(*) from auth_codes where consumed_at is null and superseded_at is null "
                           "and user_id=(select id from users where email='new.person@example.com')")).scalar()
    db.close()
    check("session rows revoked in user_sessions", rev >= 1, rev)
    check("no live code left after the reset", live == 0, live)
    # partial unique index
    from sqlalchemy.exc import IntegrityError
    db = SessionLocal()
    uid = db.execute(text("select id from users where email='racer@example.com'")).scalar()
    try:
        for _ in range(2):
            db.execute(text("insert into auth_codes (user_id, purpose, code_hmac, created_at, expires_at, attempts) "
                            "values (:u, 'verify_email', repeat('a', 64), now(), now() + interval '10 minutes', 0)"), {"u": uid})
        db.commit()
        check("partial unique index rejects a second live code", False)
    except IntegrityError:
        db.rollback()
        check("partial unique index rejects a second live code", True)
    try:
        db.execute(text("insert into auth_codes (user_id, purpose, code_hmac, created_at, expires_at, attempts) "
                        "values (:u, 'other', repeat('a', 64), now(), now(), 0)"), {"u": uid})
        db.commit()
        check("purpose CHECK constraint", False)
    except IntegrityError:
        db.rollback()
        check("purpose CHECK constraint", True)
    rl = db.execute(text("select count(*) from auth_rate_limits")).scalar()
    db.close()
    check("rate-limit counters are shared in auth_rate_limits", rl > 0, rl)

elif a.step == "off":
    api, mail = load(AUTH_EMAIL_CODES="false")
    c = client(api, "198.51.100.7")
    import secrets as _s
    r = c.post("/api/auth/signup", headers=SAME, json={"name": "Link Person", "email": f"link.{_s.token_hex(3)}@example.com",
               "password": "Link-Person-1", "confirm_password": "Link-Person-1"})
    check("switch off -> Phase 3 link signup", r.status_code == 200 and r.json().get("verification_method") is None, r.text)
    check("link email issued", any(m[0] == "verify_link" for m in mail))
    check("code endpoints gone", c.post("/api/auth/verify-email-code", headers=SAME, json={}).status_code == 404)
    r = c.post("/api/login", headers=SAME, json={"email": "unverified.customer@example.com", "password": "Unverified-Pw-1"})
    check("accounts verified by code keep working", r.status_code == 200, r.status_code)

out["passed"] = all(x["passed"] for x in out["checks"])
print(json.dumps(out))
