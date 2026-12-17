"""RC-auth-2: the two release-critical changes on top of the accepted candidate 438baeb6.

A. Non-blocking SMTP. Every endpoint that sends email used to run the (blocking) SMTP transaction directly on the
   asynchronous request loop, so a slow mail server froze every other request served by that process. The sends now
   run in the thread pool (fastapi.concurrency.run_in_threadpool). These tests start a slow send and, while it is
   in progress, make an unrelated request on the SAME event loop: it must answer promptly. On 438baeb6 they fail
   (the unrelated request waits for the whole send) - see evidence/nonblocking-before-after.txt.
B. Staging runtime database guard (backend/database.py). Inactive unless DATABASE_EXPECTED_ENDPOINT is set; when set,
   the application refuses to load - before any engine or connection exists - unless DATABASE_URL is exactly that
   Neon endpoint, database neondb, TLS, no overrides. The production endpoint is refused whenever the guard is on.

Throwaway SQLite, recorded or local fake mail, no external network.
"""
from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ["COOKIE_SECURE"] = "false"
os.environ["RATE_LIMIT_MAX"] = "1000"

SAME = {"Origin": "http://testserver"}
SLOW = 1.5            # seconds a slow send takes
FAST = 0.6            # an unrelated request must finish well inside this while the slow send is running


def _fresh_app(monkeypatch, tmp_path, codes: bool, extra=None):
    env = {"DATABASE_URL": f"sqlite:///{tmp_path / 't.db'}", "SESSION_REVOCATION_ENABLED": "true",
           "RATE_LIMIT_STORE": "memory", "AUTH_EMAIL_CODES": "true" if codes else "false"}
    env.update(extra or {})
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    for k in ("CLIENT_IP_HEADER", "VERCEL", "VERCEL_ENV", "ALLOWED_ORIGINS", "APP_BASE_URL", "SCHEMA_MANAGEMENT",
              "EMAIL_BACKEND", "DATABASE_EXPECTED_ENDPOINT", "EMAIL_ALLOWED_RECIPIENTS"):
        if k not in env:
            monkeypatch.delenv(k, raising=False)
    if not (extra and "SMTP_HOST" in extra):
        for k in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "SMTP_SECURITY",
                  "SMTP_TIMEOUT", "SMTP_CONNECT_RETRIES"):
            monkeypatch.delenv(k, raising=False)
    for mod in list(sys.modules):
        if mod in ("api.index", "backend") or mod.startswith("backend."):
            del sys.modules[mod]
    import api.index as api
    from fastapi.testclient import TestClient
    tc = TestClient(api.app, client=("198.51.100.10", 50000))
    tc.__enter__()                                   # runs startup (throwaway SQLite schema)
    return api, tc


class Mail:
    def __init__(self):
        self.sent, self.delay, self.result = [], 0.0, True

    def recorder(self, kind):
        def _f(*, to_email, name, **kw):
            if self.delay:
                time.sleep(self.delay)               # a blocking SMTP transaction, exactly like smtplib
            self.sent.append((kind, to_email, kw))
            return self.result
        return _f


@pytest.fixture()
def world(tmp_path, monkeypatch):
    def make(codes=True):
        api, tc = _fresh_app(monkeypatch, tmp_path, codes)
        mail = Mail()
        for name, kind in (("send_verification_code_email", "verify_code"), ("send_password_reset_code_email", "reset_code"),
                           ("send_verification_email", "verify_link"), ("send_password_reset_email", "reset_link"),
                           ("send_google_account_notice_email", "google_notice")):
            monkeypatch.setattr(api, name, mail.recorder(kind))
        return api, tc, mail
    yield make


def _signup(tc, email, pw="Owner-Pass-1"):
    return tc.post("/api/auth/signup", headers=SAME, json={"name": "Owner", "email": email, "password": pw,
                                                           "confirm_password": pw})


def _age_codes(seconds=120):
    """Move every issued code back in time, so the 60 s resend cooldown has passed (no clock is touched)."""
    from datetime import timedelta
    from backend.database import SessionLocal
    from backend.models import AuthCode
    db = SessionLocal()
    for row in db.query(AuthCode).all():
        row.created_at = row.created_at - timedelta(seconds=seconds)
    db.commit()
    db.close()


def _verified_user(api, tc, mail, email="verified@example.com", pw="Owner-Pass-1"):
    assert _signup(tc, email, pw).status_code == 200
    code = [m for m in mail.sent if m[0] == "verify_code" and m[1] == email][-1][2]["code"]
    r = tc.post("/api/auth/verify-email-code", headers=SAME, json={"email": email, "password": pw, "code": code})
    assert r.status_code == 200, r.text


def _measure(api, slow_call):
    """Start `slow_call` (an awaitable factory) and, 0.2 s later, an unrelated request on the same loop."""
    import httpx

    async def run():
        transport = httpx.ASGITransport(app=api.app, client=("198.51.100.11", 50001))
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
            t_start = time.monotonic()
            task = asyncio.create_task(slow_call(c))
            await asyncio.sleep(0.2)
            other = await c.get("/api/auth/config")
            # measured from when the unrelated request WANTED to start (0.2 s in): a blocked loop delays even the
            # wake-up from the sleep above, so timing from after the sleep would hide the blocking
            other_time = time.monotonic() - (t_start + 0.2)
            res = await task
            return res, other, other_time, time.monotonic() - t_start
    return asyncio.run(run())


# ============================================================================ A. non-blocking SMTP, per endpoint
CASES = {
    "signup (code)": (True, None, lambda c: c.post("/api/auth/signup", headers=SAME, json={
        "name": "New", "email": "new@example.com", "password": "New-Person-1", "confirm_password": "New-Person-1"}),
        "verify_code"),
    "resend code": (True, "pending", lambda c: c.post("/api/auth/resend-verification-code", headers=SAME,
                                                       json={"email": "pending@example.com"}), "verify_code"),
    "login of an unverified account (code)": (True, "pending", lambda c: c.post("/api/login", headers=SAME, json={
        "email": "pending@example.com", "password": "Owner-Pass-1"}), "verify_code"),
    "password recovery (code)": (True, "verified", lambda c: c.post("/api/auth/request-password-reset", headers=SAME,
                                                                    json={"email": "verified@example.com"}), "reset_code"),
    "password recovery for a Google-only account (notice)": (True, "google", lambda c: c.post(
        "/api/auth/request-password-reset", headers=SAME, json={"email": "google@example.com"}), "google_notice"),
    "signup (link, codes off)": (False, None, lambda c: c.post("/api/auth/signup", headers=SAME, json={
        "name": "New", "email": "new@example.com", "password": "New-Person-1", "confirm_password": "New-Person-1"}),
        "verify_link"),
    "resend link (codes off)": (False, "pending", lambda c: c.post("/api/auth/resend-verification", headers=SAME,
                                                                   json={"email": "pending@example.com"}), "verify_link"),
    "password recovery (link, codes off)": (False, "verified-link", lambda c: c.post(
        "/api/auth/request-password-reset", headers=SAME, json={"email": "verified@example.com"}), "reset_link"),
}


@pytest.mark.parametrize("name", list(CASES))
def test_a_slow_send_does_not_block_other_requests(world, name):
    codes, setup, call, kind = CASES[name]
    api, tc, mail = world(codes)
    if setup == "pending":
        assert _signup(tc, "pending@example.com").status_code == 200
        if codes:
            _age_codes()
    elif setup == "verified":
        _verified_user(api, tc, mail)
    elif setup == "verified-link":
        assert _signup(tc, "verified@example.com").status_code == 200
        from backend.database import SessionLocal, find_user_by_email, set_email_verified
        db = SessionLocal()
        set_email_verified(db, find_user_by_email(db, "verified@example.com"))
        db.close()
    elif setup == "google":
        from backend.database import SessionLocal, create_google_user
        db = SessionLocal()
        create_google_user(db, email="google@example.com", name="G", google_sub="g-123")
        db.close()
    before = len(mail.sent)
    mail.delay = SLOW
    res, other, other_time, total = _measure(api, call)
    assert other.status_code == 200
    assert other_time < FAST, f"an unrelated request waited {other_time:.2f}s behind the email send"
    assert total >= SLOW - 0.05, "the slow send really happened during the measurement"
    assert res.status_code in (200, 403), res.text            # 403 = verification_required (unchanged semantics)
    assert [m[0] for m in mail.sent[before:]] == [kind]        # exactly the same email as before, once


def test_responses_are_unchanged_by_the_thread_pool(world):
    api, tc, mail = world(True)
    r = _signup(tc, "same@example.com")
    body = r.json()
    assert r.status_code == 200 and body["verification_email_sent"] is True and body["verification_method"] == "code"
    assert body["message"].startswith("Account created. We've sent a 6-digit code")
    code = mail.sent[-1][2]["code"]
    assert len(code) == 6 and code.isdigit()
    r = tc.post("/api/auth/verify-email-code", headers=SAME, json={"email": "same@example.com",
                                                                     "password": "Owner-Pass-1", "code": code})
    assert r.status_code == 200


def test_a_failed_slow_send_is_reported_exactly_as_before(world):
    api, tc, mail = world(True)
    mail.delay, mail.result = SLOW, False
    res, other, other_time, _ = _measure(api, CASES["signup (code)"][2])
    assert other_time < FAST
    body = res.json()
    assert res.status_code == 200 and body["verification_email_sent"] is False
    assert body["message"] == "Account created, but we couldn't send the code right now. Request a new code in a moment."
    from sqlalchemy import text
    from backend.database import SessionLocal
    db = SessionLocal()
    n = db.execute(text("select count(*) from auth_codes")).scalar()
    db.close()
    assert n == 1                                              # the code was issued; only delivery failed


def test_two_slow_sends_in_parallel_keep_state_consistent(world):
    import httpx
    api, tc, mail = world(True)
    mail.delay = 1.0

    async def run():
        transport = httpx.ASGITransport(app=api.app, client=("198.51.100.12", 50002))
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
            t0 = time.monotonic()
            rs = await asyncio.gather(*[c.post("/api/auth/signup", headers=SAME, json={
                "name": "P", "email": f"p{i}@example.com", "password": "Para-Llel-1", "confirm_password": "Para-Llel-1"})
                for i in range(3)])
            return rs, time.monotonic() - t0
    rs, elapsed = asyncio.run(run())
    assert all(r.status_code == 200 for r in rs)
    assert elapsed < 2.6                                       # ran side by side, not 3 x 1 s in a row
    from sqlalchemy import text
    from backend.database import SessionLocal
    db = SessionLocal()
    users = db.execute(text("select count(*) from users")).scalar()
    codes = db.execute(text("select count(*) from auth_codes where consumed_at is null and superseded_at is null")).scalar()
    db.close()
    assert users == 3 and codes == 3 and len(mail.sent) == 3


# ============================================================================ A. real SMTP: slow greeting, timeout
class SlowGreetingServer:
    """Accepts SMTP connections and never sends the 220 greeting within the client's timeout."""

    def __init__(self, hold=4.0):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port, self.hold, self.connections = self.sock.getsockname()[1], hold, 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._hold, args=(conn,), daemon=True).start()

    def _hold(self, conn):
        time.sleep(self.hold)
        conn.close()

    def close(self):
        self.sock.close()


@pytest.mark.parametrize("retries,lo,hi,connections", [(0, 0.9, 2.6, 1), (1, 3.8, 5.8, 2)])
def test_real_smtp_greeting_timeout_is_bounded_and_never_blocks_others(tmp_path, monkeypatch, retries, lo, hi,
                                                                       connections):
    srv = SlowGreetingServer(hold=8.0)
    try:
        api, tc = _fresh_app(monkeypatch, tmp_path, True, {
            "SMTP_HOST": "127.0.0.1", "SMTP_PORT": str(srv.port), "SMTP_USER": "test-user",
            "SMTP_PASSWORD": "not-a-real-password", "SMTP_FROM": "Zoey Wallet <support@example.com>",
            "SMTP_SECURITY": "starttls", "SMTP_TIMEOUT": "1", "SMTP_CONNECT_RETRIES": str(retries)})
        res, other, other_time, total = _measure(api, CASES["signup (code)"][2])
        assert other.status_code == 200 and other_time < FAST
        assert lo <= total <= hi, total                       # SMTP_TIMEOUT (+ the one 2 s retry pause) bounds it
        body = res.json()
        assert res.status_code == 200 and body["verification_email_sent"] is False
        assert srv.connections == connections
    finally:
        srv.close()


def test_the_change_is_confined_to_the_send_call_sites():
    import ast
    src = (ROOT / "api" / "index.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    senders = {"_issue_and_send_code", "_issue_and_send_verification_email", "_issue_and_send_password_reset_email",
               "send_google_account_notice_email", "send_verification_email", "send_password_reset_email",
               "send_verification_code_email", "send_password_reset_code_email"}
    wrapped = 0
    for fn in ast.walk(tree):
        if isinstance(fn, ast.AsyncFunctionDef):
            for c in ast.walk(fn):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Name):
                    assert c.func.id not in senders, f"blocking send left on the event loop in {fn.name}"
                    if c.func.id == "run_in_threadpool" and isinstance(c.args[0], ast.Name) and c.args[0].id in senders:
                        wrapped += 1
    assert wrapped == 8


# ============================================================================ B. runtime database guard
RC3 = "ep-billowing-wind-avrrml2g"
PROD = "ep-bitter-credit-avt4jkt2"
FAKE = "not-a-real-password-0000"
HOST = f"{RC3}-pooler.c-2.us-east-1.aws.neon.tech"
GOOD = f"postgresql://neondb_owner:{FAKE}@{HOST}/neondb?sslmode=require&channel_binding=require"


def _load(env, module="backend.database"):
    keep = {k: v for k, v in os.environ.items() if k.upper() in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME",
                                                                "PSYCOPG_IMPL", "LD_LIBRARY_PATH")}
    keep.update({"SECRET_KEY": "test-secret-key-not-for-production"}, **env)
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r}); import {module}; print('LOADED')"
    return subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True, env=keep,
                          cwd=str(ROOT / "tests"), timeout=120)


def test_guard_absent_means_unchanged_behaviour():
    for url in ("", "sqlite:///./x.db", GOOD.replace(RC3, PROD)):
        r = _load({"DATABASE_URL": url} if url else {})
        assert r.returncode == 0 and "LOADED" in r.stdout, r.stderr[-400:]


@pytest.mark.parametrize("url", [GOOD, GOOD.replace("-pooler", ""), f"postgres://u:{FAKE}@{HOST}/neondb?sslmode=verify-full",
                                 GOOD.replace(HOST, HOST.upper())])
def test_guard_accepts_rc3_preview(url):
    r = _load({"DATABASE_EXPECTED_ENDPOINT": RC3, "DATABASE_URL": url})
    assert r.returncode == 0 and "LOADED" in r.stdout, r.stderr[-400:]


def test_guard_setting_is_case_and_space_tolerant():
    r = _load({"DATABASE_EXPECTED_ENDPOINT": f"  {RC3.upper()} ", "DATABASE_URL": GOOD})
    assert r.returncode == 0


REFUSE = {
    "production pooled": GOOD.replace(RC3, PROD),
    "production direct": GOOD.replace(RC3, PROD).replace("-pooler", ""),
    "production named in options": GOOD + f"&application_name={PROD}",
    "another endpoint": GOOD.replace(RC3, "ep-quiet-river-a1b2c3d4"),
    "sslmode missing": GOOD.split("?")[0],
    "sslmode disable": GOOD.replace("sslmode=require", "sslmode=disable"),
    "sslmode prefer": GOOD.replace("sslmode=require", "sslmode=prefer"),
    "host override": GOOD + "&host=attacker.example",
    "hostaddr override": GOOD + "&hostaddr=203.0.113.9",
    "port override": GOOD + "&port=6543",
    "options": GOOD + "&options=-csearch_path%3Dx",
    "service": GOOD + "&service=prod",
    "wrong database": GOOD.replace("/neondb?", "/postgres?"),
    "look-alike domain": GOOD.replace(".neon.tech", ".neon.tech.attacker.example"),
    "IP host": GOOD.replace(HOST, "203.0.113.9"),
    "sqlite": "sqlite:///./local.db",
    "empty (no silent SQLite fallback)": "",
    "garbage": "not a url",
}


@pytest.mark.parametrize("name", sorted(REFUSE))
def test_guard_refuses_to_start(name):
    r = _load({"DATABASE_EXPECTED_ENDPOINT": RC3, "DATABASE_URL": REFUSE[name]})
    assert r.returncode != 0 and "LOADED" not in r.stdout
    assert "refusing to start" in r.stderr and "No connection was made" in r.stderr
    assert FAKE not in r.stderr and FAKE not in r.stdout


def test_guard_refuses_when_set_to_the_production_endpoint():
    r = _load({"DATABASE_EXPECTED_ENDPOINT": PROD, "DATABASE_URL": GOOD.replace(RC3, PROD)})
    assert r.returncode != 0 and "refusing to start" in r.stderr


def test_guard_stops_the_whole_application_not_just_the_module():
    r = _load({"DATABASE_EXPECTED_ENDPOINT": RC3, "DATABASE_URL": REFUSE["production pooled"]}, module="api.index")
    assert r.returncode != 0 and "refusing to start" in r.stderr


def test_guard_runs_before_any_engine_exists():
    src = (ROOT / "backend" / "database.py").read_text(encoding="utf-8")
    assert src.index("raise RuntimeError(\"DATABASE_URL is not the expected database target") < src.index("create_engine(DATABASE_URL")
