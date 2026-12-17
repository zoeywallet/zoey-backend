"""Zoey Wallet -- isolated interactive preview of the authentication release (release tooling only).

Serves the candidate on 127.0.0.1 the way Vercel serves zoeywallet.co (static files from the repository root,
the rewrites/redirects in its own vercel.json, /api/* -> the real FastAPI app), with:

  * a THROWAWAY SQLite database in --workdir (never Neon, never production; no customer data);
  * a random SECRET_KEY; COOKIE_SECURE=false (plain http on 127.0.0.1 only); no .env file is read;
  * the release switched on: AUTH_EMAIL_CODES=true, SESSION_REVOCATION_ENABLED=true, RATE_LIMIT_STORE=database;
  * every other provider/secret variable removed from THIS process (Alpaca, Twelve Data, database URLs ...).

Email -- two modes:
  capture (default)  every message is written as an .eml file into <workdir>/mail and shown by the mail viewer
                     on http://127.0.0.1:<mail-port>/ . Nothing leaves the computer.
  smtp               real delivery through the SMTP_* settings given in this process's environment (entered by
                     the owner, e.g. with enter_smtp_settings.py; never printed). Requires --allow-recipient: the
                     preview REFUSES to send to any other address, so no customer can receive anything.

Network guard (CPython audit hook, installed before the app is imported): outbound connections are refused
except loopback, and -- only in the modes that need them -- the SMTP host:port (smtp mode) and Google's
token-verification hosts (only when --google-client-id is given). Name resolution of any other host and new
processes are refused.

usage: python auth_preview_server.py --repo <candidate> --workdir <empty dir> [--port 8024] [--mail-port 8025]
                                     [--email capture|smtp --allow-recipient you@example.com]
                                     [--google-client-id <isolated test client id>] [--check-only]
"""
from __future__ import annotations

import argparse
import email
import email.policy
import html
import http.client
import json
import mimetypes
import os
import re
import secrets
import socket
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True


def say(msg: str) -> None:
    print(msg, flush=True)


def fail(msg: str) -> None:
    say(f"STOP {msg}")
    sys.exit(2)


ap = argparse.ArgumentParser()
ap.add_argument("--repo", required=True)
ap.add_argument("--workdir", required=True)
ap.add_argument("--port", type=int, default=8024)
ap.add_argument("--mail-port", type=int, default=8025)
ap.add_argument("--email", choices=("capture", "smtp"), default="capture")
ap.add_argument("--allow-recipient", action="append", default=[])
ap.add_argument("--google-client-id", default="")
ap.add_argument("--check-only", action="store_true")
ap.add_argument("--evidence-out", default="")
args = ap.parse_args()

repo, work = Path(args.repo).resolve(), Path(args.workdir).resolve()
if not (repo / "api" / "index.py").is_file() or not (repo / "vercel.json").is_file():
    fail("--repo is not a Zoey Wallet candidate")
if not work.is_dir() or any(work.iterdir()):
    fail("--workdir must be an existing, EMPTY folder")
ALLOWED_RCPT = {a.strip().lower() for a in args.allow_recipient if a.strip()}
if args.email == "smtp":
    if not ALLOWED_RCPT:
        fail("--email smtp needs --allow-recipient <the test mailbox you authorised>")
    missing = [k for k in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM") if not os.environ.get(k)]
    if missing:
        fail(f"--email smtp: these settings are not set in this window: {', '.join(missing)}")

# ---------------------------------------------------------------------------------------------- network guard
LOOPBACK = {"127.0.0.1", "::1"}
ALLOWED_HOSTS: dict[str, set[int]] = {}
if args.email == "smtp":
    ALLOWED_HOSTS[os.environ["SMTP_HOST"].strip().lower()] = {int(os.environ["SMTP_PORT"])}
if args.google_client_id:
    for h in ("www.googleapis.com", "oauth2.googleapis.com"):
        ALLOWED_HOSTS[h] = {443}
_allowed_ips: dict[str, set[int]] = {}
_blocked = {"count": 0}
_real_getaddrinfo = socket.getaddrinfo


def _guarded_getaddrinfo(host, port, *a, **k):
    h = (host.decode() if isinstance(host, bytes) else (host or "")).lower()
    if h in LOOPBACK:
        return _real_getaddrinfo(host, port, *a, **k)
    if h in ALLOWED_HOSTS:
        res = _real_getaddrinfo(host, port, *a, **k)
        for r in res:
            _allowed_ips.setdefault(r[4][0], set()).update(ALLOWED_HOSTS[h])
        return res
    _blocked["count"] += 1
    raise PermissionError(f"auth preview guard: name resolution of {h!r} refused")


socket.getaddrinfo = _guarded_getaddrinfo


def _hook(event, a):
    if event in ("socket.connect", "socket.connect_ex"):
        addr = a[1]
        if isinstance(addr, tuple) and len(addr) >= 2:
            ip, port = str(addr[0]), int(addr[1])
            if ip in LOOPBACK or port in _allowed_ips.get(ip, ()):
                return
        _blocked["count"] += 1
        raise PermissionError(f"auth preview guard: connection to {addr!r} refused")
    if event == "socket.getaddrinfo":
        h = a[0].decode() if isinstance(a[0], bytes) else a[0]
        if h is not None and str(h).lower() not in LOOPBACK and str(h).lower() not in ALLOWED_HOSTS:
            _blocked["count"] += 1
            raise PermissionError(f"auth preview guard: name resolution of {h!r} refused")
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork",
                 "os.startfile", "_winapi.CreateProcess"):
        _blocked["count"] += 1
        raise PermissionError("auth preview guard: new processes are refused")


sys.addaudithook(_hook)
for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
    os.environ.pop(var, None)
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "*"
say("OK   network guard active: loopback only" + "".join(f", {h}:{sorted(p)}" for h, p in ALLOWED_HOSTS.items()))

# ---------------------------------------------------------------------------------------------- environment
KEEP_SMTP = args.email == "smtp"
for name in ("DATABASE_URL", "DATABASE_URL_UNPOOLED", "POSTGRES_URL", "ADMIN_KEY", "ALPACA_ENABLED", "ALPACA_API_KEY_ID",
             "ALPACA_API_SECRET_KEY", "ALPACA_BASE_URL", "ANTHROPIC_API_KEY", "APP_BASE_URL", "GOOGLE_CLIENT_ID",
             "RESEND_API_KEY", "TWELVE_DATA_API_KEY", "VERCEL", "VERCEL_ENV", "COOKIE_SECURE", "SECRET_KEY",
             "CLIENT_IP_HEADER", "ALLOWED_ORIGINS", "SCHEMA_MANAGEMENT", "EMAIL_BACKEND", "EMAIL_CAPTURE_DIR"):
    os.environ.pop(name, None)
if not KEEP_SMTP:
    for name in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "SMTP_SECURITY", "SMTP_REPLY_TO"):
        os.environ.pop(name, None)
MAIL_DIR = work / "mail"
os.environ.update(
    DATABASE_URL="sqlite:///" + (work / "auth-preview.db").as_posix(), SECRET_KEY=secrets.token_hex(32),
    COOKIE_SECURE="false", AUTH_EMAIL_CODES="true", SESSION_REVOCATION_ENABLED="true", RATE_LIMIT_STORE="database",
    SCHEMA_MANAGEMENT="auto", EMAIL_BACKEND="capture" if args.email == "capture" else "smtp",
    EMAIL_CAPTURE_DIR=str(MAIL_DIR), APP_BASE_URL=f"http://127.0.0.1:{args.port}",
)
if args.google_client_id:
    os.environ["GOOGLE_CLIENT_ID"] = args.google_client_id

try:
    import dotenv  # noqa: E402
    dotenv.load_dotenv = lambda *a, **k: False          # no .env file is ever read by this process
except ImportError:
    pass
sys.path.insert(0, str(repo))
from api.index import app  # noqa: E402  (the candidate's real app)
from backend import database, email_sender  # noqa: E402

if database.engine.url.get_backend_name() != "sqlite":
    fail("database is not SQLite")

_sent = []                                            # smtp mode: masked delivery log for the evidence file
if args.email == "smtp":
    _real_deliver = email_sender._deliver

    def _allowlisted_deliver(msg, purpose):
        to = str(msg["To"]).strip().lower()
        _, addr = email.utils.parseaddr(to)
        if addr not in ALLOWED_RCPT:
            say(f"REFUSED {purpose}: recipient {email_sender.mask_address(addr)} is not the authorised test mailbox")
            _sent.append({"purpose": purpose, "to": email_sender.mask_address(addr), "result": "refused-not-allowlisted"})
            return False
        email_sender.last_trace = None
        ok = _real_deliver(msg, purpose)
        trace = email_sender.last_trace
        _sent.append({"purpose": purpose, "to": email_sender.mask_address(addr), "result": "accepted" if ok else "failed",
                      "message_id": str(msg["Message-ID"]), "at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                      "trace": trace.as_dict() if trace else None, "lines": trace.as_lines() if trace else []})
        if args.evidence_out:                 # saved after every delivery, so closing the window loses nothing
            Path(args.evidence_out).write_text(json.dumps({"checks": checks, "email_mode": args.email,
                                                            "deliveries": _sent}, indent=1), encoding="utf-8")
        say(f"MAIL {purpose} -> {email_sender.mask_address(addr)}: {'ACCEPTED by the SMTP server' if ok else 'FAILED'}")
        for line in (trace.as_lines() if trace else []):
            say(f"     {line}")
        return ok
    email_sender._deliver = _allowlisted_deliver

# ---------------------------------------------------------------------------------------------- site server
VCFG = json.loads((repo / "vercel.json").read_text(encoding="utf-8"))
STATIC_HEADERS = [(b"cache-control", b"public, max-age=0, must-revalidate")]
HIDDEN = re.compile(r"(^|/)\.")


def _match(source, path):
    if "(" in source:
        return re.fullmatch(source + "/?", path) is not None
    if source.endswith("/:path*"):
        base = source[: -len("/:path*")]
        return path == base or path.startswith(base + "/")
    return path == source


def _static_file(path):
    rel = path.lstrip("/")
    if not rel or HIDDEN.search(rel) or ".." in rel.split("/"):
        return None
    f = (repo / rel).resolve()
    try:
        f.relative_to(repo)
    except ValueError:
        return None
    return f if f.is_file() else None


async def _send(send, status, body, ctype, extra=()):
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", ctype.encode()), (b"content-length", str(len(body)).encode())] + list(extra)})
    await send({"type": "http.response.body", "body": body})


async def _send_file(send, f, head):
    body = f.read_bytes()
    ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
    if ctype.startswith("text/") or ctype in ("application/javascript", "application/json", "image/svg+xml"):
        ctype += "; charset=utf-8"
    await _send(send, 200, b"" if head else body, ctype, STATIC_HEADERS)


async def site(scope, receive, send):
    if scope["type"] != "http":
        return await app(scope, receive, send)
    path, head = scope["path"], scope["method"] == "HEAD"
    if path.startswith("/api/") or path == "/api":
        return await app(scope, receive, send)
    for rd in VCFG.get("redirects", []):
        if _match(rd["source"], path):
            return await _send(send, 308 if rd.get("permanent", True) else 307, b"", "text/plain",
                               [(b"location", rd["destination"].encode())])
    if path == "/":
        return await _send_file(send, repo / "index.html", head)
    f = _static_file(path)
    if f is not None:
        return await _send_file(send, f, head)
    for rw in VCFG.get("rewrites", []):
        if _match(rw["source"], path):
            if rw["destination"].startswith("/api/"):
                return await app(scope, receive, send)
            f = _static_file(rw["destination"])
            if f is not None:
                return await _send_file(send, f, head)
    return await _send(send, 404, b"The page could not be found\n\nNOT_FOUND\n", "text/plain; charset=utf-8", STATIC_HEADERS)


# ---------------------------------------------------------------------------------------------- mail viewer
def _messages():
    out = []
    for p in sorted(MAIL_DIR.glob("*.eml"), reverse=True) if MAIL_DIR.is_dir() else []:
        msg = email.message_from_bytes(p.read_bytes(), policy=email.policy.default)
        part = msg.get_body(preferencelist=("plain",))
        out.append({"file": p.name, "to": str(msg["To"]), "subject": str(msg["Subject"]), "date": str(msg["Date"]),
                    "text": part.get_content() if part else ""})
    return out


async def mailview(scope, receive, send):
    if scope["type"] != "http":
        return
    if scope["path"] == "/messages.json":
        return await _send(send, 200, json.dumps(_messages()).encode(), "application/json", [(b"cache-control", b"no-store")])
    if scope["path"] == "/deliveries.json":
        return await _send(send, 200, json.dumps(_sent).encode(), "application/json", [(b"cache-control", b"no-store")])
    if args.email == "smtp":
        rows = "".join(
            f"<article><header><b>{'ACCEPTED' if d['result'] == 'accepted' else d['result'].upper()} &middot; "
            f"{html.escape(d['purpose'])}</b><span>{html.escape(d['to'])} &middot; {html.escape(d.get('at', ''))}"
            f" &middot; {html.escape(d.get('message_id', ''))}</span></header>"
            f"<pre>{html.escape(chr(10).join(d.get('lines') or []))}</pre></article>" for d in reversed(_sent))
    else:
        rows = "".join(
            f"<article><header><b>{html.escape(m['subject'])}</b><span>{html.escape(m['to'])} &middot; {html.escape(m['date'])}</span>"
            f"</header><pre>{html.escape(m['text'])}</pre></article>" for m in _messages())
    note = (f"Real delivery mode: messages go ONLY to {html.escape(', '.join(sorted(ALLOWED_RCPT)))}. Below: each "
            "delivery's SMTP stages (no codes are shown here; read them in that mailbox)." if args.email == "smtp"
            else "Captured messages (nothing is sent). Newest first; refresh after each step.")
    page = f"""<!doctype html><meta charset="utf-8"><title>Zoey auth preview - captured mail</title>
<meta http-equiv="refresh" content="5">
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:24px;background:#F7F6F3;color:#0A0E14}}h1{{font-size:18px}}
article{{background:#fff;border:1px solid #e3e1db;border-radius:10px;margin:0 0 14px;padding:14px 16px;max-width:760px}}
header{{display:flex;flex-direction:column;gap:2px;margin-bottom:8px}}header span{{color:#5b6170;font-size:12.5px}}
pre{{white-space:pre-wrap;margin:0;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace}}</style>
<h1>Zoey Wallet auth preview &mdash; {"deliveries" if args.email == "smtp" else "outbox"} (preview tool, not part of the site)</h1><p>{note}</p>{rows or '<p>No messages yet.</p>'}"""
    return await _send(send, 200, page.encode(), "text/html; charset=utf-8", [(b"cache-control", b"no-store")])


import uvicorn  # noqa: E402


def _listen(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    s.bind(("127.0.0.1", port))
    s.listen(128)
    return s


servers = []
for application, port in ((site, args.port), (mailview, args.mail_port)):
    try:
        sock = _listen(port)
    except OSError as exc:
        fail(f"could not listen on 127.0.0.1:{port} ({exc.__class__.__name__}): another program is using it. Nothing "
             f"was stopped or changed. Start again with free ports, e.g. -Port 8040 -MailPort 8041.")
    srv = uvicorn.Server(uvicorn.Config(application, host="127.0.0.1", port=port, log_level="warning", loop="asyncio",
                                        lifespan="off"))
    threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True).start()
    servers.append(srv)
for _ in range(150):
    if all(s.started for s in servers):
        break
    time.sleep(0.1)

# ---------------------------------------------------------------------------------------------- self-check
checks = []


def check(name, ok, detail=""):
    checks.append({"check": name, "passed": bool(ok), "detail": str(detail)[:200]})
    say(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok else f"  ({detail})"))


def call(method, path, body=None, port=None):
    conn = http.client.HTTPConnection("127.0.0.1", port or args.port, timeout=30)
    try:
        h = {"Host": f"127.0.0.1:{port or args.port}", "Origin": f"http://127.0.0.1:{args.port}"}
        if body is not None:
            h["Content-Type"] = "application/json"
            body = json.dumps(body)
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


try:
    for url in ("/", "/signup", "/login", "/forgot-password.html", "/reset-password.html", "/dashboard"):
        st, _ = call("GET", url)
        check(f"page {url} served", st == 200, st)
    st, body = call("GET", "/api/auth/config")
    cfg = json.loads(body)
    check("6-digit codes switched on", st == 200 and cfg.get("emailCodes") is True, body[:120])
    check("Google client id is the isolated one (or none)", cfg.get("googleClientId", "") == args.google_client_id,
          "set" if cfg.get("googleClientId") else "none")
    st, _ = call("GET", "/", port=args.mail_port)
    check("mail viewer served", st == 200, st)
    rep = database.schema_report()
    check("throwaway SQLite schema complete (auth_codes, user_sessions, auth_rate_limits)",
          rep.get("missing") == [] and rep.get("mode") == "auto", rep)
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        check("outbound network refused", False, "connected")
    except PermissionError:
        check("outbound network refused", True)
    except OSError as exc:
        check("outbound network refused", False, exc.__class__.__name__)
except Exception as exc:  # noqa: BLE001
    check("self-check ran", False, f"{exc.__class__.__name__}: {exc}")

failed = [c for c in checks if not c["passed"]]
say(f"\n{len(checks) - len(failed)}/{len(checks)} self-checks passed")
if args.evidence_out:
    Path(args.evidence_out).write_text(json.dumps({"checks": checks, "email_mode": args.email,
                                                    "deliveries": _sent}, indent=1), encoding="utf-8")
if failed:
    fail("self-check failed; nothing to review.")
if args.check_only:
    sys.exit(0)

say(f"""
Zoey Wallet auth preview is running (throwaway database, {args.email} mail):
  site         http://127.0.0.1:{args.port}/signup   (also /login, /forgot-password.html)
  {'delivery evidence' if args.email == 'smtp' else 'mail viewer      '} http://127.0.0.1:{args.mail_port}/      {'(real delivery to ' + ', '.join(sorted(ALLOWED_RCPT)) + ' only)' if args.email == 'smtp' else ''}
  {'evidence file     ' + str(Path(args.evidence_out).resolve()) if args.evidence_out else ''}
Press Ctrl+C to stop. Closing this window deletes nothing; delete the work folder when done.
""")
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    if args.evidence_out:
        Path(args.evidence_out).write_text(json.dumps({"checks": checks, "email_mode": args.email,
                                                        "deliveries": _sent}, indent=1), encoding="utf-8")
    say("stopped")
