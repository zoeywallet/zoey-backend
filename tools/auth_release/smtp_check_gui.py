"""Zoey Wallet - auth release: SMTP diagnosis, one authorised test delivery, and the preview with real delivery.

  & "$env:USERPROFILE\\Downloads\\zoey-phase4b-onboarding\\.venv\\Scripts\\python.exe" -I -B `
      .\\tools\\auth_release\\smtp_check_gui.py

Enter the SAME SMTP settings production uses (copy them from Vercel -> Settings -> Environment Variables ->
Production yourself). They stay in this process's memory only: never shown, printed, logged or written to disk.
The password field is masked and cannot be copied out.

All three actions use the application's OWN transport (backend/email_sender.smtp_transaction), so a passing
diagnosis exercises exactly the code that delivers. Every step is reported separately: connect, greeting, ehlo,
starttls, ehlo_tls, auth, mail_from (sender accepted), rcpt_to (recipient accepted), data (message accepted).

  1. Diagnose (sends nothing): DNS, then connect .. auth; with the authorised mailbox filled in, also MAIL FROM
     and RCPT TO followed by RSET -- the server accepts or refuses sender and recipient, nothing is transmitted.
  Probe 3 fresh connections (sends nothing, no login): three new connections 3 s apart, each reporting TCP
     connect, the 220 greeting and timing -- shows whether fresh connections are dropped before the greeting.
  2. Send one test: ONE message, clearly marked as a delivery test, to the authorised mailbox only.
  3. Start preview with real delivery: runs tools/auth_release/auth_preview_server.py in this process with these
     settings and --allow-recipient set to that one mailbox, so the preview cannot email anyone else.

Evidence (no password, no login name, no full addresses) is written next to this file as smtp-evidence.json.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import threading
import time
from email.utils import parseaddr
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
EVIDENCE = HERE / "smtp-evidence.json"
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from backend import email_sender as es  # noqa: E402  -- the SAME transport the application uses

SMTP_KEYS = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "SMTP_SECURITY")


def mask(addr: str) -> str:
    _, a = parseaddr(addr or "")
    local, _, dom = a.partition("@")
    return f"{local[:1]}***@{dom}" if local and dom else "<none>"


def domain(addr: str) -> str:
    return parseaddr(addr or "")[1].partition("@")[2].lower()


def settings_from(cfg: dict) -> "es.SmtpSettings":
    """The settings typed in the window, passed EXPLICITLY to the transport (no environment variables, no
    module re-import). The previous tool handed them over through os.environ and a re-import, and Python kept
    the first imported module, so every send after the first silently used the first settings entered."""
    return es.SmtpSettings(host=cfg["host"].strip(), port=int(cfg["port"]), user=cfg["user"].strip(),
                           password=cfg["password"], from_addr=cfg["from"].strip(), security=cfg["security"],
                           timeout=float(cfg.get("timeout") or 15))


def apply_settings_to_process(cfg: dict) -> None:
    """For "Start preview with real delivery" only: the preview runs in THIS process, where the email module is
    already imported, so both the environment and the module's values are set."""
    for k, v in zip(SMTP_KEYS, (cfg["host"], str(cfg["port"]), cfg["user"], cfg["password"], cfg["from"], cfg["security"])):
        os.environ[k] = v
    es.SMTP_HOST, es.SMTP_PORT, es.SMTP_USER = cfg["host"], int(cfg["port"]), cfg["user"]
    es.SMTP_PASSWORD, es.SMTP_FROM = cfg["password"], cfg["from"]


def _trace_lines(trace) -> list[tuple[str, str]]:
    out = []
    for line in trace.as_lines():
        status, rest = line.split(" ", 1)
        out.append((status, rest))
    return out


def _interceptor_note(trace) -> list[tuple[str, str]]:
    if not trace.interceptor:
        return []
    return [("NOTE", f"The TLS certificate on THIS computer was issued by '{trace.interceptor}': a local program "
                     "(antivirus mail/web shield) terminates the SMTP connection here and relays it. The mail "
                     "server's own certificate is not visible from this computer, and Vercel has no such program, "
                     "so results here can differ from production. Protection was NOT disabled.")]


def diagnose(cfg: dict, recipient: str = "", *, context=None) -> tuple[list[tuple[str, str]], dict]:
    """Sends nothing. DNS, then the shared transaction up to RCPT TO (when a recipient is given) and RSET."""
    lines, ev = [], {"at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())}
    s = settings_from(cfg)
    ev.update(host=s.host, port=s.port, security=s.security, from_domain=domain(s.from_addr),
              login_domain=domain(s.user) or "(login is not an address)")
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(s.host, s.port, type=socket.SOCK_STREAM)})
        lines.append(("PASS", f"dns       {s.host} -> {', '.join(ips[:4])}"))
        ev["dns"] = ips[:4]
    except OSError as exc:
        lines.append(("FAIL", f"dns       cannot resolve {s.host} ({exc.__class__.__name__})"))
        ev["result"] = "dns"
        return lines, ev
    trace = es.smtp_transaction(s, recipient=recipient.strip() or None, context=context, retries=0)
    lines += _trace_lines(trace) + _interceptor_note(trace)
    ev["trace"] = trace.as_dict()
    ev["result"] = "ok" if trace.ok else (trace.failed.stage if trace.failed else "?")
    if recipient.strip() and trace.ok:
        lines.append(("INFO", "Sender and recipient accepted; RSET sent, so no message was transmitted."))
    fd = domain(s.from_addr)
    if fd == "zoeywallet.co":
        lines.append(("INFO", "zoeywallet.co publishes DMARC p=reject; SPF allows include:spf.cloudeu.xion.oxcs.net. "
                              "After a delivery, read the message's Authentication-Results (spf= dkim= dmarc=)."))
    return lines, ev


def send_test(cfg: dict, recipient: str, *, context=None) -> tuple[list[tuple[str, str]], dict]:
    """ONE real message to the authorised mailbox, through the application's own message builder and the same
    shared transport as diagnose(). The settings are passed explicitly every time."""
    s = settings_from(cfg)
    t = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    msg = es._new_message(to_email=recipient, subject="Your Zoey Wallet password reset code")
    msg.replace_header("From", s.from_addr)
    msg.set_content(es._code_text(name="Zoey Wallet delivery test", intro="DELIVERY TEST -- not a real request. "
                                  "This message only proves that Zoey Wallet email reaches this mailbox:",
                                  code="000000", minutes=10, footer="Sent by the owner's SMTP check tool."))
    msg.add_alternative(es._code_html(name="Zoey Wallet delivery test", intro="DELIVERY TEST -- not a real request. "
                                      "This message only proves that Zoey Wallet email reaches this mailbox:",
                                      code="000000", minutes=10, footer="Sent by the owner's SMTP check tool."),
                        subtype="html")
    trace = es.smtp_transaction(s, recipient=recipient, message=msg, context=context)
    lines = _trace_lines(trace) + _interceptor_note(trace)
    lines.insert(0, ("PASS" if trace.delivered else "FAIL",
                     f"Test message {'ACCEPTED' if trace.delivered else 'NOT accepted'} for {mask(recipient)} at {t} "
                     f"(attempts: {trace.attempts}, Message-ID {msg['Message-ID']})"))
    if trace.delivered:
        lines.append(("INFO", "Now check the inbox AND the spam folder. Open the message's original/source and note "
                              "the Authentication-Results line (spf=, dkim=, dmarc=)."))
    return lines, {"sent_at": t, "to": mask(recipient), "accepted": trace.delivered, "message_id": str(msg["Message-ID"]),
                   "trace": trace.as_dict()}


def probe_connections(cfg: dict, count: int = 3, pause: float = 3.0, *, context=None) -> tuple[list[tuple[str, str]], dict]:
    """Opens `count` fresh connections, `pause` seconds apart: TCP connect, greeting, EHLO, QUIT. Never
    authenticates, never sends. Shows whether fresh connections are dropped before the greeting."""
    s = settings_from(cfg)
    ctx = context or ssl.create_default_context()
    lines, probes = [], []
    for i in range(count):
        if i and pause:
            time.sleep(pause)
        smtp = (es._TracingSMTP_SSL(timeout=s.timeout, context=ctx) if s.security == "ssl"
                else es._TracingSMTP(timeout=s.timeout))
        t0 = time.monotonic()
        rec = {"n": i + 1, "connect_ms": None, "greeting": False, "code": None, "detail": ""}
        try:
            code, banner = smtp.connect(s.host, s.port)
            rec.update(connect_ms=smtp.zw_connected_ms, greeting=code == 220, code=code)
            smtp.ehlo()
            try:
                smtp.quit()
            except Exception:  # noqa: BLE001
                pass
        except Exception as exc:  # noqa: BLE001
            rec.update(connect_ms=smtp.zw_connected_ms,
                       detail=es._sanitize(f"{exc.__class__.__name__}: {exc}", s))
        finally:
            smtp.close()
        rec["total_ms"] = int((time.monotonic() - t0) * 1000)
        probes.append(rec)
        state = ("greeting 220" if rec["greeting"] else
                 ("TCP connect failed" if rec["connect_ms"] is None else "connected, NO greeting"))
        lines.append(("PASS" if rec["greeting"] else "FAIL",
                      f"probe {i + 1}: {state}; connect {rec['connect_ms']} ms, total {rec['total_ms']} ms {rec['detail']}".rstrip()))
    return lines, {"at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "probes": probes}


# ---------------------------------------------------------------------------------------------------------------
# Real-delivery preview launch path (ports). run_auth_release.ps1 -Port/-MailPort -> this tool's --port/--mail-port
# -> auth_preview_server.py --port/--mail-port. Defaults stay 8024 (site) and 8025 (delivery evidence).
# ---------------------------------------------------------------------------------------------------------------
DEFAULT_PORT, DEFAULT_MAIL_PORT = 8024, 8025


def _port_number(text: str) -> int:
    import argparse
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port number") from None
    if not 1024 <= value <= 65535:
        raise argparse.ArgumentTypeError(f"{value} is outside 1024-65535")
    return value


def parse_args(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Zoey Wallet SMTP check and real-delivery preview")
    ap.add_argument("--port", type=_port_number, default=DEFAULT_PORT, help="preview site port (default 8024)")
    ap.add_argument("--mail-port", type=_port_number, default=DEFAULT_MAIL_PORT,
                    help="delivery evidence page port (default 8025)")
    args = ap.parse_args(argv)
    if args.port == args.mail_port:
        ap.error("--port and --mail-port must be different")
    return args


def port_free(port: int) -> bool:
    """True when 127.0.0.1:<port> can be bound now (nothing else is listening there)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def check_preview_ports(port: int, mail_port: int) -> list[str]:
    problems = []
    for label, p in (("site", port), ("delivery evidence", mail_port)):
        if not port_free(p):
            problems.append(f"Port {p} ({label}) is already in use by another program on this computer. "
                            f"Nothing was stopped or changed. Choose free ports, e.g. "
                            f"run_auth_release.ps1 -SmtpCheck -Port 8040 -MailPort 8041.")
    return problems


def preview_urls(port: int, mail_port: int) -> dict:
    return {"site": f"http://127.0.0.1:{port}/signup", "delivery_evidence": f"http://127.0.0.1:{mail_port}/"}


def preview_argv(work: Path, recipient: str, port: int, mail_port: int, evidence: Path, *,
                 check_only: bool = False) -> list[str]:
    argv = [str(HERE / "auth_preview_server.py"), "--repo", str(REPO), "--workdir", str(work), "--email", "smtp",
            "--allow-recipient", recipient, "--port", str(port), "--mail-port", str(mail_port),
            "--evidence-out", str(evidence)]
    return argv + (["--check-only"] if check_only else [])


def launch_preview(cfg: dict, recipient: str, *, port: int, mail_port: int, work: Path | None = None,
                   evidence: Path | None = None, check_only: bool = False) -> int:
    """Starts the real-delivery preview in THIS process on the given ports. Returns the exit code
    (0 = started and stopped normally, 2 = could not start). Never raises SystemExit to the caller."""
    problems = check_preview_ports(port, mail_port)
    if problems:
        for p in problems:
            print(f"STOP {p}", flush=True)
        print(f"STOP the real-delivery preview did not start on ports {port}/{mail_port}.", flush=True)
        return 2
    work = work or Path(os.environ.get("TEMP", str(HERE))) / f"zoey-auth-preview-{int(time.time())}"
    work.mkdir(parents=True, exist_ok=True)
    evidence = evidence or (HERE / "preview-delivery-evidence.json")
    urls = preview_urls(port, mail_port)
    print(f"Starting the real-delivery preview: site {urls['site']}  delivery evidence {urls['delivery_evidence']}",
          flush=True)
    apply_settings_to_process(cfg)
    import runpy
    saved = sys.argv
    sys.argv = preview_argv(work, recipient, port, mail_port, evidence, check_only=check_only)
    try:
        runpy.run_path(str(HERE / "auth_preview_server.py"), run_name="__main__")
        code = 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 2)
    finally:
        sys.argv = saved
    if code:
        print(f"STOP the real-delivery preview did not start on ports {port}/{mail_port} (see the STOP line above).",
              flush=True)
    return code


def main(argv=None) -> int:
    args = parse_args(argv)
    import tkinter as tk
    from tkinter import ttk
    root = tk.Tk()
    root.title("Zoey Wallet - SMTP check and authorised test delivery")
    root.geometry("1040x660")
    frm = ttk.Frame(root, padding=14)
    frm.pack(fill="both", expand=True)
    fields = {}
    grid = ttk.Frame(frm)
    grid.pack(fill="x")
    spec = [("host", "SMTP_HOST", False), ("port", "SMTP_PORT", False), ("user", "SMTP_USER (login)", True),
            ("password", "SMTP_PASSWORD", True), ("from", "SMTP_FROM", False),
            ("recipient", "Authorised test mailbox (the ONLY address that may receive anything)", False)]
    for i, (key, label, masked) in enumerate(spec):
        ttk.Label(grid, text=label).grid(row=i, column=0, sticky="w", pady=2)
        var = tk.StringVar(master=root)
        e = ttk.Entry(grid, textvariable=var, width=70, show="•" if masked else "", exportselection=not masked)
        e.grid(row=i, column=1, sticky="we", pady=2)
        if masked:
            for seq in ("<<Copy>>", "<<Cut>>", "<Control-c>", "<Control-x>"):
                e.bind(seq, lambda ev: "break")
        fields[key] = var
    ttk.Label(grid, text="SMTP_SECURITY").grid(row=len(spec), column=0, sticky="w")
    sec = tk.StringVar(master=root, value="auto")
    ttk.Combobox(grid, textvariable=sec, values=("auto", "starttls", "ssl"), width=12, state="readonly").grid(
        row=len(spec), column=1, sticky="w")
    btns = ttk.Frame(frm)
    btns.pack(anchor="w", pady=8)
    out = tk.Text(frm, height=22, wrap="word", font=("Consolas", 10))
    out.pack(fill="both", expand=True)
    state: dict = {"diag_ok": False, "evidence": {}}
    pending: dict = {}

    def cfg():
        port = fields["port"].get().strip() or "587"
        s = sec.get()
        if s == "auto":
            s = "ssl" if port == "465" else "starttls"
        return {"host": fields["host"].get().strip(), "port": port, "user": fields["user"].get().strip(),
                "password": fields["password"].get(), "from": fields["from"].get().strip(), "security": s}

    def show(lines):
        for st, text in lines:
            out.insert("end", f"{st:5} {text}\n")
        out.see("end")

    def save():
        EVIDENCE.write_text(json.dumps(state["evidence"], indent=1), encoding="utf-8")

    def run(kind):
        if pending:
            return
        c = cfg()
        if not all(c[k] for k in ("host", "port", "user", "password", "from")):
            show([("STOP", "Fill in all SMTP fields.")])
            return
        rcpt = fields["recipient"].get().strip()
        if kind == "send" and (not state["diag_ok"] or "@" not in rcpt):
            show([("STOP", "Run Diagnose successfully first, and type the authorised test mailbox.")])
            return
        out.insert("end", f"\n--- {kind} ---\n")

        def work():
            try:
                _work()
            except Exception as exc:  # noqa: BLE001 -- shown in the window; never includes the settings
                pending["lines"] = [("FAIL", f"{kind} stopped: {exc.__class__.__name__}"
                                             + (" (check SMTP_PORT is a number)" if isinstance(exc, ValueError) else ""))]

        def _work():
            if kind == "diagnose":
                pending["lines"], state["evidence"]["diagnose"] = diagnose(c, rcpt if "@" in rcpt else "")
                state["diag_ok"] = state["evidence"]["diagnose"].get("result") == "ok"
            elif kind == "probe":
                pending["lines"], state["evidence"]["probe"] = probe_connections(c)
            else:
                pending["lines"], state["evidence"]["test_send"] = send_test(c, rcpt)
        pending["t"] = threading.Thread(target=work, daemon=True)
        pending["t"].start()

    def poll():
        t = pending.get("t")
        if t is not None and not t.is_alive():
            show(pending.pop("lines", []))
            pending.clear()
            save()
        root.after(150, poll)

    launch_state: dict = {}

    def start_preview():
        c, rcpt = cfg(), fields["recipient"].get().strip()
        if not state["diag_ok"] or "@" not in rcpt:
            show([("STOP", "Run Diagnose successfully first, and type the authorised test mailbox.")])
            return
        problems = check_preview_ports(args.port, args.mail_port)
        if problems:                               # the window stays open; nothing is started or stopped
            show([("STOP", p) for p in problems])
            return
        u = preview_urls(args.port, args.mail_port)
        show([("INFO", f"Starting the preview: site {u['site']} , delivery evidence {u['delivery_evidence']}. "
                       "This window closes; the PowerShell window shows the preview.")])
        root.update()
        for v in fields.values():
            v.set("")
        launch_state["request"] = (c, rcpt)       # started after the window has fully closed (below)
        root.destroy()

    ttk.Button(btns, text="1. Diagnose (sends nothing)", command=lambda: run("diagnose")).pack(side="left", padx=(0, 8))
    ttk.Button(btns, text="Probe 3 fresh connections", command=lambda: run("probe")).pack(side="left", padx=(0, 8))
    ttk.Button(btns, text="2. Send ONE test to the authorised mailbox", command=lambda: run("send")).pack(side="left", padx=(0, 8))
    ttk.Button(btns, text="3. Start preview with real delivery", command=start_preview).pack(side="left")
    urls = preview_urls(args.port, args.mail_port)
    out.insert("end", "Fill in the production SMTP settings and your authorised test mailbox, then 1. Diagnose.\n")
    out.insert("end", f"Preview ports for step 3: site {urls['site']} , delivery evidence {urls['delivery_evidence']}\n")
    root.after(150, poll)
    root.mainloop()
    if "request" in launch_state:
        c, rcpt = launch_state.pop("request")
        return launch_preview(c, rcpt, port=args.port, mail_port=args.mail_port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
