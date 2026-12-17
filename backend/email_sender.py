"""
Sends the app's own transactional email (right now: just the "verify your
email" message) via SMTP, using provider-neutral environment variable
names -- SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM -- so
this module works against any STARTTLS-capable SMTP provider rather than
being hard-wired to one. SMTP_USER is the SMTP login name; SMTP_FROM is
the address that appears in the "From" header. They're kept as two
separate settings (rather than reusing SMTP_USER for both, as the earlier
Gmail-specific implementation did) since not every provider requires the
authenticated account and the From address to be identical -- some allow
sending as a verified alias distinct from the login name.

This module deliberately has ONLY authentication-adjacent scope: it sends
mail that this server itself composes and signs (a verification link), via
plain SMTP credentials. It does not use any provider's HTTP API, does not
request any OAuth scope, and has nothing to do with the separate
"Continue with Google" SIGN-IN feature in backend/google_auth.py -- that's
Google *identity* verification (who is this person), this is Zoey's own
outbound mail (an email *to* that person). See backend/google_auth.py's
own docstring for the identity side.

Every function here fails soft: a misconfigured or down mail server must
never crash the request that triggered it (a signup, a resend). Technical
detail (the real SMTP exception) is logged server-side only; nothing about
*why* delivery failed is ever returned to the caller/HTTP response -- see
api/index.py's use of these functions for the generic
"we couldn't send the verification email" message shown to the user instead.
"""

from __future__ import annotations

import html
import logging
import os
import smtplib
import ssl
import time
import uuid
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from pathlib import Path

logger = logging.getLogger("zoey.email")

SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "")


def _parse_smtp_port(raw: str) -> int | None:
    """Safely converts the SMTP_PORT env var (always a string, since env
    vars are strings) to an int. Returns None -- rather than raising, or
    silently falling back to a guessed port -- for anything that isn't a
    valid integer, so a typo'd SMTP_PORT reliably shows up as "not
    configured" (see is_email_configured() below) instead of either
    crashing this module's import or quietly trying to connect on the
    wrong port."""
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


SMTP_PORT = _parse_smtp_port(os.environ.get("SMTP_PORT", "587"))

# ---------------------------------------------------------------------------
# Auth release additions
#
# SMTP_SECURITY   starttls | ssl. Unset: "ssl" (implicit TLS) when SMTP_PORT is
#                 465, otherwise "starttls". Production 03efe96 only speaks
#                 STARTTLS, so a provider configured for port 465 can never
#                 deliver (candidate cause C3 in AUTH-EMAIL-INVESTIGATION.md).
#                 Both modes now verify the server certificate and host name;
#                 03efe96 calls starttls() without a context, which does not.
# SMTP_TIMEOUT    seconds, default 15.
# SMTP_REPLY_TO   optional Reply-To header.
# EMAIL_ALLOWED_RECIPIENTS  optional comma-separated list. When set (staging / preview only), mail to any other
#                 address is refused before any connection. Must stay unset in production.
# EMAIL_BACKEND   smtp (default) | capture. "capture" writes each message as an
#                 .eml file into EMAIL_CAPTURE_DIR instead of sending it -- for
#                 the isolated local preview only; ignored on Vercel production.
# ---------------------------------------------------------------------------

_SECURITY_MODES = ("starttls", "ssl")


def smtp_security() -> str:
    raw = os.environ.get("SMTP_SECURITY", "").strip().lower()
    if raw in _SECURITY_MODES:
        return raw
    return "ssl" if SMTP_PORT == 465 else "starttls"


def email_backend() -> str:
    raw = os.environ.get("EMAIL_BACKEND", "smtp").strip().lower()
    if raw == "capture":
        if os.environ.get("VERCEL_ENV", "").strip().lower() == "production":
            logger.error("EMAIL_BACKEND=capture is not allowed in production; using smtp")
            return "smtp"
        return "capture"
    return "smtp"


def mask_address(address: str) -> str:
    """j***@example.com -- logs never carry a full recipient address."""
    _, addr = parseaddr(address or "")
    local, _, domain = addr.partition("@")
    if not local or not domain:
        return "<invalid>"
    return f"{local[0]}***@{domain}"


def is_email_configured() -> bool:
    """True once real SMTP configuration is present: SMTP_HOST, SMTP_USER,
    SMTP_PASSWORD, and SMTP_FROM must all be non-blank, and SMTP_PORT must
    have parsed to a valid integer. Callers use this to decide whether to
    even attempt a send, and to log a clear, specific reason rather than an
    SMTP stack trace when nothing is configured yet."""
    return bool(SMTP_HOST and SMTP_USER and SMTP_PASSWORD and SMTP_FROM and SMTP_PORT is not None)


def _transport_ready() -> bool:
    return email_backend() == "capture" or is_email_configured()


def _from_address() -> str:
    return SMTP_FROM or "Zoey Wallet <no-reply@localhost>"


def _new_message(*, to_email: str, subject: str) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = _from_address()
    msg["To"] = to_email
    msg["Date"] = formatdate(localtime=False)
    _, from_addr = parseaddr(_from_address())
    msg["Message-ID"] = make_msgid(domain=from_addr.partition("@")[2] or "localhost")
    reply_to = os.environ.get("SMTP_REPLY_TO", "").strip()
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Auto-Submitted"] = "auto-generated"
    return msg


# ---------------------------------------------------------------------------
# Shared SMTP transport (auth release, SMTP correction)
#
# ONE implementation for both the diagnostic tool and real delivery, so a
# passing diagnosis exercises exactly the code that sends. Every step is
# recorded separately, with its duration and the server's status code:
#
#   connect     TCP connection (plus the TLS handshake for implicit TLS)
#   greeting    the server's 220 banner (smtplib folds this into "connect")
#   ehlo        EHLO and the advertised capabilities
#   starttls    STARTTLS with certificate + host-name verification
#   ehlo_tls    EHLO again inside TLS
#   auth        AUTH (235 expected)
#   mail_from   sender accepted (250)
#   rcpt_to     recipient accepted (250/251)
#   data        message accepted for delivery (250, with the server's queue reply)
#   quit        orderly close (a failure here after "data" is not a delivery failure)
#
# Diagnosis runs connect..rcpt_to and then RSET: nothing is sent. Details are
# sanitized: the password, login name and any e-mail address are removed
# before anything is logged or shown.
# ---------------------------------------------------------------------------

import email.generator  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402

LOCAL_TLS_INTERCEPTORS = ("avast", "avg ", "kaspersky", "eset", "bitdefender", "norton", "mcafee", "sophos", "fortinet")
_ADDR_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


@dataclass
class SmtpSettings:
    host: str
    port: int | None
    user: str
    password: str
    from_addr: str
    security: str = "starttls"          # starttls | ssl
    timeout: float = 15.0

    @classmethod
    def from_env(cls) -> "SmtpSettings":
        """The configured settings, read at CALL time (module values, which
        come from SMTP_* at import; tests may replace them)."""
        try:
            timeout = float(os.environ.get("SMTP_TIMEOUT", "15") or 15)
        except ValueError:
            timeout = 15.0
        return cls(host=SMTP_HOST, port=SMTP_PORT, user=SMTP_USER, password=SMTP_PASSWORD, from_addr=SMTP_FROM,
                   security=smtp_security(), timeout=timeout)

    def complete(self) -> bool:
        return bool(self.host and self.user and self.password and self.from_addr and self.port is not None)


@dataclass
class SmtpStep:
    stage: str
    ok: bool
    ms: int
    code: int | None = None
    detail: str = ""


@dataclass
class SmtpTrace:
    steps: list = field(default_factory=list)
    attempts: int = 0
    delivered: bool = False
    interceptor: str = ""                # e.g. "Avast Web/Mail Shield Root" when a local program terminates TLS

    @property
    def failed(self) -> SmtpStep | None:
        return next((s for s in self.steps if not s.ok and s.stage != "quit"), None)

    @property
    def ok(self) -> bool:
        return self.failed is None

    def as_lines(self) -> list[str]:
        out = []
        for s in self.steps:
            code = f" {s.code}" if s.code is not None else ""
            out.append(f"{'PASS' if s.ok else 'FAIL'} {s.stage:<9}{code} {s.ms} ms {s.detail}".rstrip())
        return out

    def as_dict(self) -> dict:
        return {"attempts": self.attempts, "delivered": self.delivered, "interceptor": self.interceptor,
                "steps": [s.__dict__ for s in self.steps]}


def _sanitize(text: object, settings: SmtpSettings) -> str:
    text = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)
    for secret in (settings.password, settings.user):
        if secret:
            text = text.replace(secret, "[hidden]")
    text = _ADDR_RE.sub(lambda m: mask_address(m.group(0)), text)
    return " ".join(text.split())[:240]


class _TracingSMTP(smtplib.SMTP):
    """smtplib.SMTP whose connect() reports TCP connect and the greeting separately."""
    zw_connected_ms: int | None = None
    zw_peer: str = ""

    def connect(self, host="localhost", port=0, source_address=None):
        # Python <= 3.12 records the server name for TLS (self._host, used as server_hostname by starttls()
        # and SMTP_SSL) only in __init__; 3.13+ also records it here. Without this, a client created without
        # a host and then connect()ed has no name, and certificate/host-name verification (correctly) refuses
        # to start TLS: "check_hostname requires server_hostname". Verification is unchanged.
        self._host = host
        return super().connect(host, port, source_address)

    def _get_socket(self, host, port, timeout):
        t = time.monotonic()
        sock = super()._get_socket(host, port, timeout)
        self.zw_connected_ms = int((time.monotonic() - t) * 1000)
        try:
            self.zw_peer = sock.getpeername()[0]
        except OSError:
            self.zw_peer = ""
        return sock


class _TracingSMTP_SSL(smtplib.SMTP_SSL):
    zw_connected_ms: int | None = None
    zw_peer: str = ""

    def connect(self, host="localhost", port=0, source_address=None):
        # Python <= 3.12 records the server name for TLS (self._host, used as server_hostname by starttls()
        # and SMTP_SSL) only in __init__; 3.13+ also records it here. Without this, a client created without
        # a host and then connect()ed has no name, and certificate/host-name verification (correctly) refuses
        # to start TLS: "check_hostname requires server_hostname". Verification is unchanged.
        self._host = host
        return super().connect(host, port, source_address)

    def _get_socket(self, host, port, timeout):
        t = time.monotonic()
        sock = super()._get_socket(host, port, timeout)
        self.zw_connected_ms = int((time.monotonic() - t) * 1000)
        try:
            self.zw_peer = sock.getpeername()[0]
        except OSError:
            self.zw_peer = ""
        return sock


def _cert_summary(sock) -> tuple[str, str, str]:
    try:
        cert = sock.getpeercert() or {}
    except (AttributeError, ValueError):
        cert = {}
    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    issuer_name = issuer.get("organizationName") or issuer.get("commonName") or "?"
    return subject.get("commonName", "?"), issuer_name, cert.get("notAfter", "?")


def _flatten(msg: EmailMessage) -> bytes:
    buf = io.BytesIO()
    email.generator.BytesGenerator(buf, policy=msg.policy.clone(linesep="\r\n")).flatten(msg, linesep="\r\n")
    return buf.getvalue()


def _one_attempt(settings: SmtpSettings, trace: SmtpTrace, *, recipient: str | None, message: EmailMessage | None,
                 context: ssl.SSLContext) -> bool:
    """Returns True when it is safe to retry (failed before any command was sent)."""
    steps = trace.steps

    def step(stage, ok, t0, code=None, detail=""):
        steps.append(SmtpStep(stage, ok, int((time.monotonic() - t0) * 1000), code, _sanitize(detail, settings)))

    implicit = settings.security == "ssl"
    smtp = (_TracingSMTP_SSL(timeout=settings.timeout, context=context) if implicit
            else _TracingSMTP(timeout=settings.timeout))
    t0 = time.monotonic()
    try:
        code, banner = smtp.connect(settings.host, settings.port)
    except Exception as exc:  # noqa: BLE001
        if smtp.zw_connected_ms is None:
            step("connect", False, t0, None, f"{exc.__class__.__name__}: {exc}")
        else:
            steps.append(SmtpStep("connect", True, smtp.zw_connected_ms, None,
                                  f"{'TCP+TLS' if implicit else 'TCP'} to {smtp.zw_peer}:{settings.port}"))
            step("greeting", False, t0, None,
                 f"{exc.__class__.__name__}: {exc} -- the connection opened but no 220 greeting arrived "
                 f"(closed by the other end, or no reply within {settings.timeout:g}s)")
        smtp.close()
        return True
    steps.append(SmtpStep("connect", True, smtp.zw_connected_ms or 0, None,
                          f"{'TCP+TLS' if implicit else 'TCP'} to {smtp.zw_peer}:{settings.port}"))
    if code != 220:
        step("greeting", False, t0, code, banner)
        smtp.close()
        return False
    step("greeting", True, t0, code, banner.split(b" ")[0] if isinstance(banner, bytes) else "")
    stage = "ehlo"
    sent_message = False
    try:
        t0 = time.monotonic()
        code, _ = smtp.ehlo()
        step("ehlo", code == 250, t0, code, "capabilities: " + ", ".join(sorted(k.upper() for k in smtp.esmtp_features)))
        if code != 250:
            return False
        if implicit:
            cn, issuer, expires = _cert_summary(smtp.sock)
        else:
            stage = "starttls"
            t0 = time.monotonic()
            if not smtp.has_extn("starttls"):
                step("starttls", False, t0, None, "the server does not offer STARTTLS on this port")
                return False
            code, _ = smtp.starttls(context=context)
            cn, issuer, expires = _cert_summary(smtp.sock)
            step("starttls", True, t0, code, f"{smtp.sock.version()} certificate CN={cn}, issuer {issuer}, "
                                             f"expires {expires}; host name verified")
            stage = "ehlo_tls"
            t0 = time.monotonic()
            code, _ = smtp.ehlo()
            step("ehlo_tls", code == 250, t0, code, "AUTH " + (smtp.esmtp_features.get("auth") or "(none)").upper())
            if code != 250:
                return False
        if any(name in issuer.lower() for name in LOCAL_TLS_INTERCEPTORS):
            trace.interceptor = issuer
        stage = "auth"
        t0 = time.monotonic()
        code, _ = smtp.login(settings.user, settings.password)
        step("auth", True, t0, code, "credentials accepted")
        if recipient:
            sender = parseaddr(settings.from_addr)[1]
            body = _flatten(message) if message is not None else b""
            options = []
            if message is not None and any(b > 127 for b in body) and smtp.has_extn("8bitmime"):
                options.append("BODY=8BITMIME")
            stage = "mail_from"
            t0 = time.monotonic()
            code, resp = smtp.mail(sender, options)
            step("mail_from", code == 250, t0, code, resp)
            if code != 250:
                return False
            stage = "rcpt_to"
            t0 = time.monotonic()
            code, resp = smtp.rcpt(recipient)
            step("rcpt_to", code in (250, 251), t0, code, resp)
            if code not in (250, 251):
                return False
            if message is None:
                smtp.rset()                             # diagnosis: nothing is sent
            else:
                stage = "data"
                t0 = time.monotonic()
                code, resp = smtp.data(body)
                sent_message = code == 250
                step("data", sent_message, t0, code, resp)
                trace.delivered = sent_message
                if not sent_message:
                    return False
        stage = "quit"
        t0 = time.monotonic()
        try:
            code, _ = smtp.quit()
            step("quit", True, t0, code)
        except Exception as exc:  # noqa: BLE001 -- after acceptance this is not a delivery failure
            step("quit", False, t0, None, f"{exc.__class__.__name__}: {exc}")
        return False
    except smtplib.SMTPResponseException as exc:
        step(stage, False, t0, exc.smtp_code, exc.smtp_error)
    except Exception as exc:  # noqa: BLE001
        step(stage, False, t0, getattr(exc, "smtp_code", None), f"{exc.__class__.__name__}: {exc}")
    finally:
        smtp.close()
    return False


def smtp_transaction(settings: SmtpSettings, *, recipient: str | None = None, message: EmailMessage | None = None,
                     retries: int | None = None, context: ssl.SSLContext | None = None) -> SmtpTrace:
    """Runs one SMTP session with `settings`. With a recipient but no message
    it stops after RCPT TO (RSET; nothing sent); with a message it sends it.
    A failure before any SMTP command was sent (connect / greeting) is retried
    `retries` times (SMTP_CONNECT_RETRIES, default 1) after 2 s -- safe, as
    nothing has been transmitted yet. `context` is for tests only; it defaults
    to the system trust store with certificate and host-name verification."""
    trace = SmtpTrace()
    if settings.security not in _SECURITY_MODES:
        trace.steps.append(SmtpStep("connect", False, 0, None, f"unknown security mode {settings.security!r}"))
        return trace
    context = context or ssl.create_default_context()
    if retries is None:
        try:
            retries = max(0, min(3, int(os.environ.get("SMTP_CONNECT_RETRIES", "1"))))
        except ValueError:
            retries = 1
    for attempt in range(retries + 1):
        trace.attempts = attempt + 1
        if attempt:
            time.sleep(2)
            trace.steps.append(SmtpStep("retry", True, 2000, None, f"attempt {attempt + 1}: nothing had been sent"))
        retryable = _one_attempt(settings, trace, recipient=recipient, message=message, context=context)
        if trace.ok or not retryable:
            break
    return trace


def _deliver(msg: EmailMessage, purpose: str) -> bool:
    """Hands `msg` to the configured transport. Never raises. Logs one
    sanitized line per SMTP step at INFO and a one-line summary on failure:
    never the credentials, never the message body (it holds a code or a link),
    and never a full e-mail address."""
    to = mask_address(str(msg["To"]))
    rcpt = parseaddr(str(msg["To"]))[1].strip()
    allowed = {a.strip().lower() for a in os.environ.get("EMAIL_ALLOWED_RECIPIENTS", "").split(",") if a.strip()}
    if allowed and rcpt.lower() not in allowed:
        # Staging/preview safety: with EMAIL_ALLOWED_RECIPIENTS set, nothing goes to any other address.
        # Leave it unset in production.
        logger.warning("%s: recipient %s is not in EMAIL_ALLOWED_RECIPIENTS; not sent", purpose, to)
        return False
    if email_backend() == "capture":
        out = Path(os.environ.get("EMAIL_CAPTURE_DIR", "captured-mail"))
        try:
            out.mkdir(parents=True, exist_ok=True)
            name = f"{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}.eml"
            (out / name).write_bytes(bytes(msg))
            logger.info("%s: captured as %s (to=%s)", purpose, name, to)
            return True
        except OSError as exc:
            logger.error("%s: capture failed (%s)", purpose, exc.__class__.__name__)
            return False

    settings = SmtpSettings.from_env()
    trace = smtp_transaction(settings, recipient=rcpt, message=msg)
    for line in trace.as_lines():
        logger.info("%s: smtp %s", purpose, line)
    global last_trace
    last_trace = trace
    if trace.delivered:
        logger.info("%s: accepted by the SMTP server (to=%s, mode=%s, attempts=%s)", purpose, to,
                    settings.security, trace.attempts)
        return True
    failed = trace.failed
    logger.error("%s: delivery failed at stage=%s mode=%s port=%s error=%s smtp_code=%s attempts=%s (to=%s)",
                 purpose, failed.stage if failed else "?", settings.security, settings.port,
                 (failed.detail.split(":")[0] if failed and failed.detail else "?"),
                 failed.code if failed else None, trace.attempts, to)
    return False


last_trace: SmtpTrace | None = None   # the most recent real-delivery trace (diagnostic tool / preview only)


def _not_configured(purpose: str, to_email: str) -> None:
    logger.error(
        "%s: SMTP is not fully configured (SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASSWORD/SMTP_FROM) -- "
        "cannot send to %s. Presence check: SMTP_HOST=%s SMTP_PORT=%s SMTP_USER=%s SMTP_PASSWORD=%s SMTP_FROM=%s",
        purpose, mask_address(to_email), bool(SMTP_HOST), SMTP_PORT is not None, bool(SMTP_USER),
        bool(SMTP_PASSWORD), bool(SMTP_FROM),
    )


# ---------------------------------------------------------------------------
# Auth release: one-time code emails
# ---------------------------------------------------------------------------

_BRAND = "Zoey Wallet"
_NEVER_ASK = "Zoey Wallet will never ask you for this code by phone, chat or email."


def _code_html(*, name: str, intro: str, code: str, minutes: int, footer: str) -> str:
    return f"""\
<html>
  <body style="margin:0; padding:24px; background:#F7F6F3; font-family:-apple-system, Helvetica, Arial, sans-serif; color:#0A0E14; line-height:1.55;">
    <div style="max-width:480px; margin:0 auto; background:#ffffff; border-radius:12px; padding:28px;">
      <p style="margin:0 0 14px;">Hi {html.escape(name or "there")},</p>
      <p style="margin:0 0 18px;">{html.escape(intro)}</p>
      <p style="margin:0 0 18px; font-family:-apple-system, BlinkMacSystemFont, 'Trebuchet MS', Roboto, Ubuntu, sans-serif; font-variant-numeric:lining-nums tabular-nums; font-feature-settings:'tnum' 1, 'lnum' 1; font-size:30px; font-weight:700; letter-spacing:8px;">{html.escape(code)}</p>
      <p style="margin:0 0 18px; color:#4a5160; font-size:14px;">This code expires in {int(minutes)} minutes and can be used once. {_NEVER_ASK}</p>
      <p style="margin:0; color:#4a5160; font-size:13px;">{html.escape(footer)}</p>
      <p style="margin:18px 0 0;">&mdash; {_BRAND}</p>
    </div>
  </body>
</html>
"""


def _code_text(*, name: str, intro: str, code: str, minutes: int, footer: str) -> str:
    return (f"Hi {name or 'there'},\n\n{intro}\n\n    {code}\n\n"
            f"This code expires in {int(minutes)} minutes and can be used once. {_NEVER_ASK}\n\n"
            f"{footer}\n\n— {_BRAND}\n")


def _send_code(purpose: str, *, to_email: str, name: str, code: str, minutes: int,
               subject: str, intro: str, footer: str) -> bool:
    if not _transport_ready():
        _not_configured(purpose, to_email)
        return False
    msg = _new_message(to_email=to_email, subject=subject)
    msg.set_content(_code_text(name=name, intro=intro, code=code, minutes=minutes, footer=footer))
    msg.add_alternative(_code_html(name=name, intro=intro, code=code, minutes=minutes, footer=footer), subtype="html")
    return _deliver(msg, purpose)


def send_verification_code_email(*, to_email: str, name: str, code: str, minutes: int) -> bool:
    """Signup verification code. Returns whether the transport accepted it."""
    return _send_code(
        "send_verification_code_email", to_email=to_email, name=name, code=code, minutes=minutes,
        subject="Your Zoey Wallet verification code",
        intro="Use this code to verify your email address and finish creating your Zoey Wallet account:",
        footer=("If you didn't create a Zoey Wallet account, you can ignore this email: nobody can use an "
                "account with this address without this code. To take control of the address, use "
                "“Forgot password?” on the Zoey Wallet login page."),
    )


def send_password_reset_code_email(*, to_email: str, name: str, code: str, minutes: int) -> bool:
    """Password-recovery code. Returns whether the transport accepted it."""
    return _send_code(
        "send_password_reset_code_email", to_email=to_email, name=name, code=code, minutes=minutes,
        subject="Your Zoey Wallet password reset code",
        intro="We received a request to reset your Zoey Wallet password. Enter this code to continue:",
        footer=("If you didn't request a password reset, you can ignore this email; your password will not "
                "change. Resetting your password signs you out on every device."),
    )


def send_google_account_notice_email(*, to_email: str, name: str, login_url: str) -> bool:
    """Sent instead of a reset code when the address belongs to a Google-only
    account (there is no Zoey password to reset). Holds no code and no link
    that changes anything; the public response is identical either way."""
    purpose = "send_google_account_notice_email"
    if not _transport_ready():
        _not_configured(purpose, to_email)
        return False
    msg = _new_message(to_email=to_email, subject="Signing in to Zoey Wallet")
    body = ("We received a request to reset the password for this address. This Zoey Wallet account signs in "
            "with Google, so there is no Zoey Wallet password to reset. Use “Continue with Google” on "
            "the login page instead. If you didn't make this request, you can ignore this email.")
    msg.set_content(f"Hi {name or 'there'},\n\n{body}\n\n{login_url}\n\n— {_BRAND}\n")
    msg.add_alternative(f"""\
<html>
  <body style="margin:0; padding:24px; background:#F7F6F3; font-family:-apple-system, Helvetica, Arial, sans-serif; color:#0A0E14; line-height:1.55;">
    <div style="max-width:480px; margin:0 auto; background:#ffffff; border-radius:12px; padding:28px;">
      <p style="margin:0 0 14px;">Hi {html.escape(name or "there")},</p>
      <p style="margin:0 0 18px;">{html.escape(body)}</p>
      <p style="margin:0;"><a href="{html.escape(login_url, quote=True)}" style="color:#2540D6;">{html.escape(login_url)}</a></p>
      <p style="margin:18px 0 0;">&mdash; {_BRAND}</p>
    </div>
  </body>
</html>
""", subtype="html")
    return _deliver(msg, purpose)


def send_verification_email(*, to_email: str, name: str, verify_url: str) -> bool:
    """Sends the "verify your email" message. Returns True if the message
    was handed off to the configured SMTP server successfully, False
    otherwise -- never raises. A False return means the caller should tell
    the user something went wrong (without SMTP internals) and that they
    can use "resend verification email" to try again once delivery is
    fixed."""
    if not _transport_ready():
        logger.error(
            "send_verification_email: SMTP is not fully configured "
            "(SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASSWORD/SMTP_FROM) -- "
            "cannot send to %s. Set all five in .env for local dev, or as "
            "Vercel Environment Variables in production.",
            mask_address(to_email),
        )
        # Temporary diagnostic: logs ONLY whether each of the five SMTP_*
        # settings is present (True/False) -- never their actual values,
        # never the password, username, host, or any email address. Safe
        # to leave in server-side logs; remove once the missing/misscoped
        # variable is identified.
        logger.error(
            "send_verification_email: presence check -- "
            "SMTP_HOST=%s SMTP_PORT=%s SMTP_USER=%s SMTP_PASSWORD=%s SMTP_FROM=%s",
            bool(SMTP_HOST), SMTP_PORT is not None, bool(SMTP_USER), bool(SMTP_PASSWORD), bool(SMTP_FROM),
        )
        return False

    msg = EmailMessage()
    msg["Subject"] = "Verify your email for Zoey Wallet"
    msg["From"] = SMTP_FROM
    msg["To"] = to_email
    msg.set_content(
        f"Hi {name},\n\n"
        f"Click the link below to verify your email address for Zoey Wallet:\n\n"
        f"{verify_url}\n\n"
        f"This link expires in a few hours. If you didn't create a Zoey Wallet "
        f"account, you can safely ignore this email.\n\n"
        f"— Zoey Wallet"
    )
    msg.add_alternative(
        f"""\
<html>
  <body style="font-family: -apple-system, Helvetica, Arial, sans-serif; color: #111; line-height: 1.5;">
    <p>Hi {html.escape(name or "")},</p>
    <p>Click the button below to verify your email address for Zoey Wallet:</p>
    <p>
      <a href="{verify_url}"
         style="display: inline-block; background: #111; color: #fff; text-decoration: none;
                padding: 12px 24px; border-radius: 6px; font-weight: 600;">
        Verify email
      </a>
    </p>
    <p style="color: #666; font-size: 13px;">
      Or paste this link into your browser: <br>{verify_url}
    </p>
    <p style="color: #666; font-size: 13px;">
      This link expires in a few hours. If you didn't create a Zoey Wallet
      account, you can safely ignore this email.
    </p>
    <p>— Zoey Wallet</p>
  </body>
</html>
""",
        subtype="html",
    )

    return _deliver(msg, "send_verification_email")


def send_password_reset_email(*, to_email: str, name: str, reset_url: str) -> bool:
    """Sends the "reset your password" message. Same contract as
    send_verification_email above: returns True if handed off to the
    configured SMTP server successfully, False otherwise -- never raises.
    Deliberately reuses the exact same SMTP_* configuration, the same
    is_email_configured() guard, and the same plain-text + HTML multipart
    shape as send_verification_email -- this is not a second email
    implementation, just a second message built on the same one."""
    if not _transport_ready():
        logger.error(
            "send_password_reset_email: SMTP is not fully configured "
            "(SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASSWORD/SMTP_FROM) -- "
            "cannot send to %s. Set all five in .env for local dev, or as "
            "Vercel Environment Variables in production.",
            mask_address(to_email),
        )
        return False

    msg = EmailMessage()
    msg["Subject"] = "Reset your Zoey Wallet password"
    msg["From"] = SMTP_FROM
    msg["To"] = to_email
    msg.set_content(
        f"Hi {name},\n\n"
        f"We received a request to reset your Zoey Wallet password. Click "
        f"the link below to choose a new one:\n\n"
        f"{reset_url}\n\n"
        f"This link expires in 30 minutes. If you didn't request a "
        f"password reset, you can safely ignore this email -- your "
        f"password will not be changed.\n\n"
        f"— Zoey Wallet"
    )
    msg.add_alternative(
        f"""\
<html>
  <body style="font-family: -apple-system, Helvetica, Arial, sans-serif; color: #111; line-height: 1.5;">
    <p>Hi {html.escape(name or "")},</p>
    <p>We received a request to reset your Zoey Wallet password. Click the button below to choose a new one:</p>
    <p>
      <a href="{reset_url}"
         style="display: inline-block; background: #111; color: #fff; text-decoration: none;
                padding: 12px 24px; border-radius: 6px; font-weight: 600;">
        Reset password
      </a>
    </p>
    <p style="color: #666; font-size: 13px;">
      Or paste this link into your browser: <br>{reset_url}
    </p>
    <p style="color: #666; font-size: 13px;">
      This link expires in 30 minutes. If you didn't request a password
      reset, you can safely ignore this email -- your password will not
      be changed.
    </p>
    <p>— Zoey Wallet</p>
  </body>
</html>
""",
        subtype="html",
    )

    return _deliver(msg, "send_password_reset_email")
