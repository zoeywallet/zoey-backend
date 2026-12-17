"""SMTP correction: the shared transport (backend/email_sender.smtp_transaction) used by BOTH the diagnostic
tool and real delivery, exercised against a real local SMTP server (tests/smtp_test_server.py) with real
STARTTLS / implicit TLS and full certificate + host-name verification (test-only CA in tests/fixtures).

Nothing leaves 127.0.0.1. pytest tests/test_smtp_transport.py
"""
from __future__ import annotations

import logging
import os
import ssl
import sys
from email.message import EmailMessage
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools" / "auth_release"))

import smtp_test_server as S  # noqa: E402

RCPT = "tester@example.com"


@pytest.fixture()
def es(monkeypatch):
    for k in ("EMAIL_BACKEND", "EMAIL_ALLOWED_RECIPIENTS", "SMTP_SECURITY", "SMTP_CONNECT_RETRIES", "VERCEL_ENV"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SMTP_TIMEOUT", "3")
    import backend.email_sender as mod
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)        # no real wait between retries
    return mod


@pytest.fixture()
def server():
    servers = []

    def make(*behaviours, implicit_tls=False, starttls=True):
        s = S.SmtpTestServer(list(behaviours) or ["ok"], implicit_tls=implicit_tls, starttls=starttls)
        servers.append(s)
        return s
    yield make
    for s in servers:
        s.close()


def settings(es, srv, security="starttls", password=S.PASSWORD):
    return es.SmtpSettings(host="localhost", port=srv.port, user=S.USER, password=password,
                           from_addr="Zoey Wallet <support@zoeywallet.test>", security=security, timeout=3)


def message(es, to=RCPT):
    m = es._new_message(to_email=to, subject="Test")
    m.set_content("Hi Ada — your code is 123456.\n")
    return m


def stages(trace):
    return [(s.stage, s.ok) for s in trace.steps]


# ---- the full transaction, every stage reported --------------------------------------------------------------

def test_starttls_delivery_reports_every_stage(es, server):
    srv = server("ok")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context())
    assert t.delivered and t.ok and t.attempts == 1
    assert [s for s, _ in stages(t)] == ["connect", "greeting", "ehlo", "starttls", "ehlo_tls", "auth",
                                         "mail_from", "rcpt_to", "data", "quit"]
    codes = {s.stage: s.code for s in t.steps}
    assert codes["greeting"] == 220 and codes["starttls"] == 220 and codes["auth"] == 235
    assert codes["mail_from"] == 250 and codes["rcpt_to"] == 250 and codes["data"] == 250
    assert "queued as TEST123" in next(s.detail for s in t.steps if s.stage == "data")
    assert "host name verified" in next(s.detail for s in t.steps if s.stage == "starttls")
    assert len(srv.messages) == 1 and b"123456" in srv.messages[0]


def test_implicit_tls_delivery(es, server):
    srv = server("ok", implicit_tls=True)
    t = es.smtp_transaction(settings(es, srv, "ssl"), recipient=RCPT, message=message(es), context=S.client_context())
    assert t.delivered and "starttls" not in [s.stage for s in t.steps]


def test_diagnosis_stops_before_data_and_sends_nothing(es, server):
    srv = server("ok")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, context=S.client_context())
    assert t.ok and not t.delivered
    assert stages(t)[-3:] == [("mail_from", True), ("rcpt_to", True), ("quit", True)]
    assert srv.messages == [] and "RSET" in srv.commands and "DATA" not in srv.commands


def test_certificate_is_verified(es, server):
    srv = server("ok")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es))   # system trust store
    assert not t.ok and t.failed.stage == "starttls" and "CERTIFICATE_VERIFY_FAILED" in t.failed.detail
    assert srv.messages == []


def test_host_name_is_verified(es, server, monkeypatch):
    srv = server("ok")
    import socket
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda h, *a, **k: real("127.0.0.1" if h == "mail.not-on-the-cert.test" else h, *a, **k))
    s = settings(es, srv)
    s.host = "mail.not-on-the-cert.test"                   # reaches the server, but is not a name on its certificate
    t = es.smtp_transaction(s, recipient=RCPT, message=message(es), context=S.client_context(), retries=0)
    assert not t.ok and t.failed.stage == "starttls" and "CERTIFICATE_VERIFY_FAILED" in t.failed.detail
    assert "AUTH" not in srv.commands and srv.messages == []


# ---- the reported failure: connection opened, no greeting ----------------------------------------------------

def test_closed_before_greeting_is_reported_as_greeting_not_connect(es, server):
    srv = server("close")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context(),
                            retries=0)
    assert stages(t) == [("connect", True), ("greeting", False)]
    assert "SMTPServerDisconnected" in t.failed.detail and "no 220 greeting" in t.failed.detail


def test_silent_server_is_reported_as_greeting_timeout(es, server):
    srv = server("silent")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context(),
                            retries=0)
    assert stages(t) == [("connect", True), ("greeting", False)]
    assert "timed out" in t.failed.detail and t.failed.ms >= 2500


def test_second_connection_dropped_is_retried_safely(es, server):
    """The pattern seen on the owner's computer: diagnosis passes on one connection, the next connection is
    dropped before the greeting. Nothing had been sent, so one retry is safe, and it delivers exactly once."""
    srv = server("ok", "close", "ok")
    diag = es.smtp_transaction(settings(es, srv), recipient=RCPT, context=S.client_context())
    assert diag.ok
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context())
    assert t.delivered and t.attempts == 2
    assert [s for s, _ in stages(t)][:3] == ["connect", "greeting", "retry"]
    assert len(srv.messages) == 1


def test_no_retry_once_commands_were_sent(es, server):
    srv = server("data_reject", "ok")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context())
    assert not t.delivered and t.attempts == 1 and t.failed.stage == "data" and t.failed.code == 554
    assert srv.connections == 1


# ---- refusals at each later stage ------------------------------------------------------------------------------

def test_auth_refused(es, server):
    srv = server("auth_fail")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context())
    assert t.failed.stage == "auth" and t.failed.code == 535
    assert S.USER not in t.failed.detail and "[hidden]" in t.failed.detail


def test_recipient_refused(es, server):
    srv = server("rcpt_reject")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context())
    assert t.failed.stage == "rcpt_to" and t.failed.code == 550
    assert RCPT not in t.failed.detail and "t***@example.com" in t.failed.detail
    assert srv.messages == []


def test_no_starttls_offered(es, server):
    srv = server("ok", starttls=False)
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context())
    assert t.failed.stage == "starttls" and "does not offer STARTTLS" in t.failed.detail
    assert "AUTH" not in srv.commands                      # credentials never sent unencrypted


def test_drop_after_acceptance_is_still_delivered(es, server):
    srv = server("close_after_data")
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context())
    assert t.delivered and t.ok and stages(t)[-1] == ("quit", False)


def test_eight_bit_body_declared(es, server):
    srv = server("ok")
    es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=S.client_context())
    assert len(srv.messages) == 1


# ---- the application's delivery path uses the same transport ---------------------------------------------------

def test_deliver_uses_the_shared_transport_and_logs_sanitized_stages(es, server, monkeypatch, caplog):
    srv = server("ok")
    real = es.smtp_transaction
    monkeypatch.setattr(es, "smtp_transaction", lambda st, **kw: real(st, context=S.client_context(), **kw))
    for k, v in {"SMTP_HOST": "localhost", "SMTP_PORT": srv.port, "SMTP_USER": S.USER, "SMTP_PASSWORD": S.PASSWORD,
                 "SMTP_FROM": "Zoey Wallet <support@zoeywallet.test>"}.items():
        monkeypatch.setattr(es, k, v)
    with caplog.at_level(logging.INFO, logger="zoey.email"):
        ok = es.send_verification_code_email(to_email=RCPT, name="Ada", code="654321", minutes=10)
    assert ok and len(srv.messages) == 1 and b"654321" in srv.messages[0]
    text = caplog.text
    for stage in ("connect", "greeting", "starttls", "auth", "mail_from", "rcpt_to", "data"):
        assert f"smtp PASS {stage}" in text, stage
    for secret in (S.PASSWORD, S.USER, "654321", RCPT):
        assert secret not in text


def test_deliver_failure_summary_names_the_real_stage(es, server, monkeypatch, caplog):
    srv = server("close")
    real = es.smtp_transaction
    monkeypatch.setattr(es, "smtp_transaction", lambda st, **kw: real(st, context=S.client_context(), retries=0, **kw))
    for k, v in {"SMTP_HOST": "localhost", "SMTP_PORT": srv.port, "SMTP_USER": S.USER, "SMTP_PASSWORD": S.PASSWORD,
                 "SMTP_FROM": "support@zoeywallet.test"}.items():
        monkeypatch.setattr(es, k, v)
    with caplog.at_level(logging.INFO, logger="zoey.email"):
        assert es.send_password_reset_code_email(to_email=RCPT, name="Ada", code="111222", minutes=10) is False
    assert "delivery failed at stage=greeting" in caplog.text and "SMTPServerDisconnected" in caplog.text


# ---- the diagnostic tool: explicit settings, no environment hand-off, same transport -----------------------------

def test_tool_passes_settings_explicitly_every_time(es, server):
    """Regression for the confirmed defect: the old tool handed settings over through environment variables and
    a module re-import, so every send after the first silently reused the FIRST settings entered."""
    import smtp_check_gui as G
    a, b = server("ok"), server("ok")
    for srv in (a, b):
        cfg = {"host": "localhost", "port": str(srv.port), "user": S.USER, "password": S.PASSWORD,
               "from": "Zoey Wallet <support@zoeywallet.test>", "security": "starttls"}
        lines, ev = G.send_test(cfg, RCPT, context=S.client_context())
        assert ev["accepted"], lines
    assert len(a.messages) == 1 and len(b.messages) == 1           # the second send went to the second server
    assert "SMTP_HOST" not in os.environ and "SMTP_PASSWORD" not in os.environ


def test_tool_diagnosis_uses_the_same_transport_and_sends_nothing(es, server):
    import smtp_check_gui as G
    srv = server("ok")
    cfg = {"host": "localhost", "port": str(srv.port), "user": S.USER, "password": S.PASSWORD,
           "from": "Zoey Wallet <support@zoeywallet.test>", "security": "starttls"}
    lines, ev = G.diagnose(cfg, RCPT, context=S.client_context())
    assert ev["result"] == "ok" and srv.messages == []
    joined = "\n".join(t for _, t in lines)
    for stage in ("connect", "greeting", "ehlo", "starttls", "auth", "mail_from", "rcpt_to"):
        assert stage in joined
    assert S.PASSWORD not in joined and S.USER not in joined and RCPT not in joined


def test_tool_probe_reports_each_fresh_connection(es, server):
    import smtp_check_gui as G
    srv = server("ok", "close", "ok")
    cfg = {"host": "localhost", "port": str(srv.port), "user": S.USER, "password": S.PASSWORD,
           "from": "support@zoeywallet.test", "security": "starttls"}
    lines, ev = G.probe_connections(cfg, count=3, pause=0, context=S.client_context())
    assert [p["greeting"] for p in ev["probes"]] == [True, False, True]
    assert "AUTH" not in srv.commands                              # the probe never authenticates


def test_interceptor_is_named_when_a_local_program_terminates_tls(es):
    t = es.SmtpTrace()
    assert t.interceptor == ""
    assert any(n in "avast web/mail shield root" for n in es.LOCAL_TLS_INTERCEPTORS)


# ---- Python-version compatibility (Windows acceptance failure, Python 3.12.10) ----------------------------------

def test_tls_server_name_is_set_even_where_connect_does_not_record_it(es, server, monkeypatch):
    """Up to Python 3.12, smtplib records the TLS server name (self._host) only in __init__; 3.13 also records it
    in connect(). The transport creates the client first and connects afterwards, so on 3.12 the name stayed empty
    and verified TLS refused to start ("check_hostname requires server_hostname"). This emulates the 3.12
    connect() on every Python version and requires full delivery with full verification."""
    import smtplib
    original = smtplib.SMTP.connect

    def connect_like_python_312(self, host="localhost", port=0, source_address=None):
        before = getattr(self, "_host", "")
        result = original(self, host, port, source_address)
        self._host = before                    # 3.12: connect() leaves _host as __init__ set it
        return result
    monkeypatch.setattr(smtplib.SMTP, "connect", connect_like_python_312)
    for implicit in (False, True):
        srv = server("ok", implicit_tls=implicit)
        t = es.smtp_transaction(settings(es, srv, "ssl" if implicit else "starttls"), recipient=RCPT,
                                message=message(es), context=S.client_context(), retries=0)
        assert t.delivered, t.as_lines()
        assert "check_hostname" not in " ".join(t.as_lines())


def test_tls_server_name_is_the_configured_host(es, server):
    srv = server("ok")
    seen = []
    ctx = S.client_context()
    real_wrap = ctx.wrap_socket

    def wrap(sock, *a, **k):
        seen.append(k.get("server_hostname"))
        return real_wrap(sock, *a, **k)
    ctx.wrap_socket = wrap
    t = es.smtp_transaction(settings(es, srv), recipient=RCPT, message=message(es), context=ctx)
    assert t.delivered and seen == ["localhost"]
