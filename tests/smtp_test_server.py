"""A small real SMTP server for tests (127.0.0.1 only). Not part of the application.

Speaks enough ESMTP for smtplib: greeting, EHLO, STARTTLS (TLS with the test-only certificate in
tests/fixtures), AUTH PLAIN / LOGIN, MAIL, RCPT, DATA, RSET, NOOP, QUIT. Each accepted connection can be given a
behaviour, which lets the tests reproduce real-world failures:

  "ok"              normal session
  "close"           accept the TCP connection, then close it before the 220 greeting
  "silent"          accept the TCP connection and never send the greeting
  "auth_fail"       535 on AUTH
  "rcpt_reject"     550 on RCPT TO
  "data_reject"     554 after DATA
  "close_after_data" accept the message (250), then drop the connection instead of answering QUIT
"""
from __future__ import annotations

import base64
import socket
import ssl
import threading
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CA_FILE = str(FIXTURES / "smtp-test-ca.pem")
CERT_FILE = str(FIXTURES / "smtp-test-localhost.pem")
USER, PASSWORD = "mailer@zoeywallet.test", "s3cret-smtp-pass"


def client_context() -> ssl.SSLContext:
    """A VERIFYING client context that trusts only the test CA (host name checked)."""
    ctx = ssl.create_default_context(cafile=CA_FILE)
    ctx.load_verify_locations(cafile=CA_FILE)
    return ctx


class SmtpTestServer:
    def __init__(self, behaviours=None, implicit_tls=False, starttls=True):
        self.behaviours = list(behaviours or ["ok"])
        self.implicit_tls, self.offer_starttls = implicit_tls, starttls
        self.connections, self.messages, self.commands = 0, [], []
        self.sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.sctx.load_cert_chain(CERT_FILE)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._threads = []
        self.listeners = [self.sock]
        # Windows resolves "localhost" to ::1 first; without an IPv6 listener each connection waits ~2 s for the
        # refused ::1 attempt before falling back to 127.0.0.1. Listen on ::1 too (same port) when available.
        if socket.has_ipv6:
            try:
                s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s6.bind(("::1", self.port))
                s6.listen(8)
                self.listeners.append(s6)
            except OSError:
                pass
        for listener in self.listeners:
            threading.Thread(target=self._accept, args=(listener,), daemon=True).start()

    def close(self):
        self._stop = True
        for listener in self.listeners:
            try:
                listener.close()
            except OSError:
                pass

    def _accept(self, listener):
        while not self._stop:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            behaviour = self.behaviours[min(self.connections, len(self.behaviours) - 1)]
            self.connections += 1
            t = threading.Thread(target=self._serve, args=(conn, behaviour), daemon=True)
            t.start()
            self._threads.append(t)

    def _serve(self, conn, behaviour):
        try:
            conn.settimeout(10)
            if self.implicit_tls:
                conn = self.sctx.wrap_socket(conn, server_side=True)
            if behaviour == "close":
                conn.close()
                return
            if behaviour == "silent":
                threading.Event().wait(5)
                conn.close()
                return
            f = conn.makefile("rb")

            def send(line):
                conn.sendall(line.encode() + b"\r\n")
            send("220 localhost ESMTP test server")
            tls = self.implicit_tls
            authed = False
            while True:
                raw = f.readline()
                if not raw:
                    return
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                cmd = line.split(" ", 1)[0].upper()
                self.commands.append(cmd)
                if cmd in ("EHLO", "HELO"):
                    feats = ["250-localhost", "250-8BITMIME", "250-SIZE 10485760"]
                    if self.offer_starttls and not tls:
                        feats.append("250-STARTTLS")
                    if tls:
                        feats.append("250-AUTH PLAIN LOGIN")
                    feats.append("250 SMTPUTF8")
                    conn.sendall(("\r\n".join(feats) + "\r\n").encode())
                elif cmd == "STARTTLS":
                    send("220 2.0.0 Ready to start TLS")
                    conn = self.sctx.wrap_socket(conn, server_side=True)
                    f = conn.makefile("rb")
                    tls = True
                elif cmd == "AUTH":
                    parts = line.split()
                    if parts[1].upper() == "PLAIN":
                        blob = parts[2] if len(parts) > 2 else None
                        if blob is None:
                            send("334 ")
                            blob = f.readline().decode().strip()
                        _, u, p = base64.b64decode(blob).decode().split("\x00")
                    else:
                        send("334 VXNlcm5hbWU6")
                        u = base64.b64decode(f.readline().strip()).decode()
                        send("334 UGFzc3dvcmQ6")
                        p = base64.b64decode(f.readline().strip()).decode()
                    if behaviour == "auth_fail" or (u, p) != (USER, PASSWORD):
                        send(f"535 5.7.8 Authentication failed for {u}")
                    else:
                        authed = True
                        send("235 2.7.0 Authentication successful")
                elif cmd == "MAIL":
                    send("250 2.1.0 Sender OK" if authed else "530 5.7.0 Authentication required")
                elif cmd == "RCPT":
                    if behaviour == "rcpt_reject":
                        send("550 5.1.1 <" + line.split("<", 1)[-1].split(">")[0] + ">: Recipient address rejected")
                    else:
                        send("250 2.1.5 Recipient OK")
                elif cmd == "DATA":
                    send("354 End data with <CR><LF>.<CR><LF>")
                    data = []
                    while True:
                        l = f.readline()
                        if l in (b".\r\n", b""):
                            break
                        data.append(l)
                    if behaviour == "data_reject":
                        send("554 5.7.1 Message rejected")
                    else:
                        self.messages.append(b"".join(data))
                        send("250 2.0.0 Ok: queued as TEST123")
                        if behaviour == "close_after_data":
                            conn.close()
                            return
                elif cmd == "RSET":
                    send("250 2.0.0 Ok")
                elif cmd == "NOOP":
                    send("250 2.0.0 Ok")
                elif cmd == "QUIT":
                    send("221 2.0.0 Bye")
                    conn.close()
                    return
                else:
                    send("502 5.5.2 Command not recognized")
        except (OSError, ssl.SSLError, ValueError):
            try:
                conn.close()
            except OSError:
                pass
