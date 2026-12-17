"""Real-delivery preview: custom ports reach the servers that actually listen.

Path under test: run_auth_release.ps1 -SmtpCheck -Port P -MailPort M
  -> tools/auth_release/smtp_check_gui.py --port P --mail-port M
  -> launch_preview(...) -> tools/auth_release/auth_preview_server.py --port P --mail-port M

The end-to-end tests start the real preview (smtp mode, self-check) in a separate Python process while another
socket occupies a port, exactly like the RC3 typography preview occupying 8024 on the owner's computer.
Nothing is sent; no external network is used.
"""
from __future__ import annotations

import json
import re
import socket
import subprocess
import sys
import textwrap
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "auth_release"
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(ROOT))

import smtp_check_gui as G  # noqa: E402

LAUNCHER = (TOOLS / "run_auth_release.ps1").read_text(encoding="utf-8")


def _free_ports(n):
    socks, ports = [], []
    for _ in range(n):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        ports.append(s.getsockname()[1])
    for s in socks:
        s.close()
    return ports


def _occupy():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    return s, s.getsockname()[1]


# ---- PowerShell launcher hand-off (static: PowerShell is not available in every test environment) ------------

def test_launcher_forwards_ports_to_the_smtp_tool():
    m = re.search(r"if \(\$SmtpCheck\) \{\s*\n\s*& \$Python -I -B \(Join-Path \$Tools 'smtp_check_gui\.py'\)([^\n]*)", LAUNCHER)
    assert m and m.group(1).split() == ["--port", "$Port", "--mail-port", "$MailPort"], m and m.group(1)


def test_launcher_forwards_ports_to_the_capture_preview():
    assert re.search(r"auth_preview_server\.py'\) --repo \$Cand --workdir \$Work --port \$Port --mail-port \$MailPort", LAUNCHER)


def test_launcher_keeps_default_ports_and_validates_them():
    assert "[int]$Port = 8024," in LAUNCHER and "[int]$MailPort = 8025," in LAUNCHER
    assert "if ($Port -eq $MailPort)" in LAUNCHER and "$p -lt 1024 -or $p -gt 65535" in LAUNCHER


def test_launcher_reports_busy_ports_and_failed_startup():
    assert "function Test-PortFree" in LAUNCHER and "Nothing was stopped or changed" in LAUNCHER
    assert "$guiExit = $LASTEXITCODE" in LAUNCHER and "exit $guiExit" in LAUNCHER
    assert "the preview did not start on ports $Port / $MailPort" in LAUNCHER


def test_launcher_never_stops_other_programs():
    for forbidden in ("Stop-Process", "taskkill", "Kill(", "netstat", "Get-NetTCPConnection"):
        assert forbidden not in LAUNCHER, forbidden


# ---- smtp_check_gui.py arguments and hand-off ----------------------------------------------------------------

def test_tool_defaults_are_unchanged():
    a = G.parse_args([])
    assert (a.port, a.mail_port) == (8024, 8025)


def test_tool_accepts_custom_ports():
    a = G.parse_args(["--port", "8040", "--mail-port", "8041"])
    assert (a.port, a.mail_port) == (8040, 8041)


@pytest.mark.parametrize("argv", [["--port", "80"], ["--port", "70000"], ["--port", "abc"],
                                  ["--port", "8040", "--mail-port", "8040"]])
def test_tool_rejects_invalid_ports(argv):
    with pytest.raises(SystemExit):
        G.parse_args(argv)


def test_preview_argv_carries_both_ports(tmp_path):
    argv = G.preview_argv(tmp_path, "tester@example.com", 8040, 8041, tmp_path / "ev.json")
    assert argv[argv.index("--port") + 1] == "8040" and argv[argv.index("--mail-port") + 1] == "8041"
    assert argv[argv.index("--allow-recipient") + 1] == "tester@example.com" and "--email" in argv


def test_busy_port_is_detected_without_touching_it():
    holder, busy = _occupy()
    try:
        assert G.port_free(busy) is False
        problems = G.check_preview_ports(busy, _free_ports(1)[0])
        assert len(problems) == 1 and str(busy) in problems[0] and "-Port 8040 -MailPort 8041" in problems[0]
        holder.getsockname()                                      # still ours, still listening
    finally:
        holder.close()


def test_urls_name_the_requested_ports():
    assert G.preview_urls(8040, 8041) == {"site": "http://127.0.0.1:8040/signup",
                                          "delivery_evidence": "http://127.0.0.1:8041/"}


# ---- end to end: the real preview, started through the tool's launch path ------------------------------------

_LAUNCH = textwrap.dedent("""
    import sys, json
    sys.path.insert(0, {tools!r})
    import smtp_check_gui as G
    cfg = {{"host": "localhost", "port": "2525", "user": "mailer@zoeywallet.test", "password": "not-used-at-startup",
           "from": "Zoey Wallet <support@zoeywallet.test>", "security": "starttls"}}
    from pathlib import Path
    code = G.launch_preview(cfg, "tester@example.com", port={port}, mail_port={mail_port}, work=Path({work!r}),
                            evidence=Path({evidence!r}), check_only=True)
    sys.exit(code)
""")


def _run_launch(tmp_path, port, mail_port):
    work = tmp_path / "work"
    evidence = tmp_path / "evidence.json"
    code = _LAUNCH.format(tools=str(TOOLS), port=port, mail_port=mail_port, work=str(work), evidence=str(evidence))
    env = {k: v for k, v in __import__("os").environ.items()
           if not k.startswith(("SMTP_", "DATABASE_URL", "EMAIL_", "AUTH_", "SESSION_", "RATE_LIMIT"))}
    p = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120, env=env)
    return p, evidence


def test_custom_ports_reach_the_listening_servers_while_the_default_port_is_occupied(tmp_path):
    holder, occupied = _occupy()                                 # stands in for the RC3 preview on 8024
    port, mail_port = _free_ports(2)
    try:
        p, evidence = _run_launch(tmp_path, port, mail_port)
        out = p.stdout + p.stderr
        assert p.returncode == 0, out[-1500:]
        assert f"site http://127.0.0.1:{port}/signup" in out and f"delivery evidence http://127.0.0.1:{mail_port}/" in out
        assert "11/11 self-checks passed" in out                  # the self-check fetched pages FROM these ports
        rep = json.loads(evidence.read_text(encoding="utf-8"))
        assert rep["email_mode"] == "smtp" and all(c["passed"] for c in rep["checks"])
        assert G.port_free(occupied) is False                     # the other program's port was left alone
    finally:
        holder.close()


def test_busy_custom_port_is_reported_and_nothing_starts(tmp_path):
    holder, busy = _occupy()
    try:
        p, evidence = _run_launch(tmp_path, busy, _free_ports(1)[0])
        out = p.stdout + p.stderr
        assert p.returncode == 2
        assert f"Port {busy} (site) is already in use" in out and "did not start" in out
        assert "self-checks passed" not in out and not evidence.exists()
    finally:
        holder.close()


def test_preview_server_itself_reports_a_busy_port_clearly(tmp_path):
    """Defence in depth: if a port is taken between the check and the start, the server stops with a clear reason."""
    holder, busy = _occupy()
    work = tmp_path / "w"
    work.mkdir()
    try:
        p = subprocess.run([sys.executable, "-B", str(TOOLS / "auth_preview_server.py"), "--repo", str(ROOT),
                            "--workdir", str(work), "--port", str(busy), "--mail-port", str(_free_ports(1)[0]),
                            "--check-only"], capture_output=True, text=True, timeout=120)
        out = p.stdout + p.stderr
        assert p.returncode == 2 and f"could not listen on 127.0.0.1:{busy}" in out and "-Port 8040 -MailPort 8041" in out
    finally:
        holder.close()


def test_default_ports_still_work(tmp_path):
    """Backward compatibility: without --port/--mail-port the tool uses 8024/8025 (skipped only if they are busy
    on this machine -- never on the owner's port-fix run, which asserts them explicitly above)."""
    if not (G.port_free(8024) and G.port_free(8025)):
        a = G.parse_args([])
        assert (a.port, a.mail_port) == (8024, 8025)
        return
    p, _ = _run_launch(tmp_path, 8024, 8025)
    assert p.returncode == 0 and "site http://127.0.0.1:8024/signup" in p.stdout + p.stderr
