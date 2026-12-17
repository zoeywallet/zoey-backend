"""Zoey Wallet - auth release: guarded migration tool with a masked window (release tooling only).

  & "$env:USERPROFILE\\Downloads\\zoey-phase4b-onboarding\\.venv\\Scripts\\python.exe" -I -B `
      .\\tools\\auth_release\\apply_auth_migrations_gui.py                      # target: rc3-preview (default)

What it does, in this order, for the ONE target it was started for:
  1. Check (read-only, BEGIN READ ONLY): endpoint, TLS, database, role, the tables present, whether each migration
     is already applied, and the number of rows in users (a count only -- no row is ever read).
  2. Apply (only after a passing check, and only after you type the confirmation shown): the three additive files,
     in order, each in its own transaction --
        migrations/2026-10-phase3c-user-sessions.sql     (user_sessions)
        migrations/2026-10-phase3d-auth-rate-limits.sql  (auth_rate_limits)
        migrations/2026-12-auth-codes.sql                (auth_codes)
     every file is CREATE ... IF NOT EXISTS, so running it again changes nothing.
  3. Verify (read-only): the 37 column/index/constraint facts of the three tables must equal the facts measured in
     the local PostgreSQL rehearsal, and users must have the same row count as before.

Guards: the connection string is typed/pasted into a masked field and never shown, printed, logged or written;
the endpoint must be the target's (rc3-preview: ep-billowing-wind-avrrml2g); the production endpoint
(ep-bitter-credit-avt4jkt2) is refused unless the tool was started with --target production, which needs your
separate written approval; the protected database zoey_phase4c_rehearsal is always refused; TLS is required.
Evidence (no secrets, no row data) is written next to this file as auth-migration-evidence-<target>.json.
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
TARGETS = {
    "rc3-preview": {"endpoint": "ep-billowing-wind-avrrml2g", "confirm": "APPLY TO RC3-PREVIEW"},
    "production": {"endpoint": "ep-bitter-credit-avt4jkt2", "confirm": "APPLY TO PRODUCTION ep-bitter-credit-avt4jkt2"},
}
PRODUCTION_ENDPOINT = TARGETS["production"]["endpoint"]
PROTECTED_DATABASES = {"zoey_phase4c_rehearsal"}
SECURE_SSLMODES = {"require", "verify-ca", "verify-full"}
MIGRATIONS = [
    ("user_sessions", "migrations/2026-10-phase3c-user-sessions.sql"),
    ("auth_rate_limits", "migrations/2026-10-phase3d-auth-rate-limits.sql"),
    ("auth_codes", "migrations/2026-12-auth-codes.sql"),
]
NEW_TABLES = [t for t, _ in MIGRATIONS]
FACT_QUERIES = [
    "select 'COL '||table_name||'.'||column_name||' '||data_type||coalesce('('||character_maximum_length||')','')"
    "||' null='||is_nullable||' def='||coalesce(regexp_replace(column_default,'nextval.*','nextval'),'-') "
    "from information_schema.columns where table_schema='public' and table_name in ('auth_codes','user_sessions','auth_rate_limits') order by 1",
    "select 'IDX '||tablename||' '||regexp_replace(indexdef,'INDEX \\S+ ON','INDEX ON') from pg_indexes "
    "where schemaname='public' and tablename in ('auth_codes','user_sessions','auth_rate_limits') order by 1",
    "select 'CON '||conrelid::regclass::text||' '||contype::text||' '||pg_get_constraintdef(oid) from pg_constraint "
    "where conrelid::regclass::text in ('auth_codes','user_sessions','auth_rate_limits') order by 1",
]
EXPECTED_FACTS_FILE = HERE / "expected_schema_facts.txt"


def endpoint_of(host: str) -> str:
    first = (host or "").split(".")[0].lower()
    return first[:-len("-pooler")] if first.endswith("-pooler") else first


class Session:
    """Holds nothing secret between calls except inside connect(); every result line is safe to show."""

    def __init__(self, target: str, *, allow_local_for_tests: bool = False):
        self.target, self.allow_local = target, allow_local_for_tests
        self.checked = False
        self.before: dict = {}
        self.evidence: dict = {"target": target, "steps": []}

    def _params(self, conninfo: str):
        from psycopg.conninfo import conninfo_to_dict
        conninfo = (conninfo or "").strip()
        if not conninfo:
            raise ValueError("Nothing was entered.")
        try:
            params = conninfo_to_dict(conninfo)
        except Exception:  # noqa: BLE001
            raise ValueError("The text is not a PostgreSQL connection string. Nothing was connected.") from None
        hosts = [h for h in str(params.get("host", "")).split(",") if h]
        if len(hosts) != 1:
            raise ValueError("Exactly one host is expected. Nothing was connected.")
        ep = endpoint_of(hosts[0])
        local = self.allow_local and (hosts[0].startswith("/") or hosts[0] in ("127.0.0.1", "localhost"))
        if not local:
            if ep == PRODUCTION_ENDPOINT and self.target != "production":
                raise ValueError("This is the PRODUCTION endpoint (main). Nothing was connected.")
            if ep != TARGETS[self.target]["endpoint"]:
                raise ValueError(f"Not the {self.target} endpoint ({TARGETS[self.target]['endpoint']}); found "
                                 f"'{ep}'. Nothing was connected.")
            if str(params.get("sslmode", "")).lower() not in SECURE_SSLMODES:
                raise ValueError("sslmode=require (or stricter) is missing. Nothing was connected.")
        if str(params.get("dbname", "")) in PROTECTED_DATABASES:
            raise ValueError("This is the protected rehearsal database. Nothing was connected.")
        params["connect_timeout"] = params.get("connect_timeout") or "15"
        return params, ep, conninfo

    def _connect(self, conninfo: str):
        import psycopg
        params, ep, raw = self._params(conninfo)
        password = params.get("password") or ""

        def scrub(text):
            text = str(text)
            for s in (raw, password):
                if s:
                    text = text.replace(s, "[hidden]")
            return re.sub(r"(?i)(password=)\S+", r"\1[hidden]", text)[:220]
        try:
            conn = psycopg.connect(**params, prepare_threshold=None)
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"Connection failed: {type(exc).__name__}: {scrub(exc)}") from None
        finally:
            params.clear()
        return conn, ep

    def _state(self, cur) -> dict:
        cur.execute("select current_database(), current_user, current_setting('server_version')")
        db, role, ver = cur.fetchone()
        cur.execute("select table_name from information_schema.tables where table_schema='public' "
                    "and table_type='BASE TABLE' order by 1")
        tables = [r[0] for r in cur.fetchall()]
        users = None
        if "users" in tables:
            cur.execute("select count(*) from public.users")
            users = cur.fetchone()[0]
        return {"database": db, "role": role, "server_version": ver, "tables": tables, "users_count": users}

    def _facts(self, cur) -> list[str]:
        out = []
        for q in FACT_QUERIES:
            cur.execute(q)
            out += [r[0] for r in cur.fetchall()]
        return out

    def check(self, conninfo: str) -> list[tuple[str, str]]:
        lines = []
        try:
            conn, ep = self._connect(conninfo)
        except ValueError as exc:
            return [("STOP", str(exc))]
        try:
            conn.read_only = True
            with conn.cursor() as cur:
                st = self._state(cur)
            conn.rollback()
        finally:
            conn.close()
        lines.append(("INFO", f"Endpoint {ep or '(local)'} | database {st['database']} | role {st['role']} | PostgreSQL {st['server_version']}"))
        base_ok = "users" in st["tables"]
        lines.append(("PASS" if base_ok else "FAIL", f"Existing schema present ({len(st['tables'])} public tables, users: {st['users_count']} rows)"))
        for t, f in MIGRATIONS:
            lines.append(("INFO", f"{t}: {'already present (the file will change nothing)' if t in st['tables'] else 'not present -> will be created by ' + f}"))
        self.checked = base_ok
        self.before = st
        self.evidence["steps"].append({"step": "check", "at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                                       "endpoint": ep, **{k: v for k, v in st.items()}})
        return lines

    def apply(self, conninfo: str, typed: str) -> list[tuple[str, str]]:
        if not self.checked:
            return [("STOP", "Run the read-only check first.")]
        if typed.strip() != TARGETS[self.target]["confirm"] and not (self.allow_local and typed == "LOCAL"):
            return [("STOP", f"Type exactly: {TARGETS[self.target]['confirm']}")]
        lines = []
        try:
            conn, ep = self._connect(conninfo)
        except ValueError as exc:
            return [("STOP", str(exc))]
        try:
            conn.autocommit = True                      # each file runs its own BEGIN ... COMMIT
            for table, rel in MIGRATIONS:
                sql_text = (REPO / rel).read_text(encoding="utf-8")
                conn.execute(sql_text)
                lines.append(("PASS", f"Applied {rel}"))
            conn.autocommit = False
            conn.read_only = True
            with conn.cursor() as cur:
                after = self._state(cur)
                facts = self._facts(cur)
            conn.rollback()
        except Exception as exc:  # noqa: BLE001
            lines.append(("FAIL", f"Stopped: {type(exc).__name__}: {str(exc)[:200]} (the file in progress was rolled back)"))
            return lines
        finally:
            conn.close()
        expected = [l for l in EXPECTED_FACTS_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
        same = facts == expected
        lines.append(("PASS" if same else "FAIL", f"Schema facts equal the rehearsal ({len(facts)}/{len(expected)})"))
        if not same:
            for f in sorted(set(expected) - set(facts))[:5]:
                lines.append(("INFO", f"  missing: {f}"))
            for f in sorted(set(facts) - set(expected))[:5]:
                lines.append(("INFO", f"  unexpected: {f}"))
        lines.append(("PASS" if after["users_count"] == self.before.get("users_count") else "FAIL",
                      f"users row count unchanged ({self.before.get('users_count')} -> {after['users_count']})"))
        lines.append(("PASS" if all(t in after["tables"] for t in NEW_TABLES) else "FAIL",
                      "user_sessions, auth_rate_limits and auth_codes exist"))
        self.evidence["steps"].append({"step": "apply+verify", "at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                                       "endpoint": ep, "facts_equal": same, "facts": len(facts),
                                       "users_count_before": self.before.get("users_count"),
                                       "users_count_after": after["users_count"], "tables_after": after["tables"]})
        return lines


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=sorted(TARGETS), default="rc3-preview")
    args = ap.parse_args()
    import tkinter as tk
    from tkinter import ttk

    s = Session(args.target)
    root = tk.Tk()
    root.title(f"Zoey Wallet - auth release migrations - {args.target}")
    root.geometry("900x560")
    frm = ttk.Frame(root, padding=16)
    frm.pack(fill="both", expand=True)
    ttk.Label(frm, text=f"Auth release migrations - target: {args.target} ({TARGETS[args.target]['endpoint']})",
              font=("Segoe UI", 12, "bold")).pack(anchor="w")
    ttk.Label(frm, text="Pooled connection string for THIS target (masked; Ctrl+V or right-click to paste):").pack(anchor="w", pady=(8, 0))
    secret = tk.StringVar(master=root)
    entry = ttk.Entry(frm, textvariable=secret, show="•", width=110, exportselection=False)
    entry.pack(fill="x", pady=(4, 8))
    for seq in ("<<Copy>>", "<<Cut>>", "<Control-c>", "<Control-x>", "<Control-Insert>", "<Shift-Delete>"):
        entry.bind(seq, lambda e: "break")
    menu = tk.Menu(root, tearoff=0)
    menu.add_command(label="Paste", command=lambda: entry.event_generate("<<Paste>>"))
    entry.bind("<Button-3>", lambda e: (entry.focus_set(), menu.tk_popup(e.x_root, e.y_root)))
    ttk.Label(frm, text=f"To apply, type: {TARGETS[args.target]['confirm']}").pack(anchor="w")
    confirm = tk.StringVar(master=root)
    ttk.Entry(frm, textvariable=confirm, width=60).pack(anchor="w", pady=(4, 8))
    btns = ttk.Frame(frm)
    btns.pack(anchor="w", pady=(0, 8))
    out = tk.Text(frm, height=18, wrap="word", font=("Consolas", 10))
    out.pack(fill="both", expand=True)
    pending: dict = {}

    def show(lines):
        for st, text in lines:
            out.insert("end", f"{st:5} {text}\n")
        out.see("end")

    def run(kind):
        if pending:
            return
        value, typed = secret.get(), confirm.get()
        secret.set("")
        out.insert("end", f"\n--- {kind} ---\n")

        def work():
            pending["lines"] = s.check(value) if kind == "check" else s.apply(value, typed)
        pending["thread"] = threading.Thread(target=work, daemon=True)
        pending["thread"].start()

    def poll():
        t = pending.get("thread")
        if t is not None and not t.is_alive():
            show(pending.pop("lines", []))
            pending.clear()
            (HERE / f"auth-migration-evidence-{args.target}.json").write_text(json.dumps(s.evidence, indent=1), encoding="utf-8")
        root.after(150, poll)

    ttk.Button(btns, text="1. Check (read-only)", command=lambda: run("check")).pack(side="left", padx=(0, 8))
    ttk.Button(btns, text="2. Apply + verify", command=lambda: run("apply")).pack(side="left")
    out.insert("end", "Paste the connection string, then 1. Check. The field is cleared after every attempt.\n")
    root.after(150, poll)
    root.mainloop()


if __name__ == "__main__":
    main()
