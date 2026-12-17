"""Records the auth release's frontend edits as exact (rc3_snippet, auth_snippet) pairs.

    python tools/auth_release/make_frontend_edits.py   # writes tools/release/auth_release_edits.json

RC3 bytes come from the frontend-only production release tree 304d189d (git show). Each pair is widened with
context lines until both sides are unique in their file, so tools/release/auth_release_frontend.py can undo the
release fail-closed (every edit must be found exactly once).
"""
import difflib, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RC3_TREE = "304d189da27fac49380125e6599ab4c6b44e91af"
FILES = ("signup.html", "login.html", "forgot-password.html")
# login.html in the candidate also carries Phase 3's three banner messages (a Phase 3 baseline change, not an
# auth-release edit); they are handled by the existing LOGIN_PRODUCTION_MESSAGES pairs, so the baseline here is
# RC3 login.html with those three messages already applied.
PHASE3_LOGIN = [
    ("text = 'Your email is verified. Log in below.';",
     "text = 'Almost done: log in below in this browser to confirm your email.';"),
    ("text = 'Your verification link has expired. Log in, then request a new one from your dashboard.';",
     "text = 'This verification link has expired. Use \\u201cForgot password?\\u201d below to get a new link and set your password.';"),
    ("text = 'Your email is already verified.';",
     "text = 'This link has already been used or replaced. Log in below, or use \\u201cForgot password?\\u201d if you can\\u2019t.';"),
]


def baseline(rel):
    text = subprocess.run(["git", "show", f"{RC3_TREE}:{rel}"], cwd=ROOT, capture_output=True, check=True).stdout.decode("utf-8")
    if rel == "login.html":
        for a, b in PHASE3_LOGIN:
            assert text.count(a) == 1
            text = text.replace(a, b)
    return text


def pairs(old, new):
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    out = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        k = 1
        while True:
            lo_a, hi_a = max(0, i1 - k), min(len(a), i2 + k)
            lo_b, hi_b = max(0, j1 - k), min(len(b), j2 + k)
            o, n = "".join(a[lo_a:hi_a]), "".join(b[lo_b:hi_b])
            if old.count(o) == 1 and new.count(n) == 1:
                break
            k += 1
        out.append([o, n])
    return out


def main():
    result = {"rc3_tree": RC3_TREE, "files": {}}
    for rel in FILES:
        result["files"][rel] = pairs(baseline(rel), (ROOT / rel).read_text(encoding="utf-8"))
    dest = ROOT / "tools" / "release" / "auth_release_edits.json"
    dest.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print({k: len(v) for k, v in result["files"].items()})


if __name__ == "__main__":
    sys.exit(main())
