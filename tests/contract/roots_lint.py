#!/usr/bin/env python3
"""The roots lint (ticket 1682, B2): no program, library, adapter or Go file expands a root selector, HOME or XDG_* outside the functions that
legitimately belong to the caller or to the installer's own refusal. A root is named by the record (safe-roots) and nowhere else.

usage: roots_lint.py --root DIR --allow FILE [--files F ...]
allow file: one `file<TAB>function<TAB>one sentence` per line; a function listed without a sentence is itself a finding.
Exit 0 clean, 1 findings (each printed as file:line: RULE text)."""
import argparse, os, re, sys

SELECTORS = [
    "SAFE_BIN_DIR", "SAFE_CONFIG_DIR", "SAFE_DATA_DIR", "SAFE_RUN_CONFIG_DIR", "SAFE_RUN_DATA_DIR", "SAFE_AUDIT_CONFIG_DIR", "SAFE_AUDIT_DATA_DIR",
    "SAFE_AUDIT_BIN_DIR", "SAFE_ZSH_COMPLETION_DIR", "SAFE_ZSHRC", "SAFE_RUN_TRUST_OVERRIDE", "SAFE_RUN_CANONICAL_CONFIG_DIR", "SAFE_RUN_SEED_DIR",
    "SAFE_AUDIT_AUDIT_LOG", "SAFE_AUDIT_HOST_ALLOW_LOG", "SAFE_AUDIT_SOCKET_CACHE_DIR", "SAFE_AGENT_SKILL_DIRS", "SAFE_CONFIG_ROOT", "SAFE_DATA_ROOT", "SAFE_BIN_ROOT",
]
BASH_RULES = [
    ("selector", re.compile(r"\b(" + "|".join(SELECTORS) + r")\b")),
    ("home", re.compile(r"\$\{?HOME\b|\$\{!?HOME\b|\bHOME=")),
    ("xdg", re.compile(r"\bXDG_[A-Z_]+\b")),
    ("caller-dir", re.compile(r"\b(GNUPGHOME|MISE_DATA_DIR)\b")),
]
GO_RULES = [
    ("go-home", re.compile(r'Getenv\("HOME"\)|LookupEnv\("HOME"\)|UserHomeDir\(')),
    ("go-xdg", re.compile(r'(Getenv|LookupEnv)\("XDG_')),
    ("go-selector", re.compile(r'(Getenv|LookupEnv)\("(' + "|".join(SELECTORS) + r')"')),
]
JS_RULES = [("js-env", re.compile(r"process\.env\.(HOME|XDG_[A-Z_]+|" + "|".join(SELECTORS) + r")\b|process\.env\[[\"'](HOME|XDG_|SAFE_(BIN|CONFIG|DATA|RUN_|AUDIT_(CONFIG|DATA|BIN)))"))]
FUNC_START = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\(\) *\{")
GO_FUNC = re.compile(r"^func (?:\([^)]*\) )?([A-Za-z_][A-Za-z0-9_]*)\(")


def strip_comment(line):
    # a full-line comment only: a `#` inside a word or a quoted string is code
    return "" if line.lstrip().startswith(("#", "//", "*")) else line


def lint_file(path, rel, rules, kind):
    findings = []
    func = "<top>"
    in_heredoc = None
    oneliner = None
    with open(path, errors="replace") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if kind == "bash":
                if in_heredoc is not None:
                    if line.strip() == in_heredoc:
                        in_heredoc = None
                    continue  # the text of a heredoc is a message or a generated file, not an expansion in the program
                # Never match the last two characters of a here-string (<<<null).
                # There is no delimiter to close it on a later line.
                m = re.search(r"(?<!<)<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?(?=\s|$)", line)
                fm = FUNC_START.match(line)
                if fm and line.rstrip().endswith("}"):
                    oneliner = fm.group(1)   # `name() { ... }` on one line: only this line belongs to it
                elif fm:
                    func = fm.group(1)
                elif line.startswith("}"):
                    func = "<top>"
            elif kind == "go":
                fm = GO_FUNC.match(line)
                if fm:
                    func = fm.group(1)
                elif line.startswith("}"):
                    func = "<top>"
            code = strip_comment(line)
            cur = oneliner if (kind == "bash" and oneliner) else func
            oneliner = None
            for rule, rx in rules:
                if rx.search(code):
                    findings.append((rel, n, cur, rule, line.strip()))
            if kind == "bash" and m:
                in_heredoc = m.group(1)
    return findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--allow", required=True)
    ap.add_argument("--files", nargs="*")
    a = ap.parse_args()
    allow = {}
    bad = []
    with open(a.allow) as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 3 or not parts[2].strip():
                bad.append("%s:%d: ALLOW an exception without its one sentence: %s" % (a.allow, n, line))
                continue
            allow[(parts[0], parts[1])] = parts[2]
    files = a.files
    if not files:
        files = ["bin/safe", "bin/safe-run", "bin/safe-audit", "lib/gate-lib.sh", "install.sh", "uninstall.sh", "lib/install-wrappers.zsh", "lib/completions/_safe", "share/scanner.mjs"]
        for d in ("cmd", "internal"):
            for dp, _, fs in os.walk(os.path.join(a.root, d)):
                for f in fs:
                    if f.endswith(".go") and not f.endswith("_test.go"):
                        files.append(os.path.relpath(os.path.join(dp, f), a.root))
    out = list(bad)
    used = set()
    for rel in sorted(files):
        path = os.path.join(a.root, rel)
        if not os.path.exists(path):
            continue
        kind = "go" if rel.endswith(".go") else "js" if rel.endswith(".mjs") else "bash"
        rules = GO_RULES if kind == "go" else JS_RULES if kind == "js" else BASH_RULES
        for (r, n, func, rule, text) in lint_file(path, rel, rules, kind):
            if (rel, func) in allow:
                used.add((rel, func))
                continue
            out.append("%s:%d: %s in %s: %s" % (r, n, rule, func, text[:140]))
    for k in allow:
        if k not in used and not a.files:
            out.append("%s: ALLOW %s %s lists a function that no longer expands a root (remove the line)" % (a.allow, k[0], k[1]))
    for line in out:
        print(line)
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())
