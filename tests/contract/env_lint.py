#!/usr/bin/env python3
"""The environment lint (ticket 1682, B3). Derived from the code: it holds no list of the dangerous names.

safe takes the environment it was started with once, sets it aside and empties its own (internal/host). Rules, each a finding of its own:
  go         no Go file outside a test (_test.go, or the safetest build no release has) reads a SAFE_* name with os.Getenv or the whole environment, except the one entry
             (GO_ENTRY), which takes the whole environment once; and a SAFE_* name looked up in that set-aside environment is on share/env.list.
  entry      the names the entry accepts from the caller (internal/callerenv: the deadlines and the agent markers) are the rows of share/env.list that say so, and no other.
  computed   a read of the set-aside environment (written `Caller.Get` or `Caller.Lookup`; a copy under another name is not followed) whose name is not a literal is a read nobody can list: refused, unless the site is on tests/contract/env_lint.allow with its reason.
Usage: env_lint.py --root DIR   exit 0 and no output when clean, 1 with one finding per line.
"""
import argparse
import os
import re
import sys

LIST = "share/env.list"
ALLOW = "tests/contract/env_lint.allow"
GO_ENTRY = "internal/host/host.go"
GO_NAMES = "internal/callerenv/env.go"
HOLDERS = {"Deadlines": "safe", "AgentMarkers": "marker"}


def rows(root, name):
    """The tab-separated rows of a list, without its comments."""
    path = os.path.join(root, name)
    if not os.path.exists(path):
        return []
    with open(path) as fh:
        return [line.rstrip("\n").split("\t") for line in fh if line.strip() and not line.startswith("#")]


def go_files(root):
    for top in ("cmd", "internal"):
        for d, _, names in os.walk(os.path.join(root, top)):
            for n in sorted(names):
                path = os.path.relpath(os.path.join(d, n), root)
                if n.endswith(".go") and not n.endswith("_test.go"):
                    with open(os.path.join(root, path)) as fh:
                        text = fh.read()
                    if not text.startswith("//go:build safetest\n"):
                        yield path, text


def check(root):
    findings, used = [], set()
    listed = {r[0]: r[1] for r in rows(root, LIST) if len(r) > 1}
    taken = {n for n, holder in listed.items() if holder != "ignored"}
    allow = [(r[0], r[1]) for r in rows(root, ALLOW) if len(r) > 2 and r[2].strip()]
    for f, text in go_files(root):
        entries = 0
        for i, line in enumerate(text.split("\n"), 1):
            if line.lstrip().startswith("//"):
                continue
            whole = f == GO_ENTRY and "callerenv.Capture(os.Environ())" in line
            entries += whole
            if (not whole or entries > 1) and re.search(r'Getenv\("SAFE_|LookupEnv\("SAFE_|os\.Environ\(\)', line):
                findings.append("%s:%d: go: reads a SAFE_* name or the whole environment" % (f, i))
            for name in re.findall(r'\.(?:Get|Lookup)\("(SAFE_[A-Z0-9_]+)"', line):
                if name not in taken:
                    findings.append("%s:%d: go: looks up %s, which is not on %s" % (f, i, name, LIST))
            if re.search(r'\bCaller(?:\(\))?\.(?:Get|Lookup)\((?!"[A-Za-z_][A-Za-z0-9_]*"\))', line):
                sites = [(af, frag) for af, frag in allow if af == f and frag in line]
                used.update(sites)
                if not sites:
                    findings.append("%s:%d: computed: the name read from the caller's environment is not a literal and the site is not on %s" % (f, i, ALLOW))
        if f == GO_NAMES:
            for var, holder in HOLDERS.items():
                m = re.search(r"var %s = \[\]string\{(.*?)\}" % var, text, re.S)
                names = set(re.findall(r'"([A-Z0-9_]+)"', m.group(1))) if m else set()
                want = {n for n, h in listed.items() if h == holder}
                if names != want:
                    findings.append("%s: entry: %s and the `%s` rows of %s differ by %s" % (f, var, holder, LIST, ",".join(sorted(names ^ want))))
    findings += ["%s: computed: the allow entry for %r of %s is used by no site (stale)" % (ALLOW, frag, af) for af, frag in allow if (af, frag) not in used]
    return findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    findings = check(ap.parse_args().root)
    if findings:
        print("\n".join(findings))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
