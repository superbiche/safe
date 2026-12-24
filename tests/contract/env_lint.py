#!/usr/bin/env python3
"""The environment lint (ticket 1682, B3). Derived from the code: it holds no list of the dangerous names.

Rules, each a finding of its own:
  assigned   a SAFE_* name a program expands is assigned by that program (or the library it sources), or is on share/env.list. A name expanded with
             a default and assigned nowhere is exactly a read of the environment nobody listed.
  entry      each bash program carries the environment entry before its first function call, and the keep case of that entry names the SAFE_* names of
             share/env.list and no other.
  channel    no SAFE_* name that is not on the list is exported, or put in front of a program of safe as a prefix assignment (the child purges it at its
             own entry, so it could only be a channel that does not work).
  start      a program of safe (the auditor, the runner, the dispatcher itself) is started only through safe_start, safe_exec or safe_as_caller.
  computed   a safe_caller_val/safe_caller_var call, or an indirect expansion ${!name}, whose name is not a literal is a read of the caller's environment nobody can list:
             refused, unless the name is the variable of a `for name in A B C` loop of literals, or the site is on tests/contract/env_lint.allow with its reason.
  go         no Go file outside a test (_test.go, or the safetest build no release has) reads a SAFE_* name with os.Getenv or the whole environment, except the one entry of the ported programs
             (GO_ENTRY), which takes the whole environment once and sets it aside; and a SAFE_* name looked up in that set-aside environment is on share/env.list.
Usage: env_lint.py --root DIR [--files F...]   exit 0 and no output when clean, 1 with one finding per line.
"""
import argparse
import os
import re
import sys

BASH_PROGRAMS = ["bin/safe", "bin/safe-run", "bin/safe-audit"]
LIBRARY = "lib/gate-lib.sh"
LIST = "share/env.list"
ALLOW = "tests/contract/env_lint.allow"
GO_ENTRY = "internal/host/host.go"

EXPAND = re.compile(r'\$\{?!?(SAFE_[A-Z0-9_]+)|\[\[\s+-v\s+"?(SAFE_[A-Z0-9_]+)|printenv\s+"?(SAFE_[A-Z0-9_]+)')
ASSIGN = re.compile(
    r'(?:^|[\s;&|({])(?:local\s+(?:-[a-zA-Z]+\s+)?|declare\s+(?:-[a-zA-Z]+\s+)?|readonly\s+(?:-[a-zA-Z]+\s+)?|typeset\s+(?:-[a-zA-Z]+\s+)?|export\s+)?'
    r'(SAFE_[A-Z0-9_]+)(?:\[[^\]]*\])?\+?=')
ASSIGN_FD = re.compile(r'\{(SAFE_[A-Z0-9_]+)\}\s*[<>]')
ASSIGN_OTHER = re.compile(r'(?:read\s+(?:-[a-zA-Z]+\s+(?:\S+\s+)?)*|printf\s+-v\s+|mapfile\s+(?:-[a-zA-Z]+\s+(?:\S+\s+)?)*|for\s+|local\s+(?:-[a-zA-Z]+\s+)?|declare\s+(?:-[a-zA-Z]+\s+)?)(SAFE_[A-Z0-9_]+)\b')
EXPORT = re.compile(r'^\s*export\s+(?!-n\b)(.*)$')
CMD_POSITION = re.compile(r'(?:^\s*|\$\(|&&\s*|\|\|\s*|;\s*)"\$\{(?:lane_audit|audit)\}"\s')
PROGRAM_WORD = re.compile(r'"\$\{?(?:AUDIT_EXE|RUN_EXE|SAFE_GATE_AUDIT_EXE|SAFE_SELF|audit)\}?"')
STARTERS = ("safe_start", "safe_exec", "safe_as_caller")
NOT_A_START = re.compile(
    r'\[\[|\btest\b|\blocal\b|=\(|\bprintf\b|\bdie\b|\brefuse\b|\bcomponent_path_json\b|\bdirname\b|\bbasename\b|\breadlink\b|'
    r'safe_gate_project_lane_(?:socket_call|store_call|audit_identity|as_operator|approve)|\bsafe_gate_resolve_|\brunner=|\baudit=|_exe=|_EXE=|--arg\b|\becho\b|\bcommand -v\b')


def logical_lines(text):
    """Source lines with backslash continuations joined; yields (line number of the first line, text), comments dropped."""
    out, buf, start = [], "", 0
    for i, line in enumerate(text.split("\n"), 1):
        if not buf:
            start = i
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        buf += line
        stripped = buf.strip()
        if stripped and not stripped.startswith("#"):
            out.append((start, buf))
        buf = ""
    return out


def list_names(root):
    """The names safe takes: every row but the `ignored` ones."""
    names = set()
    path = os.path.join(root, LIST)
    with open(path) as fh:
        for line in fh:
            row = line.split("\t")
            if line.strip() and not line.startswith("#") and row[1:2] != ["ignored"]:
                names.add(row[0])
    return names


def entry_keep_names(text):
    """The SAFE_* names of the keep cases of the entry (the case arms that keep a SAFE_ name)."""
    m = re.search(r"# --- The environment entry \(ticket 1682, B3\).*?# --- end of the environment entry ---", text, re.S)
    if not m:
        return None
    block = m.group(0)
    names = set()
    for arm in re.finditer(r"^\s+((?:SAFE_[A-Z0-9_]+\|?)+)\)", block, re.M):
        for n in arm.group(1).split("|"):
            if n and not n.endswith("*"):
                names.add(n)
    return names


ACCESSOR_CALL = re.compile(r'safe_caller_(?:val|var)\s+("[^"]*"|[^\s)"\';|&<>]+)')
INDIRECT = re.compile(r'\$\{!([A-Za-z_][A-Za-z0-9_]*|[0-9]+)(?![A-Za-z0-9_\[])[^}]*\}')
USED = set()
LITERAL_WORD = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


def load_allow(root):
    """(file, fragment) -> reason; a line of the allow file is `file<TAB>fragment<TAB>reason`, and a site is allowed when its line contains the fragment."""
    out = []
    path = os.path.join(root, ALLOW)
    if os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                if line.strip() and not line.startswith("#"):
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) >= 3 and parts[2].strip():
                        out.append((parts[0], parts[1]))
    return out


def literal_loop_var(lines, idx, var, pos):
    """True when the read at column pos of line idx is INSIDE a `for var in <literal words>` loop that opens within the 12 logical lines before it: the loop is still open there
    (no `done` at the header's indentation since, none on the header's own line before the read) and `var` is not assigned again between the header and the read."""
    header = re.compile(r'\bfor\s+' + re.escape(var) + r'\s+in\s+([^;]*);\s*do\b')
    assigned = re.compile(r'(?<![A-Za-z0-9_$])' + re.escape(var) + r'\+?=(?!=)|\bread\b[^;|&]*\s' + re.escape(var) + r'\b|\bprintf\s+-v\s+' + re.escape(var) + r'\b')
    for h in range(idx, max(0, idx - 12) - 1, -1):
        line = lines[h][1]
        scope = line[:pos] if h == idx else line
        found = None
        for found in header.finditer(scope):
            pass                                              # the last header before the read
        if found is None:
            continue
        if not all(LITERAL_WORD.match(w) for w in found.group(1).split()):
            return False
        indent = len(line) - len(line.lstrip())
        between = [scope[found.end():]] + [lines[j][1] for j in range(h + 1, idx)] + ([lines[idx][1][:pos]] if h != idx else [])
        if re.search(r'\bdone\b', between[0]):
            return False                                      # a one-line loop that closed before the read
        for later in between[1:]:
            if re.match(r'\s{%d}done\b' % indent, later) and len(later) - len(later.lstrip()) == indent:
                return False                                  # the loop closed before the read
        if any(assigned.search(b) for b in between):
            return False                                      # the name was given another value inside the loop
        return True
    return False


def computed_findings(f, text, allow, findings):
    entry = re.search(r"# --- The environment entry \(ticket 1682, B3\).*?# --- end of the environment entry ---", text, re.S)
    if entry:
        text = text[:entry.start()] + "\n" * entry.group(0).count("\n") + text[entry.end():]   # the accessors' own definition is the entry: line numbers kept
    lines = logical_lines(text)
    for idx, (lineno, line) in enumerate(lines):
        if re.match(r'\s*safe_caller_(?:val|var)\(\)', line) or "declare -F safe_caller" in line:
            continue
        hits = []
        for m in ACCESSOR_CALL.finditer(line):
            arg = m.group(1)
            if re.fullmatch(r'"?[A-Za-z_][A-Za-z0-9_]*"?', arg):
                continue
            v = re.fullmatch(r'"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?"', arg)
            if v and literal_loop_var(lines, idx, v.group(1), m.start()):
                continue
            hits.append(m.group(0))
        for m in INDIRECT.finditer(line):
            name = m.group(1)
            if name.isdigit() or literal_loop_var(lines, idx, name, m.start()):
                continue
            hits.append(m.group(0))
        for h in hits:
            used = [(af, frag) for af, frag in allow if af == f and frag in line]
            if used:
                USED.update(used)
                continue
            findings.append("%s:%d: computed: the name read from the caller's environment is not a literal (%s) and the site is not on %s" % (f, lineno, h, ALLOW))


def check(root, files, findings):
    listed = list_names(root)
    texts = {}
    for f in files:
        with open(os.path.join(root, f)) as fh:
            texts[f] = fh.read()
    groups = {"bin/safe": ["bin/safe", LIBRARY], "bin/safe-run": ["bin/safe-run"], "bin/safe-audit": ["bin/safe-audit"], LIBRARY: ["bin/safe", LIBRARY]}
    for f in files:
        if f not in groups and not f.endswith(".go"):
            groups[f] = [f]
    for f in files:
        if f.endswith(".go"):
            continue
        text = texts[f]
        scope = [g for g in groups.get(f, [f]) if g in texts or os.path.exists(os.path.join(root, g))]
        assigned = set()
        for g in scope:
            body = texts.get(g)
            if body is None:
                with open(os.path.join(root, g)) as fh:
                    body = fh.read()
            for _, line in logical_lines(body):
                for m in ASSIGN.finditer(line):
                    assigned.add(m.group(1))
                for m in ASSIGN_OTHER.finditer(line):
                    assigned.add(m.group(1))
                for m in ASSIGN_FD.finditer(line):
                    assigned.add(m.group(1))
        # assigned
        for lineno, line in logical_lines(text):
            for m in EXPAND.finditer(line):
                n = next(g for g in m.groups() if g)
                if n not in assigned and n not in listed:
                    findings.append("%s:%d: assigned: %s is expanded, assigned nowhere in this program and not on share/env.list" % (f, lineno, n))
        # channel
        for lineno, line in logical_lines(text):
            m = EXPORT.match(line)
            if m:
                for n in re.findall(r"(?:^|\s)(SAFE_[A-Z0-9_]+)(?:=|\s|$)", m.group(1)):
                    if n not in listed:
                        findings.append("%s:%d: channel: %s is exported and is not on share/env.list" % (f, lineno, n))
            for m in re.finditer(r'(SAFE_[A-Z0-9_]+)=(?:"[^"]*"|\S+)\s+(?:' + "|".join(STARTERS) + r')\b', line):
                if m.group(1) not in listed and not m.group(1).startswith("SAFE_GATE_"):
                    findings.append("%s:%d: channel: %s is put in front of a program of safe and is not on share/env.list" % (f, lineno, m.group(1)))
        # start
        if f in ("bin/safe", "bin/safe-run", "bin/safe-audit", LIBRARY):
            for lineno, line in logical_lines(text):
                if not (PROGRAM_WORD.search(line) or CMD_POSITION.search(line)) or NOT_A_START.search(line):
                    continue
                if any(s in line for s in STARTERS):
                    continue
                findings.append("%s:%d: start: a program of safe is started other than through safe_start, safe_exec or safe_as_caller: %s" % (f, lineno, line.strip()[:110]))
        # computed names
        computed_findings(f, text, load_allow(root), findings)
        # entry (programs only)
        if f in BASH_PROGRAMS:
            keep = entry_keep_names(text)
            if keep is None:
                findings.append("%s: entry: the environment entry is missing" % f)
            else:
                if keep != {n for n in listed if n.startswith("SAFE_") and not n.startswith("SAFE_SCANNER")}:
                    findings.append("%s: entry: the SAFE_* names the entry keeps (%s) are not the SAFE_* names of share/env.list" % (f, ",".join(sorted(keep ^ {n for n in listed if n.startswith('SAFE_') and not n.startswith('SAFE_SCANNER')}))))
                first_call = re.search(r"^[a-z_]+\(\) \{", text, re.M)
                marker = text.find("# --- The environment entry (ticket 1682, B3)")
                if first_call and marker > first_call.start():
                    findings.append("%s: entry: the environment entry comes after the first function definition" % f)
                pre = text[:marker] if marker >= 0 else ""
                if re.search(r"^[a-z_]+ ", "\n".join(l for l in pre.split("\n") if l.strip() and not l.startswith("#") and not l.startswith("set ")), re.M):
                    findings.append("%s: entry: a command runs before the environment entry" % f)
    for f in files:
        if f.endswith(".go") and not f.endswith("_test.go") and not texts[f].startswith("//go:build safetest\n"):
            entries = 0
            for i, line in enumerate(texts[f].split("\n"), 1):
                if f == GO_ENTRY and "callerenv.Capture(os.Environ())" in line:
                    entries += 1
                    if entries == 1:
                        continue
                if re.search(r'Getenv\("SAFE_|LookupEnv\("SAFE_|os\.Environ\(\)', line):
                    findings.append("%s:%d: go: reads a SAFE_* name or the whole environment" % (f, i))
                for name in re.findall(r'\.(?:Get|Lookup)\("(SAFE_[A-Z0-9_]+)"', line):
                    if name not in listed:
                        findings.append("%s:%d: go: looks up %s, which is not on share/env.list" % (f, i, name))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--files", nargs="*")
    a = ap.parse_args()
    files = a.files
    if not files:
        # A program ported to Go is gone from the tree; what is left of the bash is what these rules cover.
        files = [f for f in BASH_PROGRAMS + [LIBRARY] if os.path.exists(os.path.join(a.root, f))]
        for d, _, names in os.walk(os.path.join(a.root, "cmd")):
            files += [os.path.relpath(os.path.join(d, n), a.root) for n in names if n.endswith(".go")]
        for d, _, names in os.walk(os.path.join(a.root, "internal")):
            files += [os.path.relpath(os.path.join(d, n), a.root) for n in names if n.endswith(".go")]
    findings = []
    check(a.root, files, findings)
    if not a.files:   # a whole-tree run: an allow entry nothing uses is a stale claim
        for af, frag in load_allow(a.root):
            if (af, frag) not in USED:
                findings.append("%s: computed: the allow entry for %r is used by no site (stale)" % (ALLOW, frag))
    if findings:
        print("\n".join(findings))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
