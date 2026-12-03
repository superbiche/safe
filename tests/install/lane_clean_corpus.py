#!/usr/bin/env python3
"""Differential corpus generator and comparator for ticket 1694 (lane_clean).

Subcommands:
  generate --corpus TSV --text TXT [--wiring TSV]
      Generates differential records spanning all dimensions of the reference
      rules plus additive forms:
        A: credential-shaped values (reference hides => new hides)
        D: short values after key-shaped names (reference hides => new hides)
        X: additive forms (quoted keys, CLI options, URL backslash, api-key,
           otp) that new hides even when the origin/main reference did not.

  compare --corpus TSV --ref OLD_OUT --new NEW_OUT [--show N]
      Compares the frozen origin/main (4c2be87) reference output against
      `safe-core lane-redact` using the 6-character substring leak test.
      Exits 0 only when zero reference-hidden A/D records are lost and zero
      X records leak.
"""

import argparse
import collections
import itertools
import re
import sys

CRED = [
    "Zq7fakeSECRET0value9x",
    "0123456789abcdef0123456789abcdef",
    "QUJDREVGR0hJ",
    "npm_Ab3dEf6hIj9kLm2nOp5q",
    "AbCdEf",
    "a1b2c3d4e5f6g7h8",
]
SHORT = ["hunter2", "abc123", "s3cr3t", "pw"]
KW = [
    "token",
    "password",
    "secret",
    "apikey",
    "api_key",
    "_auth",
    "_authToken",
    "_auth_token",
    "_password",
]
KEY_PREFIX = [
    "", "x", "auth", "access", "access_", "ACCESS_", "my-", "MY-",
    "npm_config_", "X-", "the.", "a/", "@s/", "$", "%", "#", "&", "?",
    "(", "[", "{", '"', "'", "<", ":", "=", ",", ";", "|", "!", "*", "~",
    "+", "0", "9_", "--", "-", "---", "//h.example.test/:", "\xc3\xa9",
    "`", ">", "\\", "^", ".", "/", "@", "a b ", "A", "aB",
]
SEPS = [":", "=", ": ", "= ", ":  ", "=  "]
WRAP = [
    "{V}", '"{V}"', "'{V}'", "{V},", "{V};", "{V}.", "{V})", "({V})",
    "[{V}]", "<{V}>", "{V}}}", '"{V}"}}', "'{V}'}}", '{V}"', "{V}'",
    "`{V}`", "{V}|x", "{V}&a=b", "{V}!", "{V}:", "{V}\\", "{V}%",
    "{V}#frag", "{V}@host", "{V}/", "{V}*", "{{{V}}}", "{V}>", "{V}]",
    "{V}],", '{V}"}},', "{V}...", "{V}?", '\\"{V}\\"', "{V}\\n", "${V}",
    "={V}", ":{V}", "-{V}", "/{V}", "{V} trailing words", "{V}=", "{V}==",
    "x{V}",
]
CTX = [
    "{S}",
    "npm error {S}",
    "safe: project lane: {S} supplied",
    "argument 1: ({S})",
    "npm error code E401 {S} more text",
]
SCHEME = ["bearer", "basic", "token"]
HP = [
    "", "Proxy-", "proxy-", "X-", "x-amz-", "my_", "the.", "a/", "@",
    "$", "x", "X", "(", '"', "'", "{", ",", "--", "-",
]
HN = ["Authorization", "authorization", "AUTHORIZATION", "aUtHoRiZaTiOn"]
HS = [":", ": ", "=", " = ", " : ", "= ", ":   "]
HV = [
    "{V}", "Bearer {V}", "Basic {V}", "bearer {V}", "token {V}",
    "basic {V}", "Token {V}", "AWS4-HMAC-SHA256 {V}", "xyz {V}",
]
UT = [
    "https://user:{V}@registry.example.test/x",
    "git+https://{V}@registry.example.test/x.git",
    "https://registry.example.test/p?token={V}",
    "https://registry.example.test/p?x={V}",
    "https://registry.example.test/p#{V}",
    "ssh://{V}@h.example.test/r",
    "//registry.example.test/:_authToken={V}",
    "https://registry.example.test/a?b=1&c={V}",
    "git+ssh://git:{V}@h.example.test:22/r",
    "https://registry.example.test/p?{V}",
    "http://{V}:x@h.example.test",
    "https://registry.example.test/p;{V}?q=1",
    "--registry=https://u:{V}@h.example.test/",
    "registry.example.test/:_password={V}",
    "https://h.example.test/p%3Ftoken%3D{V}",
    "x://y://user:{V}@host",
    "https://host/://user:{V}@host2",
    "x://y ://z?x={V}",
]
TWO = [
    "token: Bearer {V}", "password: token {V}", "Authorization: token={V}",
    "token=token:{V}", "token token {V}", "basic bearer {V}",
    "basicbearer {V}", "basic token {V}",
    "authorization authorization: {V}",
    "bearer basic token {V}", "password={V} secret={V}",
    "token: x token: {V}", "token x token {V}", "basic x basic {V}",
    "secret: a secret: b secret: {V}", "token:token:{V}", "token==={V}",
    "token:={V}", "token=:{V}", "_auth = {V}", "token\t{V}", "token:\t{V}",
    "authorization: x authorization: y {V}", "token {V} token {V}",
    "basic basic {V}", "bearer bearer bearer {V}", "tokentoken {V}",
    "tokentoken:{V}", "token-token: {V}", "token_token: {V}",
    "token.token: {V}", "x-token-y: {V}", "token: {V} {V}",
    "password:{V}password:{V}", "--token --token {V}", "--token= {V}",
    "-token:{V}",
]
KEYSHAPED = [
    "", "(", '"', "'", "{", ",", " ", "access_", "ACCESS_", "npm_config_",
    "GITHUB_", "x_", "--", "-", "[", ";", "$", "%", "#", "./", ".", "A",
    "\xc3\xa9",
]
CAMEL = [
    "authToken", "accessToken", "apiKey", "clientSecret", "userPassword",
    "refreshToken", "idToken", "dbPassword", "npmToken",
]


def kw_cases(k):
    out = {k, k.upper(), k.capitalize()}
    if not k.startswith("_"):
        out.add("".join(c.upper() if i % 2 else c for i, c in enumerate(k)))
    return sorted(out)


def scheme_cases(w):
    return sorted({
        w,
        w.upper(),
        w.capitalize(),
        "".join(c.upper() if i % 2 else c for i, c in enumerate(w)),
    })


def generate(corpus_path, text_path, wiring_path):
    wiring_buckets = collections.defaultdict(list)
    total = 0

    with open(corpus_path, "w", encoding="utf-8", errors="surrogateescape") as cf, \
         open(text_path, "w", encoding="utf-8", errors="surrogateescape") as tf:

        def emit(kind, fam, v, s):
            nonlocal total
            # Records are single-line and tabs become spaces (matching control-cleaned records).
            rec = s.replace("\t", " ")
            cf.write(f"{kind}\t{v}\t{rec}\n")
            tf.write(f"{rec}\n")
            total += 1
            bucket = wiring_buckets[fam]
            if len(bucket) < 35:
                bucket.append((kind, fam, v, rec))

        # A1: keys with [=:] separators (full coverage of every prefix, wrapper, separator, kw, case, cred)
        idx = 0
        for k in KW:
            for kc in kw_cases(k):
                for pi, p in enumerate(KEY_PREFIX):
                    for si, sep in enumerate(SEPS):
                        for wi, w in enumerate(WRAP):
                            idx += 1
                            # Keep every bare {V}, and stride wrappers across all prefixes/seps so every
                            # (prefix, wrapper) and (kw, wrapper) pair is exercised in ~85k lines.
                            if w != "{V}" and (idx + pi + si + wi) % 17 != 0:
                                continue
                            v = CRED[(idx + wi) % len(CRED)]
                            ctx = CTX[(idx + pi) % len(CTX)]
                            emit("A", "A1_settings", v, ctx.format(S=p + kc + sep + w.format(V=v)))

        # A2: scheme words followed by whitespace
        idx = 0
        for s in SCHEME:
            for sc in scheme_cases(s):
                for pi, p in enumerate(KEY_PREFIX):
                    for sp in (" ", "  "):
                        for wi, w in enumerate(WRAP):
                            idx += 1
                            if w != "{V}" and (idx + pi + wi) % 7 != 0:
                                continue
                            v = CRED[(idx + wi) % len(CRED)]
                            ctx = CTX[(idx + pi) % len(CTX)]
                            emit("A", "A2_schemes", v, ctx.format(S=p + sc + sp + w.format(V=v)))

        # A3: authorization headers (all prefixes, cases, seps, value shapes, wrappers)
        idx = 0
        for pi, p in enumerate(HP):
            for n in HN:
                for si, sep in enumerate(HS):
                    for hvi, hv in enumerate(HV):
                        for wi, w in enumerate(WRAP):
                            idx += 1
                            if w != "{V}" and (idx + pi + si + hvi + wi) % 23 != 0:
                                continue
                            v = CRED[(idx + wi) % len(CRED)]
                            ctx = CTX[(idx + pi) % len(CTX)]
                            emit("A", "A3_headers", v, ctx.format(S=p + n + sep + hv.replace("{V}", w.format(V=v))))

        # A4: URLs (all templates, wrappers, creds, contexts)
        for u in UT:
            for w in ("{V}", '"{V}"', "({V})", "{V},", "<{V}>", "'{V}'"):
                for vi, v in enumerate(CRED):
                    ctx = CTX[vi % len(CTX)]
                    emit("A", "A4_urls", v, ctx.format(S=w.replace("{V}", u.format(V=v))))

        # A5: two rules meeting (all templates, all creds, all contexts)
        for t in TWO:
            for v in CRED:
                for ctx in CTX:
                    emit("A", "A5_two_rules", v, ctx.format(S=t.replace("{V}", v)))

        # D: short values after key-shaped names
        idx = 0
        for k in KW:
            for kc in kw_cases(k):
                for pi, p in enumerate(KEY_PREFIX if k == "token" and kc == "token" else KEYSHAPED):
                    # For full KEY_PREFIX on bare "token:", only test key-shaped prefixes (not package-shaped)
                    if k == "token" and kc == "token" and p in ("x", "auth", "access", "my-", "the.", "a/", "@s/", "0"):
                        continue
                    for sep in SEPS:
                        idx += 1
                        v = SHORT[idx % len(SHORT)]
                        w = ("{V}", '"{V}"', "{V},", "'{V}'")[idx % 4]
                        emit("D", "D_short_settings", v, "npm error x " + p + kc + sep + w.format(V=v) + " y")
        for k in CAMEL:
            for sep in SEPS:
                for v in SHORT:
                    emit("D", "D_short_camel", v, "npm error " + k + sep + v)
        for p in HP:
            for n in HN:
                for sep in HS:
                    for vi, v in enumerate(SHORT):
                        if vi % 2 == 0:
                            emit("D", "D_short_headers", v, "npm error " + p + n + sep + v)
                        else:
                            emit("D", "D_short_headers", v, "npm error " + p + n + sep + "Bearer " + v)
        for v in SHORT:
            emit("D", "D_short_settings", v, f"a-token:b,secret={v}")
            emit("D", "D_short_settings", v, f"a-token: token={v}")
            emit("D", "D_short_headers", v, f"authorization authorization: {v}")

        # X: additive rules (quoted JSON/JS keys, CLI options with space, backslash URLs, api-key, otp)
        quoted_keys = [
            "token", "password", "secret", "apikey", "api_key", "api-key", "otp",
            "access_token", "client_secret", "db-password", "accessToken", "apiKey",
            "Authorization", "X-Authorization", "_authToken", "_auth", "_password",
        ]
        for qk in quoted_keys:
            for v in (CRED[0], SHORT[0]):
                emit("X", "X_quoted", v, f'npm error {{"{qk}":"{v}"}}')
                emit("X", "X_quoted", v, f"npm error '{qk}': '{v}'")
                emit("X", "X_quoted", v, f'npm error {{"{qk}": {v}}}')
        cli_opts = [
            "--_authToken", "--_auth", "--_auth_token", "--_password", "--token",
            "--password", "--secret", "--apikey", "--api_key", "--api-key", "--otp",
            "--access-token", "--authorization", "-token", "-otp",
            "//registry.example.test/:_authToken", "//registry.example.test/:_password",
            "--//registry.example.test/:_authToken", "_authToken", "_auth", "_password",
        ]
        for opt in cli_opts:
            for v in (CRED[0], SHORT[0]):
                emit("X", "X_cli_opts", v, f"npm install {opt} {v} left-pad@1.3.0")
        for v in CRED:
            emit("X", "X_url_bs", v, f"https://registry.example.test/a\\b?token={v}")
            emit("X", "X_url_bs", v, f"https://registry.example.test/a\\b#{v}")
            emit("X", "X_apikey_otp", v, f"npm error api-key: {v}")
            emit("X", "X_apikey_otp", v, f"npm error api-key={v}")
            emit("X", "X_apikey_otp", v, f"npm error otp: {v}")
            emit("X", "X_apikey_otp", v, f"npm error otp={v}")
        for v in (CRED[0], SHORT[0]):
            emit("X", "X_quoted", v, f'"x\'token\': \'{v}\'')
            emit("X", "X_quoted", v, f'"foo" "token": "{v}"')
            emit("X", "X_quoted", v, f'"foo"token": "{v}"')
            emit("X", "X_cli_opts", v, f'(--foo"_password {v}')

    if wiring_path:
        with open(wiring_path, "w", encoding="utf-8", errors="surrogateescape") as wf:
            for fam in sorted(wiring_buckets):
                for kind, f, v, rec in wiring_buckets[fam]:
                    wf.write(f"{kind}\t{f}\t{v}\t{rec}\n")

    print(f"generated {total} records ({sum(len(b) for b in wiring_buckets.values())} wiring samples)")


def leaks(out, v):
    if len(v) < 6:
        return v in out
    return any(v[i:i + 6] in out for i in range(len(v) - 5))


def compare(corpus_path, ref_path, new_path, show):
    tot = collections.Counter()
    refhid = collections.Counter()
    gained = collections.Counter()
    lost = collections.Counter()
    x_leaked = 0
    examples = {}
    x_examples = []

    with open(corpus_path, encoding="utf-8", errors="surrogateescape") as cf, \
         open(ref_path, encoding="utf-8", errors="surrogateescape") as of, \
         open(new_path, encoding="utf-8", errors="surrogateescape") as nf:
        c_lines = 0
        o_lines = 0
        n_lines = 0
        for cl, ol, nl in itertools.zip_longest(cf, of, nf):
            if cl is not None:
                c_lines += 1
            if ol is not None:
                o_lines += 1
            if nl is not None:
                n_lines += 1
            if cl is None or ol is None or nl is None:
                print(f"line count mismatch: corpus={c_lines} ref={o_lines} new={n_lines}", file=sys.stderr)
                return 2
            kind, v, text = cl.rstrip("\n").split("\t", 2)
            ol = ol.rstrip("\n")
            nl = nl.rstrip("\n")
            tot[kind] += 1
            oh = not leaks(ol, v)
            nh = not leaks(nl, v)
            if oh:
                refhid[kind] += 1
            if nh and not oh:
                gained[kind] += 1
            if kind in ("A", "D") and oh and not nh:
                shape = re.sub(
                    r"^(npm error code E401 |npm error x |npm error |safe: project lane: |argument 1: \()",
                    "",
                    text.replace(v, "V"),
                )
                shape = re.sub(r"( more text| supplied| y|\))$", "", shape)
                lost[kind] += 1
                examples.setdefault((kind, shape), (text, ol, nl))
            if kind == "X" and not nh:
                x_leaked += 1
                if len(x_examples) < show:
                    x_examples.append((text, nl))

    print("total", dict(tot))
    print("reference hides", dict(refhid))
    print("new hides what reference showed", dict(gained))
    print("LOST", dict(lost))
    print("additive X leaked", x_leaked)
    for (kind, _shape), (text, ol, nl) in itertools.islice(sorted(examples.items()), show):
        print(f"LOST {kind} | {text}\n    old: {ol}\n    new: {nl}")
    for text, nl in x_examples:
        print(f"X_LEAK | {text}\n    new: {nl}")
    return 1 if (sum(lost.values()) > 0 or x_leaked > 0) else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--corpus", required=True)
    g.add_argument("--text", required=True)
    g.add_argument("--wiring")
    c = sub.add_parser("compare")
    c.add_argument("--corpus", required=True)
    c.add_argument("--ref", required=True)
    c.add_argument("--new", required=True)
    c.add_argument("--show", type=int, default=25)
    args = ap.parse_args()
    if args.cmd == "generate":
        generate(args.corpus, args.text, args.wiring)
        return 0
    return compare(args.corpus, args.ref, args.new, args.show)


if __name__ == "__main__":
    sys.exit(main())
