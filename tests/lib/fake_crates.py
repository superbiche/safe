#!/usr/bin/env python3
"""crates.io for a real cargo, as a plain server on 127.0.0.1 behind tests/lib/https_front.py.

usage: fake_crates.py <dir>

<dir>/crates.json is read again for every request: a list of {name, vers, deps, files, time, repack, cksum}. `deps` is a list of {name, req, kind},
`files` the crate's files by name, `repack` a word that changes the archive under the same version and `cksum` a digest the index claims in place of
the archive's own. The host asked decides what answers: the index (index.crates.io) or the archives. safe's own reader asks the index over plain
HTTP under another host name. <dir>/port gets the port.
"""
import gzip
import hashlib
import http.server
import io
import json
import os
import re
import sys
import tarfile
import urllib.parse

ROOT = sys.argv[1]


def crates():
    with open(os.path.join(ROOT, "crates.json")) as handle:
        return json.load(handle)


def manifest(crate):
    lines = ["[package]", 'name = "%s"' % crate["name"], 'version = "%s"' % crate["vers"], 'edition = "2021"']
    for kind, table in (("normal", "dependencies"), ("build", "build-dependencies"), ("dev", "dev-dependencies")):
        lines += ["", "[%s]" % table]
        lines += ['%s = "%s"' % (dep["name"], dep["req"]) for dep in crate.get("deps", []) if dep.get("kind", "normal") == kind]
    return "\n".join(lines) + "\n"


def archive(crate):
    out = io.BytesIO()
    files = {"Cargo.toml": manifest(crate), "src/lib.rs": "", **crate.get("files", {})}
    if "repack" in crate:
        files["REPACKED"] = crate["repack"]
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as packed, tarfile.open(fileobj=packed, mode="w") as bundle:
        for name in sorted(files):
            raw = files[name].encode()
            entry = tarfile.TarInfo("%s-%s/%s" % (crate["name"], crate["vers"], name))
            entry.size = len(raw)
            bundle.addfile(entry, io.BytesIO(raw))
    return out.getvalue()


def line(crate):
    deps = [{"name": dep["name"], "req": dep["req"], "features": [], "optional": False, "default_features": True, "target": None,
             "kind": dep.get("kind", "normal")} for dep in crate.get("deps", [])]
    return json.dumps({"name": crate["name"], "vers": crate["vers"], "deps": deps, "features": {}, "yanked": False,
                       "cksum": crate.get("cksum") or hashlib.sha256(archive(crate)).hexdigest(), "pubtime": crate.get("time", "2020-01-01T00:00:00Z")})


def answer(host, path):
    if path == "/config.json":
        return b'{"dl": "https://static.crates.io/crates", "api": "https://crates.io"}'
    found = re.fullmatch(r"/crates/([^/]+)/(.+)/download", path)
    if found and host.startswith("static."):
        return next((archive(crate) for crate in crates() if [crate["name"], crate["vers"]] == list(found.groups())), None)
    known = [crate for crate in crates() if crate["name"].lower() == path.rsplit("/", 1)[-1]]
    return ("\n".join(map(line, known)) + "\n").encode() if known else None


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = answer(self.headers.get("Host", ""), urllib.parse.unquote(self.path))
        self.send_response(200 if body is not None else 404)
        body = body or b"not found"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(os.path.join(ROOT, "port.new"), "w") as handle:
    handle.write(str(server.server_port))
os.rename(os.path.join(ROOT, "port.new"), os.path.join(ROOT, "port"))
server.serve_forever()
