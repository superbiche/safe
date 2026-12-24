#!/usr/bin/env python3
"""A module proxy for a real go, on 127.0.0.1.

usage: fake_goproxy.py <dir>

<dir>/modules.json is read again for every request: a list of {path, version, go, time, require, files}. `require` is a list of "path version" and
`files` the module's files by name. `repack` is a word that changes the archive under the same version. <dir>/port gets the port, <dir>/log one line for
each request.
"""
import http.server
import io
import json
import os
import re
import sys
import urllib.parse
import zipfile

ROOT = sys.argv[1]


def modules():
    with open(os.path.join(ROOT, "modules.json")) as handle:
        return json.load(handle)


def unescape(text):
    return re.sub("!([a-z])", lambda found: found.group(1).upper(), text)


def gomod(module):
    lines = ["module " + module["path"], "", "go " + module.get("go", "1.21"), ""]
    return "\n".join(lines + ["require " + need for need in module.get("require", [])]) + "\n"


def archive(module):
    out, top = io.BytesIO(), "%s@%s/" % (module["path"], module["version"])
    files = {"go.mod": gomod(module), **module.get("files", {})}
    if "repack" in module:
        files["REPACKED"] = module["repack"]
    with zipfile.ZipFile(out, "w") as bundle:
        for name in sorted(files):
            bundle.writestr(zipfile.ZipInfo(top + name, (2020, 1, 1, 0, 0, 0)), files[name])
    return out.getvalue()


def answer(path):
    found = re.fullmatch(r"/(.+)/@(?:v/(list|(.+)\.(info|mod|zip))|latest)", path)
    if not found:
        return None
    name, version, kind = unescape(found.group(1)), unescape(found.group(3) or ""), found.group(4)
    known = [module for module in modules() if module["path"] == name]
    if found.group(2) == "list" and known:
        return "".join(module["version"] + "\n" for module in known).encode()
    for module in known:
        if module["version"] != version:
            continue
        if kind == "info":
            return json.dumps({"Version": version, "Time": module.get("time", "2020-01-01T00:00:00Z")}).encode()
        return gomod(module).encode() if kind == "mod" else archive(module)
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(os.path.join(ROOT, "log"), "a") as log:
            log.write(self.path + "\n")
        body = answer(urllib.parse.unquote(self.path))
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
