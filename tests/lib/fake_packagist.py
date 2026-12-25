#!/usr/bin/env python3
"""Packagist, GitHub's archives, another registry and a git server for a real Composer, on 127.0.0.1.

usage: fake_packagist.py <dir> <cert.pem> <key.pem>

Composer reaches it as its HTTPS proxy: CONNECT to any host ends here, in TLS with the certificate given. safe's own reader asks over
plain HTTP. No request leaves the machine: a host this file does not know answers 404.

<dir>/packages.json is read again for every request: a list of {name, version, files, ...}, where every other member goes into the package's
record as it is. `published` is the time of the release, `commit` a word that changes its commit, `repack` a word that changes the
archive under the same commit, `links` the links in it. <dir>/advisories.json is what the advisory API answers. <dir>/port gets
the port, <dir>/log one line for each request.

A package with `registry` is one of the Composer registry on that host, which serves its archive too, and Packagist does not know it. <dir>/git
holds bare repositories (git update-server-info), served by git.example.invalid.
"""
import hashlib
import http.server
import io
import json
import os
import ssl
import sys
import zipfile

ROOT, CERT, KEY = sys.argv[1:4]
CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
CONTEXT.load_cert_chain(CERT, KEY)
OWN = {"files", "published", "commit", "repack", "links", "registry"}


def load(name, default):
    try:
        with open(os.path.join(ROOT, name)) as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default


def commit(package):
    text = "%s@%s %s" % (package["name"], package["version"], package.get("commit", ""))
    return hashlib.sha1(text.encode()).hexdigest()


def record(package):
    reference, name = commit(package), package["name"]
    published = package.get("published", "2020-01-01T00:00:00+00:00")
    branch = package["version"].startswith("dev-")
    entry = {
        "name": name, "version": package["version"], "version_normalized": package["version"] if branch else package["version"].lstrip("v") + ".0", "type": "library",
        "source": {"type": "git", "url": "https://github.com/%s.git" % name, "reference": reference},
        "dist": {"type": "zip", "url": "https://api.github.com/repos/%s/zipball/%s" % (name, reference), "reference": reference, "shasum": ""},
        "time": published, "published-time": published,
    }
    if "registry" in package:
        entry["dist"] = {"type": "zip", "url": "https://%s/dist/%s" % (package["registry"], dist(package)), "reference": reference, "shasum": hashlib.sha1(archive(package)).hexdigest()}
        del entry["source"]
    entry.update({key: value for key, value in package.items() if key not in OWN})
    return {key: value for key, value in entry.items() if value is not None}


def dist(package):
    return "%s/%s.zip" % (package["name"], package["version"])


def archive(package):
    out, top = io.BytesIO(), package["name"].replace("/", "-") + "-" + commit(package)[:7]
    manifest = {key: value for key, value in package.items() if key not in OWN and key != "version"}
    files = {"composer.json": json.dumps(manifest), **package.get("files", {})}
    if "repack" in package:
        files["REPACKED"] = package["repack"]
    # Every entry has ZipInfo's fixed date: writestr's own is the time of the call, and a second reading of one archive would have another checksum.
    entries = [("", 0o040755 << 16 | 0x10, "")] + [(name, 0o100600 << 16, text) for name, text in files.items()]
    entries += [(name, 0o120777 << 16, target) for name, target in package.get("links", {}).items()]
    with zipfile.ZipFile(out, "w") as bundle:
        for name, mode, content in entries:
            info = zipfile.ZipInfo(top + "/" + name)
            info.create_system, info.external_attr = 3, mode
            bundle.writestr(info, content)
    return out.getvalue()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    host = "plain"

    def log_message(self, *args):
        pass

    def answer(self, status, body, kind="application/json"):
        with open(os.path.join(ROOT, "log"), "a") as handle:
            handle.write("%d %s %s%s\n" % (status, self.command, self.host, self.path))
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        self.send_response(200)
        self.end_headers()
        self.host = self.path.split(":")[0]
        self.connection = CONTEXT.wrap_socket(self.connection, server_side=True)
        self.rfile, self.wfile = self.connection.makefile("rb"), self.connection.makefile("wb", 0)
        self.close_connection = False

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()

    def do_GET(self):
        packages, path = load("packages.json", []), self.path.split("?")[0]
        if self.host == "git.example.invalid":
            return self.repository(path)
        others = [p for p in packages if p.get("registry") == self.host]
        packages = [p for p in packages if "registry" not in p]
        if others and path == "/packages.json":
            listed = {}
            for package in others:
                listed.setdefault(package["name"], {})[package["version"]] = record(package)
            return self.answer(200, json.dumps({"packages": listed}).encode())
        for package in others:
            if path == "/dist/" + dist(package):
                return self.answer(200, archive(package), "application/zip")
        if self.host in ("plain", "repo.packagist.org"):
            if path == "/packages.json":
                return self.answer(200, json.dumps({
                    "packages": [], "metadata-url": "/p2/%package%.json", "notify-batch": "https://packagist.org/downloads/",
                    "security-advisories": {"metadata": False, "api-url": "https://packagist.org/api/security-advisories/"},
                }).encode())
            name = path.removeprefix("/p2/").removesuffix(".json")
            branches = name.endswith("~dev")
            found = [record(p) for p in packages if p["name"] == name.removesuffix("~dev") and p["version"].startswith("dev-") == branches]
            if found:
                return self.answer(200, json.dumps({"packages": {name.removesuffix("~dev"): found}}).encode())
            if name.endswith("~dev"):
                return self.answer(200, json.dumps({"packages": {name.removesuffix("~dev"): []}}).encode())
        if self.host == "packagist.org":
            if path == "/api/security-advisories/":
                return self.answer(200, json.dumps({"advisories": load("advisories.json", {})}).encode())
            if path == "/downloads/":
                return self.answer(200, b"{}")
        if self.host == "api.github.com":
            for package in packages:
                if path == "/repos/%s/zipball/%s" % (package["name"], commit(package)):
                    return self.answer(200, archive(package), "application/zip")
        self.answer(404, b"{}")


    def repository(self, path):
        base = os.path.realpath(os.path.join(ROOT, "git"))
        file = os.path.realpath(base + path)
        if not file.startswith(base + "/") or not os.path.isfile(file):
            return self.answer(404, b"")
        with open(file, "rb") as handle:
            return self.answer(200, handle.read(), "application/octet-stream")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, address):
        pass  # a client that hangs up


server = Server(("127.0.0.1", 0), Handler)
with open(os.path.join(ROOT, "port.new"), "w") as handle:
    handle.write(str(server.server_address[1]))
os.rename(os.path.join(ROOT, "port.new"), os.path.join(ROOT, "port"))
server.serve_forever()
