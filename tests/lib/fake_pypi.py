#!/usr/bin/env python3
"""PyPI, its file host and a private index for a real uv, on 127.0.0.1.

usage: fake_pypi.py <dir> <cert.pem> <key.pem>

uv reaches it as its HTTPS proxy: CONNECT to any host ends here, in TLS with the certificate given. safe's own readers ask over plain
HTTP. No request leaves the machine: a host this file does not know answers 404.

<dir>/packages.json is read again for every request: a list of {name, version, ...}:
  requires         requirement strings of the package
  published        time of the release (2020 without it); null leaves it out of the index
  kinds            what the release has, of "wheel" and "sdist" (both without it)
  tag              the wheel's tag (py3-none-any)
  files            more files of the wheel, by path
  scripts          console scripts, name to "module:function"
  build            build-system.requires of the source distribution; its backend is `backend`
  python           requires-python
  index            "private" puts it on https://packages.example/simple/, which asks for user:secret
  record           a wheel that lies: other content under a path than its RECORD says
  unlisted         files of the wheel that its RECORD does not have
  repack           a word that changes the content of the wheel under the same name

<dir>/port gets the port, <dir>/log one line for each request.
"""
import base64
import gzip
import hashlib
import http.server
import io
import json
import os
import re
import ssl
import sys
import tarfile
import zipfile

ROOT, CERT, KEY = sys.argv[1:4]
CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
CONTEXT.load_cert_chain(CERT, KEY)
FILES = "files.pythonhosted.org"
PRIVATE = "packages.example"


def packages():
    try:
        with open(os.path.join(ROOT, "packages.json")) as handle:
            return json.load(handle)
    except FileNotFoundError:
        return []


def plain(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def module(name):
    return plain(name).replace("-", "_")


def metadata(package):
    lines = ["Metadata-Version: 2.3", "Name: " + package["name"], "Version: " + package["version"]]
    lines += ["Requires-Dist: " + item for item in package.get("requires", [])]
    if "python" in package:
        lines.append("Requires-Python: " + package["python"])
    return "\n".join(lines) + "\n"


def wheel(package):
    stem = "%s-%s" % (module(package["name"]), package["version"])
    info = stem + ".dist-info/"
    tag = package.get("tag", "py3-none-any")
    files = {module(package["name"]) + "/__init__.py": "VERSION = %r\n" % package["version"], **package.get("files", {})}
    if "repack" in package:
        files[module(package["name"]) + "/repacked.py"] = "WORD = %r\n" % package["repack"]
    files[info + "METADATA"] = metadata(package)
    files[info + "WHEEL"] = "Wheel-Version: 1.0\nGenerator: fake\nRoot-Is-Purelib: true\nTag: %s\n" % tag
    if package.get("scripts"):
        files[info + "entry_points.txt"] = "[console_scripts]\n" + "".join("%s = %s\n" % item for item in package["scripts"].items())
    record = ""
    for name, text in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).rstrip(b"=").decode()
        record += "%s,sha256=%s,%d\n" % (name, digest, len(text.encode()))
    files[info + "RECORD"] = record + info + "RECORD,,\n"
    files.update(package.get("record", {}))
    files.update(package.get("unlisted", {}))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as bundle:
        for name, text in files.items():
            bundle.writestr(zipfile.ZipInfo(name), text)
    return "%s-%s.whl" % (stem, tag), out.getvalue()


def sdist(package):
    stem = "%s-%s" % (module(package["name"]), package["version"])
    project = '[build-system]\nrequires = %s\nbuild-backend = "%s"\n' % (json.dumps(package.get("build", [])), package.get("backend", "tinybuild"))
    project += '[project]\nname = "%s"\nversion = "%s"\ndependencies = %s\n' % (package["name"], package["version"], json.dumps(package.get("requires", [])))
    files = {"pyproject.toml": project, "PKG-INFO": metadata(package).replace("2.3", "2.1"), module(package["name"]) + ".py": "VERSION = %r\n" % package["version"]}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as bundle:
        for name, text in files.items():
            entry = tarfile.TarInfo(stem + "/" + name)
            entry.size = len(text.encode())
            bundle.addfile(entry, io.BytesIO(text.encode()))
    return stem + ".tar.gz", gzip.compress(out.getvalue(), mtime=0)


def archives(package):
    kinds = package.get("kinds", ["wheel", "sdist"])
    return [make(package) for kind, make in (("wheel", wheel), ("sdist", sdist)) if kind in kinds]


def place(content):
    digest = hashlib.blake2b(content, digest_size=32).hexdigest()
    return "/packages/%s/%s/%s/" % (digest[:2], digest[2:4], digest[4:])


def published(package):
    return package.get("published", "2020-01-01T00:00:00.000000Z")


def simple(name, private):
    found = [p for p in packages() if plain(p["name"]) == name and (p.get("index") == "private") == private]
    if not found:
        return None
    files = []
    for package in found:
        for filename, content in archives(package):
            base = "https://%s/files" % PRIVATE if private else "https://" + FILES
            entry = {"filename": filename, "url": base + place(content) + filename, "hashes": {"sha256": hashlib.sha256(content).hexdigest()}, "size": len(content)}
            if published(package):
                entry["upload-time"] = published(package)
            if "python" in package:
                entry["requires-python"] = package["python"]
            files.append(entry)
    return {"meta": {"api-version": "1.1"}, "name": name, "versions": sorted({p["version"] for p in found}), "files": files}


def release(name, version):
    for package in packages():
        if plain(package["name"]) == plain(name) and package["version"] == version and package.get("index") != "private":
            urls = [{"filename": filename, "upload_time_iso_8601": published(package), "packagetype": "bdist_wheel" if filename.endswith(".whl") else "sdist"}
                    for filename, _ in archives(package)]
            return {"info": {"name": package["name"], "version": version}, "last_serial": 1, "urls": urls, "vulnerabilities": []}
    return None


def project(name):
    found = [p for p in packages() if plain(p["name"]) == plain(name) and p.get("index") != "private"]
    if not found:
        return None
    return {"info": {"name": found[-1]["name"]}, "releases": {p["version"]: [dict(entry, yanked=False) for entry in release(name, p["version"])["urls"]] for p in found}}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    host = "plain"

    def log_message(self, *args):
        pass

    def answer(self, status, body, kind="application/json", **headers):
        with open(os.path.join(ROOT, "log"), "a") as handle:
            handle.write("%d %s %s%s\n" % (status, self.command, self.host, self.path))
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_CONNECT(self):
        self.send_response(200)
        self.end_headers()
        self.host = self.path.split(":")[0]
        self.connection = CONTEXT.wrap_socket(self.connection, server_side=True)
        self.rfile, self.wfile = self.connection.makefile("rb"), self.connection.makefile("wb", 0)
        self.close_connection = False

    def file(self, path, private):
        for package in packages():
            if (package.get("index") == "private") != private:
                continue
            for filename, content in archives(package):
                if path == place(content) + filename:
                    return self.answer(200, content, "application/octet-stream")
        self.answer(404, b"")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = self.path.split("?")[0]
        private = self.host == PRIVATE
        if private and self.headers.get("Authorization") != "Basic " + base64.b64encode(b"user:secret").decode():
            return self.answer(401, b"", WWW_Authenticate='Basic realm="packages"')
        if self.host in ("plain", "pypi.org") or private:
            found = re.fullmatch(r"/simple/([^/]+)/", path)
            if found:
                page = simple(found.group(1), private)
                return self.answer(200, json.dumps(page).encode(), "application/vnd.pypi.simple.v1+json") if page else self.answer(404, b"")
            found = re.fullmatch(r"/pypi/([^/]+)/json", path)
            if found and not private:
                page = project(found.group(1))
                return self.answer(200, json.dumps(page).encode()) if page else self.answer(404, b"{}")
            found = re.fullmatch(r"/pypi/([^/]+)/([^/]+)/json", path)
            if found and not private:
                page = release(*found.groups())
                return self.answer(200, json.dumps(page).encode()) if page else self.answer(404, b"{}")
        if private and path.startswith("/files/"):
            return self.file(path.removeprefix("/files"), True)
        if self.host == FILES or self.host == "plain" and path.startswith("/packages/"):
            return self.file(path, False)
        self.answer(404, b"")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, address):
        pass  # a client that hangs up


server = Server(("127.0.0.1", 0), Handler)
with open(os.path.join(ROOT, "port.new"), "w") as handle:
    handle.write(str(server.server_address[1]))
os.rename(os.path.join(ROOT, "port.new"), os.path.join(ROOT, "port"))
server.serve_forever()
