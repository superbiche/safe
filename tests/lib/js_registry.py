#!/usr/bin/env python3
"""A registry with archives, on 127.0.0.1, for a real package manager in a hermetic suite.

usage: js_registry.py <packages.json> <port-file> <log-file>

<packages.json> is read again at every request, so that a case can publish a version between two commands:

  {"name": {"1.0.0": {"published": "2020-01-01T00:00:00.000Z", "manifest": {...}, "files": {"index.js": "..."}}}}

Every member of a version is optional. "manifest" is merged into package.json; "latest" next to the versions sets the
tag, which is otherwise the last version written. "tarball" replaces the location the packument gives for the archive.
"auth" next to the versions is the bearer token the package asks for, 401 without it.

GET /<name>                     the packument
GET /<name>/-/<file>-<v>.tgz    the archive, the same bytes at every request
Every request is one line of the log: `GET /name`, with ` auth` after it when it carried an Authorization header.
"""
import base64
import gzip
import hashlib
import http.server
import io
import json
import sys
import tarfile
import urllib.parse


def archive(name, version, spec):
    manifest = {"name": name, "version": version, **spec.get("manifest", {})}
    files = {"package.json": json.dumps(manifest), "index.js": f"module.exports = '{name}@{version}'\n", **spec.get("files", {})}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path in sorted(files):
            info = tarfile.TarInfo("package/" + path)
            data = files[path].encode()
            info.size = len(data)
            info.mode = 0o755 if path.startswith("bin") else 0o644
            tar.addfile(info, io.BytesIO(data))
    return manifest, gzip.compress(raw.getvalue(), mtime=0)


def main():
    source, port_file, log_file = sys.argv[1:4]

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def answer(self, status, kind, body):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def base(self):
            return "http://" + self.headers.get("Host", "127.0.0.1")

        def do_GET(self):
            path = urllib.parse.unquote(self.path.split("?")[0]).lstrip("/")
            auth = self.headers.get("Authorization")
            with open(log_file, "a") as log:
                log.write("GET /" + path + (" auth" if auth else "") + "\n")
            with open(source) as handle:
                packages = json.load(handle)
            name, _, file = path.partition("/-/")
            package = packages.get(name)
            if package is None:
                return self.answer(404, "application/json", b"{}")
            token = package.get("auth")
            if token and auth != "Bearer " + token:
                return self.answer(401, "application/json", b"{}")
            versions = {v: spec for v, spec in package.items() if v not in ("auth", "latest")}
            if file:
                short = name.rsplit("/", 1)[-1]
                for version, spec in versions.items():
                    if file == f"{short}-{version}.tgz":
                        return self.answer(200, "application/octet-stream", archive(name, version, spec)[1])
                return self.answer(404, "application/json", b"{}")
            document = {"name": name, "dist-tags": {"latest": package.get("latest", list(versions)[-1])}, "versions": {}, "time": {}}
            for version, spec in versions.items():
                manifest, data = archive(name, version, spec)
                short = name.rsplit("/", 1)[-1]
                manifest["dist"] = {
                    "tarball": spec.get("tarball", f"{self.base()}/{name}/-/{short}-{version}.tgz"),
                    "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
                    "shasum": hashlib.sha1(data).hexdigest(),
                }
                document["versions"][version] = manifest
                document["time"][version] = spec.get("published", "2020-01-01T00:00:00.000Z")
            document["time"]["created"] = min(document["time"].values())
            document["time"]["modified"] = max(document["time"].values())
            self.answer(200, "application/json", json.dumps(document).encode())

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with open(port_file, "w") as handle:
        handle.write(str(server.server_address[1]))
    server.serve_forever()


main()
