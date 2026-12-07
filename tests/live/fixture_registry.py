#!/usr/bin/env python3
"""Static loopback npm fixture registry for live suites (tickets 1638, 1653).

usage:
  fixture_registry.py <dir> <marker-file>
      [--prefix <path-prefix>] [--log <requests.jsonl>]
      [--spec <packages.json>] [--auth-route <decoded path>] [--auth-sha256 <hex>]
      [--second-port] [--second-prefix <path-prefix>] [--second-spec <packages.json>]

Without optional flags, serves the 11 no-script fixtures on 127.0.0.1:<port>
and prints <port> on stdout (line 1). With --second-port, also binds a second
loopback server on 127.0.0.1:<port2> and prints <port2> on stdout (line 2).
Supports scoped routes (@scope%2fname, @scope%2Fname, @scope/name) and logs
every request (method, path, host, port, server label, auth_present/scheme —
never raw credential strings). Nothing leaves 127.0.0.1; nothing is executed.
"""
import argparse, base64, gzip, hashlib, http.server, io, json, os, socket, sys, tarfile, threading, urllib.parse

INSTALL = {"preinstall", "install", "postinstall"}
GYP = '{"targets":[{"target_name":"x","type":"none","actions":[{"action_name":"mark","inputs":[],"outputs":["o"],"action":["node","m.js"]}]}]}'


def make_marker_js(marks):
    return "const fs=require('fs'),e=process.env;fs.appendFileSync(%r,[e.npm_package_name,e.npm_lifecycle_event].join(' ')+'\\n');" % marks


def package(name, version, marker_js, scripts=None, extra=None, files=None, bundled=None, pub_time=None, tarball_override=None):
    manifest = {"name": name, "version": version}
    if scripts:
        manifest["scripts"] = scripts
    if extra:
        manifest.update(extra)
    members = {"package.json": json.dumps(manifest), "m.js": marker_js}
    members.update(files or {})
    for sub in (bundled or []):
        if isinstance(sub, dict):
            sub_name = sub["name"]
            sub_version = sub["version"]
            sub_scripts = sub.get("scripts") or {}
        else:
            sub_name, sub_version, sub_scripts = sub
        sub_man = {"name": sub_name, "version": sub_version}
        if sub_scripts:
            sub_man["scripts"] = sub_scripts
        members["node_modules/%s/package.json" % sub_name] = json.dumps(sub_man)
        members["node_modules/%s/m.js" % sub_name] = marker_js
    return {
        "manifest": manifest,
        "members": members,
        "time": pub_time,
        "tarball_override": tarball_override,
    }


def has_install_script(p):
    scripts = p["manifest"].get("scripts", {})
    return bool(INSTALL & set(scripts)) or "binding.gyp" in p["members"]


def default_fixtures(marker_js):
    S = lambda event: {event: "node m.js"}
    return {
        "dep-install": [package("dep-install", "1.0.0", marker_js, S("install"))],
        "dep-all": [package("dep-all", "1.0.0", marker_js, {e: "node m.js" for e in ("preinstall", "install", "postinstall", "prepare", "prepublish")})],
        "dep-bin": [package("dep-bin", "1.0.0", marker_js, S("postinstall"), {"bin": {"depbin": "cli.js"}}, {"cli.js": "#!/usr/bin/env node\n"})],
        "dep-gyp": [package("dep-gyp", "1.0.0", marker_js, None, None, {"binding.gyp": GYP})],
        "dep-host": [package("dep-host", "1.0.0", marker_js, S("postinstall"), {"dependencies": {"dep-bundled": "1.0.0"}, "bundleDependencies": ["dep-bundled"]}, None,
                             [("dep-bundled", "1.0.0", S("postinstall"))])],
        "dep-chain-a": [package("dep-chain-a", "1.0.0", marker_js, S("postinstall"), {"dependencies": {"dep-chain-b": "1.0.0"}})],
        "dep-chain-b": [package("dep-chain-b", "1.0.0", marker_js, S("postinstall"))],
        "dep-update": [package("dep-update", "1.0.0", marker_js, S("install")), package("dep-update", "1.0.1", marker_js, S("install"))],
        "dep-shell": [package("dep-shell", "1.0.0", marker_js, None, {"dependencies": {"dep-bundled": "1.0.0"}, "bundleDependencies": ["dep-bundled"]}, None,
                              [("dep-bundled", "1.0.0", S("postinstall"))])],
        "dep-both": [package("dep-both", "1.0.0", marker_js, S("postinstall"), None, {"binding.gyp": GYP})],
        "dep-plain": [package("dep-plain", "1.0.0", marker_js)],
        # Depth-4 chain, optional, and peer dependency fixtures (ticket 2123 pin-invariance checks).
        "dep-deep-1": [package("dep-deep-1", "1.0.0", marker_js, None, {"dependencies": {"dep-deep-2": "1.0.0"}})],
        "dep-deep-2": [package("dep-deep-2", "1.0.0", marker_js, None, {"dependencies": {"dep-deep-3": "1.0.0"}})],
        "dep-deep-3": [package("dep-deep-3", "1.0.0", marker_js, None, {"dependencies": {"dep-deep-4": "1.0.0"}})],
        "dep-deep-4": [package("dep-deep-4", "1.0.0", marker_js)],
        "dep-opt": [package("dep-opt", "1.0.0", marker_js)],
        "dep-peer-host": [package("dep-peer-host", "1.0.0", marker_js, None, {"peerDependencies": {"dep-plain": "^1.0.0"}})],
    }


def load_spec_fixtures(spec_path, marker_js):
    specs = json.loads(open(spec_path, "r", encoding="utf-8").read())
    by_name = {}
    for item in specs:
        name = item["name"]
        version = item["version"]
        extra = {}
        for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "bundleDependencies", "bundledDependencies"):
            if k in item:
                extra[k] = item[k]
        p = package(
            name,
            version,
            marker_js,
            scripts=item.get("scripts"),
            extra=extra or None,
            files=item.get("files"),
            bundled=item.get("bundled"),
            pub_time=item.get("time"),
            tarball_override=item.get("tarball_override"),
        )
        by_name.setdefault(name, []).append(p)
    return by_name


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def build_routes(root, port, prefix, fixtures, sub_label):
    prefix = prefix.rstrip("/")
    base = "http://127.0.0.1:%d%s" % (port, prefix)
    pkg_dir = os.path.join(root, "packages" if sub_label == "primary" else "packages-" + sub_label)
    meta_dir = os.path.join(root, "meta" if sub_label == "primary" else "meta-" + sub_label)
    os.makedirs(pkg_dir, exist_ok=True)
    os.makedirs(meta_dir, exist_ok=True)

    routes = {}
    index = {}
    for name, versions in fixtures.items():
        doc = {"name": name, "versions": {}, "dist-tags": {"latest": versions[-1]["manifest"]["version"]}}
        times = {}
        for p in versions:
            ver_str = p["manifest"]["version"]
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                for member, text in sorted(p["members"].items()):
                    data = text.encode()
                    info = tarfile.TarInfo("package/" + member)
                    info.size, info.mode = len(data), 0o755 if member == "cli.js" else 0o644
                    tar.addfile(info, io.BytesIO(data))
            blob = buf.getvalue()
            sri = "sha512-" + base64.b64encode(hashlib.sha512(blob).digest()).decode()
            sha1 = hashlib.sha1(blob).hexdigest()
            safe_fname = "%s-%s.tgz" % (name.replace("/", "__"), ver_str)
            open(os.path.join(pkg_dir, safe_fname), "wb").write(blob)

            if name.startswith("@"):
                unscoped = name.split("/", 1)[1]
                tpath = "%s/%s/-/%s-%s.tgz" % (prefix, name, unscoped, ver_str)
                tarball_url = p["tarball_override"] or ("http://127.0.0.1:%d%s" % (port, tpath))
            else:
                tpath = "%s/packages/%s-%s.tgz" % (prefix, name, ver_str)
                tarball_url = p["tarball_override"] or ("http://127.0.0.1:%d%s" % (port, tpath))

            routes[tpath] = ("application/octet-stream", blob)
            if not name.startswith("@"):
                canon_tpath = "%s/%s/-/%s-%s.tgz" % (prefix, name, name, ver_str)
                routes[canon_tpath] = ("application/octet-stream", blob)

            version = dict(p["manifest"])
            version["dist"] = {"tarball": tarball_url, "integrity": sri, "shasum": sha1}
            if has_install_script(p):
                version["hasInstallScript"] = True
            doc["versions"][ver_str] = version
            if p.get("time"):
                times[ver_str] = p["time"]
                times["modified"] = p["time"]
            index["%s@%s" % (name, ver_str)] = {"tarball": tarball_url, "integrity": sri, "shasum": sha1}
        if times:
            doc["time"] = times
        meta_bytes = json.dumps(doc).encode()
        open(os.path.join(meta_dir, name.replace("/", "__") + ".json"), "w").write(json.dumps(doc))
        for p_variant in {
            "%s/%s" % (prefix, name),
            "%s/%s" % (prefix, name.replace("/", "%2f")),
            "%s/%s" % (prefix, name.replace("/", "%2F")),
        }:
            routes[p_variant] = ("application/json", meta_bytes)
    idx_name = "index.json" if sub_label == "primary" else ("index-" + sub_label + ".json")
    open(os.path.join(root, idx_name), "w").write(json.dumps(index, indent=2, sort_keys=True) + "\n")
    return routes


def make_server(port, routes, server_label, log_path, log_lock, auth_route="", auth_sha256=""):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _record(self, status, body_text=None):
            if not log_path:
                return
            auth = self.headers.get("Authorization") or ""
            scheme = auth.split(" ", 1)[0] if auth else ""
            rec = {
                "server": server_label,
                "port": port,
                "method": self.command,
                "path": self.path,
                "decoded_path": urllib.parse.unquote(self.path.split("?", 1)[0]),
                "host": self.headers.get("Host") or "",
                "auth_present": bool(auth),
                "auth_scheme": scheme,
                "status": status,
            }
            if body_text is not None:
                rec["body"] = body_text
            with log_lock:
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, sort_keys=True) + "\n")

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            decoded = urllib.parse.unquote(path)
            if auth_route and (decoded == auth_route or decoded.startswith(auth_route + "/")):
                auth = self.headers.get("Authorization", "")
                if hashlib.sha256(auth.encode("latin-1")).hexdigest() != auth_sha256:
                    self._record(401)
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", "Bearer")
                    self.end_headers()
                    return
            hit = routes.get(path)
            if hit is None:
                self._record(404)
                self.send_response(404)
                self.end_headers()
                return
            kind, data = hit
            self._record(200)
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            n = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(n) if n > 0 else b""
            if self.headers.get("Content-Encoding") == "gzip" or raw[:2] == b"\x1f\x8b":
                try:
                    raw = gzip.decompress(raw)
                except Exception:
                    pass
            body_text = raw.decode("utf-8", errors="replace")[:4096]
            if path.endswith("/-/npm/v1/security/advisories/bulk") or path.endswith("/-/npm/v1/security/audits/quick"):
                data = b"{}"
                self._record(200, body_text)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self._record(404, body_text)
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            pass

    return http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("dir")
    ap.add_argument("marks")
    ap.add_argument("--prefix", default="")
    ap.add_argument("--log", default="")
    ap.add_argument("--spec", default="")
    ap.add_argument("--auth-route", default="")
    ap.add_argument("--auth-sha256", default="")
    ap.add_argument("--second-port", action="store_true")
    ap.add_argument("--second-prefix", default="")
    ap.add_argument("--second-spec", default="")
    args = ap.parse_args()

    marker_js = make_marker_js(args.marks)
    fixtures = load_spec_fixtures(args.spec, marker_js) if args.spec else default_fixtures(marker_js)
    port1 = free_port()
    routes1 = build_routes(args.dir, port1, args.prefix, fixtures, "primary")
    log_lock = threading.Lock()
    srv1 = make_server(port1, routes1, "primary", args.log, log_lock, args.auth_route, args.auth_sha256)

    srv2 = None
    port2 = None
    if args.second_port:
        fixtures2 = load_spec_fixtures(args.second_spec, marker_js) if args.second_spec else fixtures
        port2 = free_port()
        routes2 = build_routes(args.dir, port2, args.second_prefix or args.prefix, fixtures2, "second")
        srv2 = make_server(port2, routes2, "second", args.log, log_lock)
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t2.start()

    print(port1, flush=True)
    if port2 is not None:
        print(port2, flush=True)
    srv1.serve_forever()


if __name__ == "__main__":
    main()
