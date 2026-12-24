#!/usr/bin/env python3
"""Static loopback npm fixture registry for live suites (tickets 1638, 1653).

usage:
  fixture_registry.py <dir> <marker-file>
      [--prefix <path-prefix>] [--log <requests.jsonl>]
      [--spec <packages.json>] [--auth-route <decoded path>] [--auth-sha256 <hex>]
      [--second-port] [--second-prefix <path-prefix>] [--second-spec <packages.json>]
      [--moved <regex>] [--tls-host <host> --tls-cert <pem> --tls-key <pem>]
  fixture_registry.py --format-log <requests.jsonl> [--since <epoch-seconds>]

Without optional flags, serves the 11 no-script fixtures on 127.0.0.1:<port>
(bound once to port 0) and prints <port> on stdout (line 1). With
--second-port, also binds a second loopback server once to port 0 on
127.0.0.1:<port2> and prints <port2> on stdout (line 2). --moved: the first
server redirects each decoded path the regex matches to the second server,
which serves it under the same path. --tls-host: also binds an HTTP proxy
(port in <dir>/tls-proxy-port) that answers CONNECT <host>:443 itself with the
fixtures under the given certificate, so that a client reaches them under the
real registry's name; any other destination is refused. Supports scoped routes
(@scope%2fname, @scope%2Fname, @scope/name) and logs every request (timestamp,
method, path, host, port, peer, server label, client-identifying headers,
auth_present/scheme — never raw credential strings). Nothing leaves 127.0.0.1;
nothing is executed.
"""
import argparse, base64, gzip, hashlib, http.server, io, json, os, re, ssl, sys, tarfile, threading, time, unicodedata, urllib.parse

INSTALL = {"preinstall", "install", "postinstall"}
GYP = '{"targets":[{"target_name":"x","type":"none","actions":[{"action_name":"mark","inputs":[],"outputs":["o"],"action":["node","m.js"]}]}]}'
CLIENT_HEADERS = (
    "user-agent",
    "npm-session",
    "npm-command",
    "npm-scope",
    "npm-auth-type",
    "pacote-req-type",
    "pacote-pkg-id",
    "accept",
)
KNOWN_AUTH_SCHEMES = frozenset((
    "bearer",
    "basic",
    "digest",
    "token",
    "negotiate",
    "ntlm",
    "aws4-hmac-sha256",
))
USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


def strip_userinfo(value):
    return USERINFO_RE.sub(r"\1<redacted>@", value)


def strip_host_userinfo(value):
    if "@" in value:
        return "<redacted>@" + value.rsplit("@", 1)[1]
    return value


def escape_visible(value):
    out = []
    for ch in str(value):
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F:
            out.append("\\x%02x" % code)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            out.append("\\u%04x" % code if code <= 0xFFFF else "\\U%08x" % code)
        else:
            out.append(ch)
    return "".join(out)


def bound_text(value, limit):
    escaped = escape_visible(value)
    if len(escaped) <= limit:
        return escaped
    return escaped[: max(0, limit - 3)] + "..."


def format_request_log(log_path, since_epoch=None, max_entries=20, max_bytes=3072):
    if not log_path or not os.path.exists(log_path):
        return "empty"
    lines = []
    total = 0
    truncated_scan = False
    read_bytes = 0
    max_scan_bytes = 1 << 20
    with open(log_path, "rb") as fh:
        for raw in fh:
            read_bytes += len(raw)
            stripped = raw.strip()
            if not stripped:
                if read_bytes >= max_scan_bytes:
                    truncated_scan = True
                    break
                continue
            total += 1
            if len(lines) < max_entries:
                try:
                    rec = json.loads(stripped.decode("utf-8", errors="replace"))
                    if not isinstance(rec, dict):
                        raise ValueError("not an object")
                except Exception:
                    lines.append("#%d [unparseable log line, %d bytes]" % (total, len(stripped)))
                else:
                    ts = rec.get("ts")
                    if since_epoch is not None and isinstance(ts, (int, float)):
                        dt = "%+.3fs" % (ts - since_epoch)
                    else:
                        dt = "t=?"
                    server = bound_text(rec.get("server", "?"), 32)
                    port = bound_text(rec.get("port", "?"), 16)
                    method = bound_text(rec.get("method", "?"), 16)
                    path = bound_text(strip_userinfo(str(rec.get("path", ""))), 200)
                    status = bound_text(rec.get("status", "?"), 16)
                    auth = "present" if rec.get("auth_present") else "absent"
                    parts = [
                        "#%d [%s:%s %s] %s %s -> %s auth=%s" % (total, server, port, dt, method, path, status, auth)
                    ]
                    peer = rec.get("peer")
                    if peer:
                        parts.append("peer=%s" % bound_text(peer, 64))
                    host = rec.get("host")
                    if host:
                        parts.append("host=%s" % bound_text(strip_host_userinfo(str(host)), 80))
                    hdrs = rec.get("headers")
                    if isinstance(hdrs, dict):
                        for hname in CLIENT_HEADERS:
                            hval = hdrs.get(hname)
                            if hval:
                                parts.append("%s=%s" % (hname, bound_text(strip_userinfo(str(hval)), 160)))
                    lines.append(" ".join(parts))
            if read_bytes >= max_scan_bytes:
                truncated_scan = True
                break
    if total == 0:
        return "empty"
    if total > len(lines) or truncated_scan:
        suffix = "+" if truncated_scan else ""
        lines.append("... (+%d%s more request(s); %d%s total)" % (total - len(lines), suffix, total, suffix))
    out = "\n  ".join(lines)
    if len(out) > max_bytes:
        note = " ... [truncated; %d%s total request(s)]" % (total, "+" if truncated_scan else "")
        out = out[: max(0, max_bytes - len(note))] + note
    return out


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


class LoopbackHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


def build_routes(root, origin, prefix, fixtures, sub_label):
    """The routes of one server, and its packuments and index on disk. An https origin publishes each tarball where the public registry does, <name>/-/<name>-<version>.tgz."""
    prefix = prefix.rstrip("/")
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
                tarball_url = p["tarball_override"] or origin + tpath
            else:
                tpath = ("%s/%s/-/%s-%s.tgz" % (prefix, name, name, ver_str)) if origin.startswith("https:") else ("%s/packages/%s-%s.tgz" % (prefix, name, ver_str))
                tarball_url = p["tarball_override"] or origin + tpath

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


def make_server(server_label, log_path, log_lock, auth_route="", auth_sha256="", moved=None):
    routes = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def _record(self, status, body_text=None):
            if not log_path:
                return
            auth = self.headers.get("Authorization") or ""
            scheme = ""
            if " " in auth:
                cand = auth.split(" ", 1)[0]
                if cand.lower() in KNOWN_AUTH_SCHEMES:
                    scheme = cand
            client_headers = {}
            for hname in CLIENT_HEADERS:
                hval = self.headers.get(hname)
                if hval:
                    client_headers[hname] = strip_userinfo(hval)[:256]
            peer_host, peer_port = self.client_address[:2]
            raw_path = strip_userinfo(self.path)
            rec = {
                "ts": round(time.time(), 6),
                "server": server_label,
                "port": self.server.server_address[1],
                "peer": "%s:%s" % (peer_host, peer_port),
                "method": self.command,
                "path": raw_path,
                "decoded_path": urllib.parse.unquote(raw_path.split("?", 1)[0]),
                "host": strip_host_userinfo(self.headers.get("Host") or ""),
                "auth_present": bool(auth),
                "auth_scheme": scheme,
                "headers": client_headers,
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
            if moved and moved["port"] and moved["paths"].search(decoded):
                self._record(302)
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:%d%s" % (moved["port"], path))
                self.send_header("Content-Length", "0")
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
            try:
                n = max(0, min(int(self.headers.get("Content-Length") or "0"), 1 << 20))
            except ValueError:
                n = 0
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

        def _unsupported(self):
            self._record(501)
            self.send_response(501)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_HEAD = _unsupported
        do_OPTIONS = _unsupported
        do_PUT = _unsupported
        do_DELETE = _unsupported
        do_PATCH = _unsupported

        def log_message(self, *args):
            pass

    srv = LoopbackHTTPServer(("127.0.0.1", 0), Handler)
    return srv, routes


def make_tls_proxy(host, cert, key, log_path, log_lock):
    """An HTTP proxy that answers CONNECT <host>:443 itself, with the fixture routes behind the suite's own certificate, and refuses any other destination."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    srv, routes = make_server("tls", log_path, log_lock)
    plain = srv.RequestHandlerClass

    class Connect(http.server.BaseHTTPRequestHandler):
        def do_CONNECT(self):
            if self.path != host + ":443":
                self.send_error(403)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.flush()
            try:
                with context.wrap_socket(self.connection, server_side=True) as tunnel:
                    plain(tunnel, self.client_address, self.server)
            except OSError:
                pass  # the client closed the tunnel

        def log_message(self, *args):
            pass

    srv.RequestHandlerClass = Connect
    return srv, routes


def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("dir", nargs="?")
    ap.add_argument("marks", nargs="?")
    ap.add_argument("--prefix", default="")
    ap.add_argument("--log", default="")
    ap.add_argument("--spec", default="")
    ap.add_argument("--auth-route", default="")
    ap.add_argument("--auth-sha256", default="")
    ap.add_argument("--second-port", action="store_true")
    ap.add_argument("--second-prefix", default="")
    ap.add_argument("--second-spec", default="")
    ap.add_argument("--moved", default="")
    ap.add_argument("--tls-host", default="")
    ap.add_argument("--tls-cert", default="")
    ap.add_argument("--tls-key", default="")
    ap.add_argument("--format-log", default="")
    ap.add_argument("--since", default="")
    args = ap.parse_args()

    if args.format_log:
        since_epoch = None
        if args.since:
            try:
                since_epoch = float(args.since.replace(",", "."))
            except ValueError:
                since_epoch = None
        sys.stdout.write(format_request_log(args.format_log, since_epoch=since_epoch))
        sys.stdout.flush()
        return

    if not args.dir or not args.marks:
        sys.stderr.write("fixture_registry.py: dir and marks are required\n")
        sys.exit(2)

    marker_js = make_marker_js(args.marks)
    fixtures = load_spec_fixtures(args.spec, marker_js) if args.spec else default_fixtures(marker_js)
    log_lock = threading.Lock()
    moved = {"paths": re.compile(args.moved), "port": None} if args.moved else None
    srv1, routes1 = make_server("primary", args.log, log_lock, args.auth_route, args.auth_sha256, moved)
    port1 = srv1.server_address[1]
    routes1.update(build_routes(args.dir, "http://127.0.0.1:%d" % port1, args.prefix, fixtures, "primary"))

    srv2 = None
    port2 = None
    if args.second_port:
        fixtures2 = load_spec_fixtures(args.second_spec, marker_js) if args.second_spec else fixtures
        srv2, routes2 = make_server("second", args.log, log_lock)
        port2 = srv2.server_address[1]
        routes2.update(build_routes(args.dir, "http://127.0.0.1:%d" % port2, args.second_prefix or args.prefix, fixtures2, "second"))
        if moved:
            routes2.update({p: hit for p, hit in routes1.items() if moved["paths"].search(urllib.parse.unquote(p))})
            moved["port"] = port2
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t2.start()

    if args.tls_host:
        srv3, routes3 = make_tls_proxy(args.tls_host, args.tls_cert, args.tls_key, args.log, log_lock)
        routes3.update(build_routes(args.dir, "https://" + args.tls_host, "", fixtures, "tls"))
        open(os.path.join(args.dir, "tls-proxy-port"), "w").write("%d\n" % srv3.server_address[1])
        threading.Thread(target=srv3.serve_forever, daemon=True).start()

    ports_out = "%d\n" % port1 if port2 is None else "%d\n%d\n" % (port1, port2)
    sys.stdout.write(ports_out)
    sys.stdout.flush()
    srv1.serve_forever()


if __name__ == "__main__":
    main()
