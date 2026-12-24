#!/usr/bin/env python3
"""An HTTPS proxy on 127.0.0.1 that answers for every host from one plain server of this machine.

usage: https_front.py <cert.pem> <key.pem> <server-port> <port-file> <log-file>

A package manager under test keeps its real registry (https://registry.npmjs.org/) and gets this proxy with a test
certificate: nothing of the program under test changes, and no request leaves the machine. The host asked is passed on
in Host, and a location `http://<host>/` in a JSON answer becomes `https://<host>/`. Every host but registry.npmjs.org is a
registry below the path /npm/, as a forge has one: the plain server hears its requests without that path. Each request is a line of the log:
`<host> <path>`, with ` auth` after it when it carried an Authorization header.
"""
import http.client
import json
import socketserver
import ssl
import sys

cert, key, upstream, port_file, log_file = sys.argv[1:6]
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert, key)


def headers_of(stream):
    headers = {}
    while True:
        line = stream.readline().decode("latin-1")
        if not line.strip():
            return headers
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()


class Front(socketserver.StreamRequestHandler):
    def handle(self):
        words = self.rfile.readline().decode("latin-1").split()
        headers_of(self.rfile)
        if len(words) < 2 or words[0] != "CONNECT":
            self.wfile.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        host = words[1].rsplit(":", 1)[0]
        self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
        try:
            inner = tls.wrap_socket(self.connection, server_side=True)
            stream = inner.makefile("rb")
            while self.one(host, inner, stream):
                pass
        except OSError:
            return

    def ask(self, host, path, headers):
        passed = {name: value for name, value in headers.items() if name in ("accept", "authorization")}
        server = http.client.HTTPConnection("127.0.0.1", int(upstream))
        server.request("GET", path, headers={"Host": host, **passed})
        answer = server.getresponse()
        return answer.status, answer.getheader("Content-Type", ""), answer.read()

    def one(self, host, inner, stream):
        words = stream.readline().decode("latin-1").split()
        if len(words) < 2:
            return False
        headers = headers_of(stream)
        with open(log_file, "a") as log:
            log.write(host + " " + words[1] + (" auth" if "authorization" in headers else "") + "\n")
        below = "" if host == "registry.npmjs.org" else "/npm"
        if not words[1].startswith(below + "/"):
            inner.sendall(b"HTTP/1.1 404 Answer\r\nContent-Length: 0\r\n\r\n")
            return True
        status, kind, body = self.ask(host, words[1][len(below):], headers)
        if status == 404 and "/-/" not in words[1]:
            # One version by its number or its tag, which the plain server has in the whole document alone.
            name, _, version = words[1][len(below):].rpartition("/")
            status, kind, body = self.ask(host, name, headers) if name else (status, kind, body)
            if status == 200:
                document = json.loads(body)
                one = document["versions"].get(document["dist-tags"].get(version, version))
                status, body = (200, json.dumps(one).encode()) if one else (404, b"{}")
        if "json" in kind:
            body = body.replace(("http://" + host + "/").encode(), ("https://" + host + below + "/").encode())
        head = f"HTTP/1.1 {status} Answer\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n"
        inner.sendall(head.encode() + body)
        return True


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


server = Server(("127.0.0.1", 0), Front)
with open(port_file, "w") as handle:
    handle.write(str(server.server_address[1]))
server.serve_forever()
