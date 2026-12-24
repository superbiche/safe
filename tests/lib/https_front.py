#!/usr/bin/env python3
"""An HTTPS proxy on 127.0.0.1 that answers for every host from one plain server of this machine.

usage: https_front.py <cert.pem> <key.pem> <server-port> <port-file> <log-file>

A package manager under test keeps its real registry (https://registry.npmjs.org/) and gets this proxy with a test
certificate: nothing of the program under test changes, and no request leaves the machine. The host asked is passed on
in Host, and a location `http://<host>/` in a JSON answer becomes `https://<host>/`. Each request is a line of the log:
`<host> <path>`, with ` auth` after it when it carried an Authorization header.
"""
import http.client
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

    def one(self, host, inner, stream):
        words = stream.readline().decode("latin-1").split()
        if len(words) < 2:
            return False
        headers = headers_of(stream)
        with open(log_file, "a") as log:
            log.write(host + " " + words[1] + (" auth" if "authorization" in headers else "") + "\n")
        passed = {name: value for name, value in headers.items() if name in ("accept", "authorization")}
        server = http.client.HTTPConnection("127.0.0.1", int(upstream))
        server.request("GET", words[1], headers={"Host": host, **passed})
        answer = server.getresponse()
        body, kind = answer.read(), answer.getheader("Content-Type", "")
        if "json" in kind:
            body = body.replace(("http://" + host + "/").encode(), ("https://" + host + "/").encode())
        head = f"HTTP/1.1 {answer.status} Answer\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n"
        inner.sendall(head.encode() + body)
        return True


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


server = Server(("127.0.0.1", 0), Front)
with open(port_file, "w") as handle:
    handle.write(str(server.server_address[1]))
server.serve_forever()
