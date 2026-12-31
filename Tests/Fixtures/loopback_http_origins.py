"""Serve distinct HTTP and HTTPS bodies on two loopback-only gateways for XrayBridgeTests."""

import json
import os
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def trace(server, event):
    if os.getenv("FLOWMETER_TEST_XRAY_DIAGNOSTICS"):
        print(f"{time.time():.3f} fixture {server.body.decode('ascii')}: {event}", file=sys.stderr, flush=True)


class FixtureServer(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer normally resolves the listener's FQDN. A loopback-only
        # fixture must be ready even if the runner's resolver is unavailable.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def process_request_thread(self, connection, address):
        # A newly accepted peer can delay its first byte or TLS handshake.
        # Let the accept thread keep admitting other fixture connections.
        connection.settimeout(4)
        trace(self, "accepted connection")
        try:
            first = connection.recv(1, socket.MSG_PEEK)
            if first == b"\x16":
                trace(self, "received TLS ClientHello")
                connection = self.context.wrap_socket(connection, server_side=True)
                trace(self, "TLS handshake complete")
            elif first:
                trace(self, "received cleartext request")
        except OSError as error:
            trace(self, f"closing failed HTTP/TLS connection ({type(error).__name__})")
            self.shutdown_request(connection)
            return
        super().process_request_thread(connection, address)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        trace(self.server, "sending HTTP response")
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.server.body)))
        self.end_headers()
        self.wfile.write(self.server.body)

    def log_message(self, *_):
        pass


directory = Path(sys.argv[1])
certificate = directory / "cert.pem"
key = directory / "key.pem"
config = directory / "openssl.cnf"
config.write_text("""[req]
prompt=no
distinguished_name=dn
x509_extensions=ext
[dn]
CN=site.test
[ext]
subjectAltName=DNS:site.test,DNS:control.test,DNS:public-ech-cover.example
extendedKeyUsage=serverAuth
basicConstraints=critical,CA:TRUE
""")
subprocess.run(
    ["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
     "-days", "1", "-config", config, "-keyout", key, "-out", certificate],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5,
)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certificate, key)
servers = []
for body in (b"primary gateway", b"pinned gateway"):
    server = FixtureServer(("127.0.0.1", 0), Handler)
    server.body, server.context = body, context
    servers.append(server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
ready = directory / "ready.tmp"
ready.write_text(json.dumps([server.server_port for server in servers]))
ready.rename(directory / "ports.json")
# The parent closes stdin or terminates the fixture, including on a failed assertion.
sys.stdin.buffer.read()
