#!/usr/bin/env python3
"""HTTPS import, response size and replacement on a disposable loopback origin."""
import http.server
import os
from pathlib import Path
import ssl
import tempfile
import threading

import proxy


LITERAL_QUERIES = ("?id=[1-2]", "?id={a,b}")


class Fixture(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.seen.append(self.path)
        path, _, query = self.path.partition("?")
        body = b"socks5://qa:synthetic-field@127.0.0.1:41234#One"
        size = len(body)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/unexpected")
        elif self.path == "/oversized":
            self.send_response(200)
            size = 3 << 20
            body = b""
        elif path in ("/ok", "/invalid") and query in ("id=1", "id=a"):
            # With globbing, the first status code becomes part of the profile label.
            self.send_response(200)
        elif path in ("/ok", "/invalid") and query in ("id=2", "id=b"):
            self.send_response(200)
            body = b""
            size = 0
        elif path == "/invalid":
            self.send_response(200)
            body = b'{"inbounds":[{"type":"direct"}]}'
            size = len(body)
        elif path == "/ok":
            self.send_response(200)
        else:
            self.send_response(503)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(body)


def main(folder):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder), XDG_STATE_HOME=str(folder / "state"))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain("/run/flow-protocol-qa/server.crt", "/run/flow-protocol-qa/server.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"https://127.0.0.1:{server.server_port}"
        proc = proxy.startup(folder)
        try:
            current = proxy.control("subscribe", text=base + "/ok")
            assert current["profiles"][0]["kind"] == "socks"
            assert not current["remembered"] and "synthetic-field" not in repr(current)
            for path in ("/redirect", "/oversized", "/unavailable", "/invalid"):
                expected = "invalid_profile" if path == "/invalid" else "subscription_failed"
                proxy.control("subscribe", text=base + path, error=expected)
                state = proxy.control("status")
                assert state["revision"] == current["revision"] and state["profiles"] == current["profiles"]
            proxy.control("subscribe", text=base.replace("https:", "http:") + "/plain", error="invalid_subscription")
            assert Fixture.seen == ["/ok", "/redirect", "/oversized", "/unavailable", "/invalid"]
            for query in LITERAL_QUERIES:
                before = len(Fixture.seen)
                current = proxy.control("subscribe", text=base + "/ok" + query)
                assert Fixture.seen[before:] == ["/ok" + query], Fixture.seen[before:]
                assert [p["name"] for p in current["profiles"]] == ["One"]

                before = len(Fixture.seen)
                proxy.control("subscribe", text=base + "/invalid" + query, error="invalid_profile")
                assert Fixture.seen[before:] == ["/invalid" + query], Fixture.seen[before:]
                state = proxy.control("status")
                for key in ("revision", "profiles", "selected"):
                    assert state[key] == current[key], key
        finally:
            proxy.shutdown(proc)
            server.shutdown()
        for path in (folder / "state/flow").iterdir():
            contents = path.read_bytes()
            assert b"synthetic-field" not in contents and base.encode() not in contents
        print("PASS: verified HTTPS import, no redirects, oversized and invalid bodies preserve profiles")


if __name__ == "__main__":
    assert Path("/.dockerenv").is_file() and os.geteuid() == 10001
    assert os.listdir("/sys/class/net") == ["lo"]
    with tempfile.TemporaryDirectory() as home:
        main(Path(home))
