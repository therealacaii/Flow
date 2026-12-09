#!/usr/bin/env python3
"""Two isolated CONNECT exits and a headless browser for the service-check acceptance test."""
import argparse
import base64
import html.parser
import json
import pathlib
import os
import plistlib
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

PAGE = b"""<!doctype html><title>Flow service fixture</title><body data-resource="waiting" data-outside="waiting">
<img src="http://img.flow.test/pixel" onload="document.body.dataset.resource='loaded'" onerror="document.body.dataset.resource='failed'">
<script>fetch('http://outside.flow.test/marker').then(r=>r.text()).then(s=>document.body.dataset.outside=s).catch(()=>document.body.dataset.outside='failed')</script></body>"""
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jf5kAAAAASUVORK5CYII=")
HOSTS = {"main.flow.test", "img.flow.test", "outside.flow.test"}
# All names below are answered by loopback exits; neither exit resolves them.
YOUTUBE_ROUTES = {
    "www.youtube.com": "A",
    "i.ytimg.com": "A",
    "rr1---sn-test.googlevideo.com": "A",
    "youtubei.googleapis.com": "A",
    "drive.googleapis.com": "B",
    "googlevideo.com.flow.test": "B",
}


class Exit(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(socketserver.StreamRequestHandler):
    def headers(self):
        for _ in range(80):
            line = self.rfile.readline(4096)
            if line in (b"", b"\r\n"):
                return

    def send(self, code, body, mime):
        self.wfile.write(f"HTTP/1.1 {code}\r\nContent-Type: {mime}\r\nContent-Length: {len(body)}\r\n"
                         "Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n".encode() + body)

    def handle(self):
        self.connection.settimeout(4)
        try:
            words = self.rfile.readline(2048).split()
            if len(words) != 3 or words[0] != b"CONNECT":
                return
            host = words[1].decode("ascii").lower().split(":")[0]
            self.headers()
            youtube_fixture = getattr(self.server, "youtube", False) and host in YOUTUBE_ROUTES
            if host not in HOSTS and not youtube_fixture:
                self.send("403 Forbidden", b"", "text/plain")
                return
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            words = self.rfile.readline(2048).split()
            if len(words) != 3:
                return
            self.headers()
            label = self.server.exit_name
            if youtube_fixture:
                self.send("200 OK", label.encode(), "text/plain")
            elif host == "main.flow.test" and words[1] == b"/" and label == "A":
                self.send("200 OK", PAGE, "text/html")
            elif host == "img.flow.test" and label == "A":
                self.send("200 OK", PNG, "image/png")
            elif host == "outside.flow.test":
                self.send("200 OK", label.encode(), "text/plain")
            else:
                self.send("503 Unavailable", b"", "text/plain")
        except (BrokenPipeError, OSError, UnicodeError):
            return


def serve():
    a = Exit(("127.0.0.1", 0), Handler)
    b = Exit(("127.0.0.1", 0), Handler)
    try:
        for server, label in ((a, "A"), (b, "B")):
            server.exit_name = label
            threading.Thread(target=server.serve_forever, daemon=True).start()
        print(json.dumps({"FLOW_QA_EXIT_A": a.server_address[1], "FLOW_QA_EXIT_B": b.server_address[1]}), flush=True)
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        a.server_close()
        b.server_close()


class Result(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.values = {}

    def handle_starttag(self, tag, attrs):
        if tag == "body":
            self.values.update({k: v for k, v in attrs if k in ("data-resource", "data-outside")})


def browser(port):
    chrome = pathlib.Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    with tempfile.TemporaryDirectory(prefix="flow-service-browser-") as directory:
        args = [str(chrome), "--headless", "--no-first-run", "--disable-background-networking", "--disable-component-update",
                "--disable-default-apps", "--disable-sync", "--disable-extensions", "--disable-quic",
                "--disable-features=DnsOverHttps", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
                f"--user-data-dir={directory}", f"--proxy-server=socks5://127.0.0.1:{port}",
                "--virtual-time-budget=3000", "--dump-dom", "http://main.flow.test/"]
        output = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=True)
        result = Result()
        result.feed(output.stdout.decode(errors="replace"))
        if result.values.get("data-outside") not in {"A", "B"} or result.values.get("data-resource") not in {"failed", "loaded"}:
            raise SystemExit("The fixture page did not finish")
        print(json.dumps(result.values))
        return result.values


def apps(core):
    """Verify one exact host in two actual processes without installing OS routes."""
    with Exit(("127.0.0.1", 0), Handler) as a, Exit(("127.0.0.1", 0), Handler) as b:
        for server, label in ((a, "A"), (b, "B")):
            server.exit_name = label
            threading.Thread(target=server.serve_forever, daemon=True).start()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        rules = [
            {"domain": ["main.flow.test"], "outbound": "exit-A"},
            {"type": "logical", "mode": "and", "rules": [
                {"domain": ["img.flow.test"]}, {"process_path_regex": [r"^/Applications/Google Chrome\.app/"]}
            ], "outbound": "exit-A"}
        ]
        config = {
            "log": {"disabled": True},
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [{"type": "http", "server": "127.0.0.1", "server_port": server.server_address[1],
                           "tag": "exit-" + server.exit_name} for server in (a, b)],
            "route": {"find_process": True, "rules": rules, "final": "exit-B"}
        }
        with subprocess.Popen([core, "run", "-c", "stdin"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as engine:
            try:
                engine.stdin.write(json.dumps(config).encode())
                engine.stdin.close()
                for _ in range(50):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.1)
                result = browser(port)
                status = subprocess.run(["/usr/bin/curl", "--silent", "--noproxy", "", "--max-time", "5", "--proxy",
                                         f"socks5h://127.0.0.1:{port}", "--output", "/dev/null", "--write-out", "%{http_code}",
                                         "http://img.flow.test/pixel"], capture_output=True, check=True).stdout
                if result != {"data-resource": "loaded", "data-outside": "B"} or status != b"503":
                    raise SystemExit("The exact host and application check failed")
                print("Chrome loaded the image through A. curl received HTTP 503 through B.")
            finally:
                engine.terminate()


def youtube_routes(port):
    for domain, expected in YOUTUBE_ROUTES.items():
        response = subprocess.run(
            ["/usr/bin/curl", "--disable", "--silent", "--show-error", "--fail", "--max-time", "8",
             "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}", f"http://{domain}/route"],
            check=True, capture_output=True,
        )
        actual = response.stdout.decode("ascii")
        if actual != expected:
            raise SystemExit(f"{domain}: expected {expected}, received {actual!r}")
        print(f"{domain} -> {actual}", flush=True)


def ui(core, host, youtube=False):
    """Run after swift build --product FlowMeter. Pass the patched release core and FlowVPNHost."""
    root = pathlib.Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="flow-service-ui-", dir=pathlib.Path.home() / "Library/Caches") as directory:
        bundle = pathlib.Path(directory) / "FlowServiceCheckQA.app" / "Contents"
        for folder in ("MacOS", "Helpers", "Resources"):
            (bundle / folder).mkdir(parents=True, exist_ok=True)
        executable = bundle / "MacOS/FlowServiceCheckQA"
        shutil.copy2(root / ".build/debug/FlowMeter", executable)
        shutil.copy2(core, bundle / "Helpers/sing-box")
        shutil.copy2(host, bundle / "Helpers/FlowVPNHost")
        shutil.copytree(root / ".build/debug/FlowMeter_FlowMeter.bundle", bundle / "Resources/FlowMeter_FlowMeter.bundle")
        info = {"CFBundleIdentifier": "io.github.therealacaii.Flow.ServiceCheckQA", "CFBundleName": "FlowServiceCheckQA",
                "CFBundleExecutable": executable.name, "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": "1.0", "CFBundleVersion": "1", "LSMinimumSystemVersion": "26.0"}
        (bundle / "Info.plist").write_bytes(plistlib.dumps(info))
        subprocess.run(["codesign", "--force", "--deep", "--sign", "-", str(bundle.parent)], check=True)
        env = os.environ.copy()
        servers = []
        try:
            for label in ("A", "B"):
                server = Exit(("127.0.0.1", 0), Handler)
                servers.append(server)
                server.exit_name = label
                server.youtube = youtube
                threading.Thread(target=server.serve_forever, daemon=True).start()
                env["FLOW_QA_EXIT_" + label] = str(server.server_address[1])
            # LaunchServices attaches the separate QA process to the user's GUI session.
            # Only the chosen disposable proxy port is written to this pipe.
            pipe = pathlib.Path(directory) / "ready"
            os.mkfifo(pipe)
            command = ["open", "-n", "-W", "-a", str(bundle.parent), "--stdout", str(pipe)]
            for key in ("FLOW_QA_WORKSPACE", "FLOW_QA_LANGUAGE"):
                if key in env:
                    command += ["--env", key + "=" + env[key]]
            for label in ("A", "B"):
                command += ["--env", "FLOW_QA_EXIT_" + label + "=" + env["FLOW_QA_EXIT_" + label]]
            command += ["--args", "--flow-service-check-fixture"]
            if youtube:
                command.append("--youtube")
            with subprocess.Popen(command) as process:
                with pipe.open() as status:
                    line = status.readline().strip()
                    if not line.startswith("FLOW_QA_PROXY="):
                        raise SystemExit("The fixture could not initialise")
                    print(line, flush=True)
                process.wait()
        finally:
            for server in servers:
                server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["serve", "ui", "browser", "apps", "youtube-routes"])
    parser.add_argument("port", type=int, nargs="?")
    parser.add_argument("--core", type=pathlib.Path, help="Patched sing-box executable from a Flow build")
    parser.add_argument("--host", type=pathlib.Path, help="FlowVPNHost from a Flow build")
    parser.add_argument("--youtube", action="store_true", help="Use a YouTube rule and loopback answers in the test window")
    args = parser.parse_args()
    if args.command == "serve":
        serve()
    elif args.command == "apps" and args.core:
        apps(args.core)
    elif args.command == "ui" and args.core and args.host:
        ui(args.core, args.host, args.youtube)
    elif args.command == "youtube-routes" and args.port and 1023 < args.port < 65536:
        youtube_routes(args.port)
    elif args.command == "browser" and args.port and 1023 < args.port < 65536:
        browser(args.port)
    else:
        parser.error("Use ui --core PATH --host PATH or browser PORT")
