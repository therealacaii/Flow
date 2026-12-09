"""Check the exact shipping VLC executable and the IP profile against loopback fixtures.

Usage: python3 Scripts/check-vlc-offline.py /path/to/VLC.app
Creates only isolated, temporary test data. No user windows, accounts or media are used.
"""
import contextlib
import errno
import http.server
import io
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import wave

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ["/usr/bin/sandbox-exec", "-f", str(ROOT / "Packaging/offline.sb")]


class HTTPFixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "audio/wav")
        self.send_header("Content-Length", str(len(self.server.media)))
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.wfile.write(self.server.media)

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def http_fixture(family, address, media):
    class Server(http.server.ThreadingHTTPServer):
        address_family = family

    with Server((address, 0), HTTPFixture) as server:
        server.requests = []
        server.media = media
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def spawn(vlc, folder, extra, restricted):
    args = (PROFILE if restricted else []) + [
        vlc, "--ignore-config", "--no-media-library", "--no-metadata-network-access",
        "--aout=adummy", "--vout=vdummy", *extra,
    ]
    env = dict(os.environ, CFFIXED_USER_HOME=str(folder), XDG_CONFIG_HOME=str(folder),
               XDG_CACHE_HOME=str(folder), NO_PROXY="*", no_proxy="*")
    return subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, start_new_session=True)


def stop(proc):
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


def finish(proc):
    try:
        _, log = proc.communicate(timeout=18)
    finally:
        stop(proc)
    assert proc.returncode == 0, f"VLC exit {proc.returncode}, diagnostic: {log[-360:]!r}"
    return log


def verify_listener(vlc, folder, family, address, restricted):
    with socket.socket(family) as reserve:
        reserve.bind((address, 0))
        port = reserve.getsockname()[1]
    proc = spawn(vlc, folder, ["--intf=http", "--http-host", address, "--http-port", str(port),
                               "--http-password", "local-test", "-vv"], restricted)
    try:
        # Drain diagnostic output continuously; full stderr pipes otherwise stall VLC plugin loading.
        output = []
        drain = threading.Thread(target=lambda: output.append(proc.stderr.read()), daemon=True)
        drain.start()
        listening = False
        deadline = time.monotonic() + (5 if restricted else 12)
        while time.monotonic() < deadline and proc.poll() is None:
            with socket.socket(family) as client:
                client.settimeout(0.15)
                if client.connect_ex((address, port)) == 0:
                    listening = True
                    break
            time.sleep(0.05)
    finally:
        stop(proc)
        drain.join()
    assert listening != restricted, f"{address} listener, restricted={restricted}"
    if restricted:
        assert b"Permission denied" in output[0] or b"Operation not permitted" in output[0], (
            f"{address} listener failure reason unconfirmed", output[0][-520:])


def verify_udp_stream(vlc, folder, family, address, media, restricted):
    authority = f"[{address}]" if family == socket.AF_INET6 else address
    with socket.socket(family, socket.SOCK_DGRAM) as receiver:
        receiver.bind((address, 0))
        receiver.settimeout(0.35)
        output = "#std{access=udp,mux=raw,dst=%s:%s}" % (authority, receiver.getsockname()[1])
        log = finish(spawn(vlc, folder, ["--intf=dummy", "--play-and-exit", "-vv", "--sout", output, str(media)],
                           restricted))
        packet = None
        with contextlib.suppress(socket.timeout):
            packet = receiver.recv(65535)
        if restricted:
            assert packet is None and (b"Operation not permitted" in log or b"Permission denied" in log)
        else:
            assert packet and b'using sout access module "udp"' in log


# Start a *child* of the launcher process, then have the child attempt a connection
# to an actual HTTP proxy fixture and send a datagram. The reserved origin is only
# an HTTP request target: the fixture responds locally and never forwards requests.
CHILD_PROBE = """
import http.client, json, socket, sys
family, address, http_port, udp_port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
result = {}
try:
    proxy = http.client.HTTPConnection(address, http_port, timeout=1)
    proxy.request("GET", "http://origin.invalid/local-test")
    result["proxy"] = 0 if proxy.getresponse().status == 200 else -1
    proxy.close()
except OSError as error:
    result["proxy"] = error.errno
try:
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.sendto(b"offline-child", (address, udp_port))
    result["udp"] = 0
except OSError as error:
    result["udp"] = error.errno
print(json.dumps(result))
"""


def verify_inheritance(family, address, server, restricted):
    with socket.socket(family, socket.SOCK_DGRAM) as sink:
        sink.bind((address, 0))
        sink.settimeout(0.3)
        args = [sys.executable, "-I", "-c", CHILD_PROBE, str(int(family)), address,
                str(server.server_port), str(sink.getsockname()[1])]
        wrapper = [sys.executable, "-I", "-c",
                   "import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:]).returncode)", *args]
        start_count = len(server.requests)
        result = subprocess.run((PROFILE if restricted else []) + wrapper, capture_output=True,
                                check=True, timeout=12, text=True)
        errors = json.loads(result.stdout)
        datagram = None
        with contextlib.suppress(socket.timeout):
            datagram = sink.recv(1024)
        requests = server.requests[start_count:]
        if restricted:
            assert all(code in (errno.EACCES, errno.EPERM) for code in errors.values()), errors
            assert not requests and datagram is None
        else:
            assert errors == {"proxy": 0, "udp": 0}, errors
            assert requests == ["http://origin.invalid/local-test"] and datagram == b"offline-child"


def main():
    if not __debug__:
        sys.exit("Run this qualification without Python -O.")
    bundle = Path(sys.argv[1]).resolve()
    signature = 'anchor apple generic and identifier "org.videolan.vlc" and certificate leaf[subject.OU] = "75GAHG3SZQ"'
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R", "=" + signature, str(bundle)], check=True)
    vlc = str(bundle / "Contents/MacOS/VLC")
    scratch = ROOT / ".build/vlc-check"
    scratch.mkdir(parents=True, exist_ok=True)
    data = io.BytesIO()
    with wave.open(data, "wb") as track:
        track.setparams((1, 2, 44100, 44100, "NONE", "NONE"))
        track.writeframes(bytes(88200))
    with tempfile.TemporaryDirectory(prefix="offline-test-", dir=scratch) as temporary:
        folder = Path(temporary)
        media = folder / "test.wav"
        media.write_bytes(data.getvalue())
        stream_media = folder / "udp-test.wav"
        with wave.open(str(stream_media), "wb") as stream:
            stream.setparams((1, 2, 44100, 44100 * 4, "NONE", "NONE"))
            stream.writeframes(bytes(88200 * 4))
        playback = ["--intf=dummy", "--play-and-exit", "-vv"]
        for restricted in (False, True):
            log = finish(spawn(vlc, folder, [*playback, str(media)], restricted))
            assert b'using audio decoder module "araw"' in log and b"end of playlist" in log
        print("VLC local WAV decoding OK, unrestricted and restricted", flush=True)

        for family, address in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
            authority = f"[{address}]" if family == socket.AF_INET6 else address
            with http_fixture(family, address, data.getvalue()) as server:
                for restricted in (False, True):
                    start_count = len(server.requests)
                    log = finish(spawn(vlc, folder, [*playback, f"http://{authority}:{server.server_port}/test.wav"],
                                       restricted))
                    observed = server.requests[start_count:]
                    if restricted:
                        assert not observed and (b"Operation not permitted" in log or b"Permission denied" in log), (
                            f"{address} outgoing failure reason unconfirmed", log[-520:])
                    else:
                        assert "/test.wav" in observed and b'using audio decoder module "araw"' in log
                    verify_inheritance(family, address, server, restricted)
                    verify_listener(vlc, folder, family, address, restricted)
                    verify_udp_stream(vlc, folder, family, address, stream_media, restricted)
            print(f"{address}: VLC TCP client/listener and UDP output, child UDP + HTTP proxy controls passed", flush=True)


if __name__ == "__main__":
    main()
