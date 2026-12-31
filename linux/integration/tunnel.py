#!/usr/bin/env python3
"""Root driver for a disposable, offline Linux container. No host files."""
import errno
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def command(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, timeout=16, **kwargs).stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_until(check, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.08)
    raise TimeoutError("test precondition not met")


def engine_pid(daemon):
    pids = set()
    for path in Path(f"/proc/{daemon.pid}/task").glob("*/children"):
        try:
            pids.update(path.read_text().split())
        except FileNotFoundError:
            pass
    require(len(pids) == 1, "expected a single supervised engine")
    pid = int(pids.pop())
    kind = Path(f"/proc/{pid}/comm").read_text().strip()
    require(kind in ("sing-box", "qemu-x86_64", "qemu-flow-x86_6"), "unexpected engine child")
    return pid


def restart(daemon, response, host):
    import proxy

    before = engine_pid(daemon)
    os.kill(before, signal.SIGKILL)
    state = proxy.until("blocked")
    require(state["error"] == "engine_retry" and state["generation"] == 0,
            "previous diagnostic still confirmed")
    require("flowtun0" in command("ip", "-4", "route", "get", "198.51.100.42"), "guard route lost")
    new = proxy.until("unverified", timeout=15)
    require(new["session"] == response["session"] and new["generation"] != response["generation"]
            and new["generation"] and new["error"] == "verify_exit", "wrong restart generation")
    require(engine_pid(daemon) != before, "engine PID did not change")
    checked = proxy.control("diagnose", host)
    require(checked["phase"] == "tunnel" and checked["diagnostic"]["http"] == 503, "new diagnostic failed")
    return checked


def recheck(previous, host):
    import proxy

    observed = None

    def needs_check():
        nonlocal observed
        s = proxy.control("status")
        observed = dict(phase=s["phase"], error=s["error"], unchecked=s["last_check"] is None,
                        new_generation=s["generation"] not in (0, previous["generation"]),
                        same_session=s["session"] == previous["session"])
        return (s["phase"] == "unverified" and s["error"] == "verify_exit"
                and s["generation"] not in (0, previous["generation"]) and s["last_check"] is None
                and s["session"] == previous["session"])
    try:
        wait_until(needs_check, 12)
    except TimeoutError as exc:
        raise TimeoutError(f"waiting for unverified tunnel: {observed}") from exc
    current = proxy.control("diagnose", host)
    require(current["phase"] == "tunnel" and current["diagnostic"]["http"] == 503,
            "connectivity was not reconfirmed")
    return current


def verify_policy():
    import proxy

    profile = proxy.control("status")
    rev = profile["revision"]
    proxy.control("limit", 0, 0, "--upload", 8192)
    proxy.control("connect", "tunnel", "--confirm", error="proxy_limit_not_supported_in_tunnel")
    proxy.control("limit", 0, 0)
    proxy.control("group-limit", "work", 0, 256, "--period", "month")
    proxy.control("connect", "tunnel", "--confirm", error="proxy_limit_not_supported_in_tunnel")
    proxy.control("group-limit", "work", 0, 0)
    for conditions in ({"action": "direct"}, {"app": "/usr/bin/flowctl", "action": "block"},
                       {"action": "proxy", "server": profile["profiles"][0]["id"]}):
        rule = {"domain": "example.com", **conditions}
        plan = proxy.control("plan", text=json.dumps({"query": {"domain": "example.com"},
                                                     "policy": {"rules": [rule]}}))
        require(plan["preview"]["tunnel_error"] == "tunnel_unsupported_rule",
                "draft compatibility must be calculated before saving the rules")
        require(plan["revision"] == rev, "preview changed the settings")
        rev = proxy.control("apply", rev, text=json.dumps({"rules": [rule]}))["revision"]
        proxy.control("connect", "tunnel", "--confirm", error="tunnel_unsupported_rule")
    for rule in ({"action": "block", "cidr": "172.30.254.2/32"},
                 {"action": "block", "cidr": "1.1.1.0/24", "ports": "443"},
                 {"action": "block", "domain": "cloudflare-dns.com"}):
        rev = proxy.control("apply", rev, text=json.dumps({"rules": [rule]}))["revision"]
        proxy.control("connect", "tunnel", "--confirm", error="tunnel_unsupported_rule")
    require(not Path("/sys/class/net/flowtun0").exists(), "unsupported policy changed routing")
    proxy.control("apply", rev, text=json.dumps({"rules": [
        {"action": "block", "cidr": "198.51.100.43/32", "network": "tcp", "ports": "14445"},
        {"action": "block", "domain": "blocked-probe.example.com", "ports": "443"},
    ]}))


def multicast_probe(port):
    ipv6 = "--ipv6" in sys.argv
    with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"uplink0\0")
        dest = ("ff02::1", port, 0, socket.if_nametoindex("uplink0")) if ipv6 else ("224.0.0.1", port)
        try:
            size = client.sendto(b"offline-test", dest)
        except OSError as error:
            if port != 49002 or error.errno != errno.EPERM:
                raise
            request = int(Path("/run/flow-check/request-ns").read_text())
            print(f"Timing: UDP control rejected with EPERM {(time.monotonic_ns()-request)/1e6:.2f} ms after request")
        else:
            require(port != 49002 and size == len(b"offline-test"), "direct UDP control unexpectedly admitted")
    if port != 49002:
        wait_until(lambda: Path(f"/run/flow-check/received-{port}").exists(), 5)


def verify_observations(seen, trace):
    root = Path("/run/flow-check")
    start = int((root / "request-ns").read_text())
    end = int((root / "released-ns").read_text())
    require(0 < start < end, "invalid observation bounds")
    ready = root / "tunnel-ready-ns"
    established = None
    if ready.is_file():
        established = int(ready.read_text())
        require(start < established < end, "invalid TUN readiness time")
        print(f"Timing: request to ready {(established-start)/1e6:.1f} ms; "
              f"ready to release {(end-established)/1e6:.1f} ms")
    trace.verify(start, established, end)
    controls, early = [], []
    for line in seen.splitlines():
        if not line.startswith("direct "):
            continue
        _, stamp, dst, proto, port = line.split()
        interval = "before" if int(stamp) < start else "after" if int(stamp) > end else "protected"
        if interval == "protected":
            # Only identify a pre-filter observation if a subsequent successful
            # inventory still showed no guard. Ambiguity is a test failure.
            if (int(stamp) < trace.absent and dst in ("ff02::1:3", "224.0.0.252")
                    and proto == "17" and port == "5355"):
                early.append((int(stamp) - start) / 1e6)
                continue
            raise RuntimeError(f"direct packet {(int(stamp)-start)/1e6:.1f} ms after request: {line}")
        if dst in ("ff02::1", "224.0.0.1") and proto == "17" and port in ("49001", "49003"):
            controls.append((interval, port))
        else:
            require(dst in ("ff02::1:3", "224.0.0.252") and proto == "17" and port == "5355",
                    f"unrecognized background packet {interval} session: {line}")
            print(f"LLMNR {interval} session: {dst} UDP/5355")
    require(controls == [("before", "49001"), ("after", "49003")],
            "independent receiver missed a control packet")
    require("unexpected" not in seen, "unexpected packet, destination or observer overflow")
    if early:
        print("Timing: strict request-to-offline criterion FAILED; pre-filter LLMNR ms: " +
              ", ".join(f"{delay:.2f}" for delay in early))
        require("--strict-request" not in sys.argv, "direct traffic before firewall installation")
    else:
        print("PASS: TAP saw no unauthorized plain TCP or UDP from request to offline")
    print("PASS: both UDP controls arrived; no unauthorized plain TCP or UDP observed with the filter installed")


def user_main():
    sys.path.insert(0, str(Path(__file__).parent))
    import proxy

    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        os.environ.update(HOME=tmp, XDG_RUNTIME_DIR=tmp, XDG_STATE_HOME=str(home / "state"))
        p = proxy.startup(home)
        try:
            cap = proxy.control("doctor")
            if "--expect-unavailable" in sys.argv:
                require(cap["service"]["tunnel"] is False, "unsupported tunnel advertised")
                proxy.control("import", text="socks5://192.0.2.2:14443#Fixture")
                proxy.control("connect", "tunnel", "--confirm", error="tunnel_unavailable")
                require(proxy.control("status")["phase"] == "offline", "unexpected session")
                print("PASS: missing system support refused before network mutation")
                return
            require(cap["service"]["tunnel"], "system capability unavailable")
            upstream = "[2001:db8:7::2]" if "--ipv6" in sys.argv else "192.0.2.2"
            managed = "--managed" in sys.argv
            if "--lost-retry" in sys.argv:
                # No unrelated sampler publication may wake the subscribers.
                require(not proxy.control("monitor", "off")["monitor"], "sampler still enabled")
            if managed:
                import managed_tun
                managed_tun.setup(upstream)
            else:
                if "--vless-udp" in sys.argv:
                    import managed_tun
                    proxy.control("import", text=f"vless://{managed_tun.ID}@{upstream}:14443?encryption=none&packetEncoding=none#Fixture")
                else:
                    proxy.control("import", text=f"socks5://{upstream}:14443#Fixture")
                if "--check-policy" in sys.argv:
                    verify_policy()
            check_exit = not set(sys.argv).intersection(("--cancel", "--deny", "--lost", "--old-helper",
                                                         "--cancel-watch", "--crash-watch"))
            if check_exit:
                multicast_probe(49001)
            if "--firewall-event" in sys.argv:
                # Compare the same idle daemon on both sides of the session.
                idle_fds = len(list(Path(f"/proc/{p.pid}/fd").iterdir()))
            Path("/run/flow-check/request-ns").write_text(str(time.monotonic_ns()))
            proxy.control("connect", "tunnel", *(["--managed"] if managed else []), "--confirm")
            if "--cancel" in sys.argv or "--cancel-watch" in sys.argv:
                wait_until(lambda: Path("/run/flow-check/prompt").is_file())
                require(proxy.control("status")["phase"] == "starting", "prompt is not pending")
                if "--cancel" in sys.argv:
                    multicast_probe(49001)
                    print("PASS: pending authorization leaves direct networking in place")
                else:
                    multicast_probe(49002)
                start = time.monotonic()
                proxy.control("cancel")
                proxy.until("offline", timeout=5)
                require(not Path("/sys/class/net/flowtun0").exists(), "unexpected TUN after cancellation")
                if "--cancel-watch" in sys.argv:
                    require(time.monotonic()-start < 2, "cancel waited for the pending watch timeout")
                    print("PASS: cancelled pending watch, reconciled the acquired session and released its guard")
                else:
                    print("PASS: disconnect cancels pending permission request before network mutation")
                return
            if "--crash-watch" in sys.argv:
                state = proxy.until("unverified", timeout=15)
                require(not state["generation"] and not state["last_check"], "confirmation after lost watch reply")
                Path("/run/flow-check/restart-after-watch").touch()
                proxy.until("blocked", timeout=15)
                multicast_probe(49002)
                proxy.control("recover", "--confirm")
                proxy.until("offline")
                print("PASS: missing watch reply gave no proof; restart found the original guard")
                return
            if "--deny" in sys.argv or "--old-helper" in sys.argv:
                state = proxy.until("failed")
                require(state["error"] == "authorization_or_network_failed", "wrong denial reason")
                require(not Path("/sys/class/net/flowtun0").exists(), "unexpected TUN after denial")
                if "--old-helper" in sys.argv:
                    print("PASS: incompatible acquire method refused before network mutation")
                else:
                    print("PASS: polkit denial preserved routing, firewall and DNS")
                return
            if "--mismatch" in sys.argv:
                held = proxy.until("blocked", timeout=18)
                require(held["error"] in ("managed_unavailable", "engine_rejected_configuration")
                        and not held["last_check"] and not held["generation"],
                        "incompatible engine: unexpected initial reason " + str(held["error"]))
                proxy.control("doctor")
                refreshed = proxy.control("status")
                require(refreshed["phase"] == "blocked" and refreshed["error"] == held["error"]
                        and not refreshed["last_check"] and not refreshed["generation"],
                        "guard refresh replaced the engine refusal: " + str(refreshed["error"]))
                multicast_probe(49002)
                proxy.control("recover", "--confirm")
                proxy.until("offline")
                Path("/run/flow-check/released-ns").write_text(str(time.monotonic_ns()))
                multicast_probe(49003)
                print("PASS: incompatible core blocked without falling back to an ordinary tunnel")
                return
            s = proxy.until("unverified", "blocked", timeout=22)
            print("Tunnel:", s["phase"], s["error"], flush=True)
            require(s["error"] == "verify_exit", "TUN not ready")
            require(Path("/sys/class/net/flowtun0").exists(), "no tunnel fd")
            Path("/run/flow-check/tunnel-ready-ns").write_text(str(time.monotonic_ns()))
            if check_exit:
                multicast_probe(49002)
            if "--lost-before" in sys.argv:
                from filter_trace import withdraw
                withdraw(home, True)
                wait_until(lambda: proxy.control("status")["error"] in ("network_unconfirmed", "recovery_required"), 12)
                proxy.control("recover", "--confirm")
                proxy.until("offline")
                print("PASS: lost filter before HTTPS withdrew readiness")
                return
            if "--system" in sys.argv:
                require("172.30.254.2" in command("resolvectl", "dns", "flowtun0"), "unconfirmed link DNS")
                require("~." in command("resolvectl", "domain", "flowtun0"), "unconfirmed routing domain")
            family = "-6" if "--ipv6" in sys.argv else "-4"
            require("flowtun0" in command("ip", family, "route", "get", upstream.strip("[]"),
                                       "ipproto", "tcp", "dport", "14443"), "ordinary user got a bypass")
            if "--ipv6" in sys.argv:
                # Bind to the outside interface on purpose. The marked root
                # transport must be the only TCP client visible at that end.
                with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as app:
                    app.settimeout(0.5)
                    app.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"uplink0\0")
                    try:
                        app.connect(("2001:db8:7::2", 14443))
                    except OSError:
                        pass
                    else:
                        raise RuntimeError("unmarked IPv6 bypass reached the fixture")
            if "--saturation" in sys.argv:
                managed_tun.retire_idle()
                recheck(s, "flow-probe.example.com")
                managed_tun.tcp("198.51.100.42", b"y")
                require(proxy.control("status")["app_limits"][managed_tun.APP]["used"] == 194,
                        "retirement lost a committed debit")
                proxy.control("disconnect", "--confirm")
                proxy.until("offline")
                Path("/run/flow-check/released-ns").write_text(str(time.monotonic_ns()))
                multicast_probe(49003)
                return
            for dest in ("198.51.100.42", "2001:db8::42"):
                with socket.create_connection((dest, 14444), timeout=12) as client:
                    client.sendall(b"through-tun")
                    require(proxy.exact(client, 11) == b"through-tun", "TUN data mismatch")
            if managed:
                managed_tun.check(s)
            elif "--vless-udp" in sys.argv:
                require(not s["managed"], "expected an ordinary tunnel")
                for dest in (managed_tun.IP4, managed_tun.IP6):
                    for connected in (False, True):
                        managed_tun.udp(dest, b"ordinary", connected)
                print("PASS: ordinary VLESS tunnel returned IPv4 and IPv6 datagrams on connected and wildcard sockets")
            host = "198.51.100.42"
            if "--system" in sys.argv:
                host = "flow-probe.example.com"
                require(socket.gethostbyname(host) == "198.51.100.42", "protected DNS answer missing")
            if "--check-policy" in sys.argv:
                require(socket.gethostbyname("blocked-probe.example.com") == "198.51.100.43",
                        "negative DNS control failed")
                try:
                    with socket.create_connection(("198.51.100.43", 14445), timeout=3) as sock:
                        sock.sendall(b"blocked")
                        require(not sock.recv(1), "blocked echo reached origin")
                except OSError:
                    pass
                blocked = proxy.control("diagnose", "blocked-probe.example.com")
                require(blocked["diagnostic"]["http"] is None and blocked["phase"] == "unverified",
                        "blocked domain confirmed the tunnel")
            response = proxy.control("diagnose", host)
            print("TLS/HTTP:", response["diagnostic"], flush=True)
            require(response["diagnostic"]["http"] == 503 and response["phase"] == "tunnel",
                    "HTTPS availability and service error must be distinguished")
            require(response["last_check"] == response["diagnostic"] and response["last_check"]["observed_at"]
                    and response["applied_revision"] == response["revision"], "diagnostic evidence missing")
            if check_exit:
                multicast_probe(49002)
            if "--lost-retry" in sys.argv:
                from filter_trace import withdraw
                os.kill(engine_pid(p), signal.SIGKILL)
                state = proxy.until("blocked")
                require(state["error"] == "engine_retry" and not state["last_check"], "retry not pending")
                withdraw(home, False, deadline_ms=500)
                wait_until(lambda: proxy.control("status")["error"] == "network_unconfirmed", 6)
                proxy.control("recover", "--confirm")
                proxy.until("offline")
                print("PASS: lost guard during engine retry withdrew the blocked status")
                return
            if "--firewall-event" in sys.argv:
                root = Path("/run/flow-check")
                (root / "update-filter").touch()
                wait_until(lambda: (root / "updated-filter").exists())
                wait_until(lambda: proxy.control("status")["last_check"] is None, 2)
                response = recheck(response, host)
                print("PASS: nftables change retired the HTTPS result without a route change")
                proxy.control("disconnect", "--confirm")
                proxy.until("offline")
                Path("/run/flow-check/released-ns").write_text(str(time.monotonic_ns()))
                multicast_probe(49003)
                wait_until(lambda: len(list(Path(f"/proc/{p.pid}/fd").iterdir())) <= idle_fds, 4)
                print("PASS: flowd returned to its idle descriptor count after re-arming")
                return
            if "--lost-active" in sys.argv:
                from filter_trace import withdraw
                withdraw(home, True)
                wait_until(lambda: proxy.control("status")["error"] in ("network_unconfirmed", "recovery_required"), 12)
                proxy.control("recover", "--confirm")
                proxy.until("offline")
                print("PASS: loss of the active filter retired the session proof")
                return
            if "--gateway" in sys.argv:
                Path("/run/flow-check/probe-neighbor").touch()
                wait_until(lambda: Path("/run/flow-check/neighbor-ready").exists())
                response = proxy.control("diagnose", host)
                require(response["phase"] == "tunnel", "IPv6 gateway no longer reachable")
                print("PASS: verified IPv6 next hop survived a forced unicast neighbor probe")
            if "--race" in sys.argv:
                require("--check-policy" in sys.argv and "--system" in sys.argv, "use the DNS block fixture")
                with subprocess.Popen([proxy.CTL, "--json", "diagnose", "slow-probe.example.com"],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as slow:
                    wait_until(lambda: Path("/run/flow-check/slow").exists())
                    latest = proxy.control("diagnose", "blocked-probe.example.com")
                    require(latest["phase"] == "unverified", "newer negative result missing")
                    _, err = slow.communicate(timeout=14)
                    checked = proxy.control("status")
                    require(slow.returncode and b"stale_session" in err and checked["phase"] == "unverified"
                            and checked["last_check"] == latest["diagnostic"],
                            "late HTTPS completion replaced a more recent failure")
                response = proxy.control("diagnose", host)
                require(response["phase"] == "tunnel", "fresh diagnosis failed")
                print("PASS: delayed success cannot override a newer HTTPS failure")
            if "--expire" in sys.argv:
                ttl = response["diagnostic"]["valid_for_seconds"]
                require(0 < ttl <= 60, "unbounded confirmation")
                since = time.monotonic()
                Path("/run/flow-check/outage").touch()
                state = proxy.until("unverified", timeout=ttl+8)
                elapsed = time.monotonic() - since
                print("Lost observation after", round(elapsed, 2), "s:", state["error"],
                      "same generation:", state["generation"] == response["generation"], flush=True)
                require(state["error"] == "verify_exit" and not state["last_check"]
                        and state["generation"] == response["generation"]
                        and state["session"] == response["session"]
                        and ttl-1 <= elapsed < ttl+8, "confirmation did not age out")
                failed = proxy.control("diagnose", host)
                require(failed["phase"] == "unverified" and failed["diagnostic"]["http"] is None,
                        "dead upstream reported success")
                Path("/run/flow-check/resume").touch()
                wait_until(lambda: Path("/run/flow-check/ready").is_file())
                response = proxy.control("diagnose", host)
                require(response["phase"] == "tunnel", "probe after outage failed")
                print("PASS: stale HTTPS result expires with processes and route configuration unchanged")
            if "--helper-restart" in sys.argv:
                Path("/run/flow-check/restart").touch()
                state = proxy.until("blocked", "unverified", timeout=16)
                require(not state["last_check"] and state["session"] == response["session"],
                        "stale proof after helper restart")
                state = proxy.until("blocked", timeout=15)
                require(not state["generation"], "engine still owns a checked generation")
                proxy.control("recover", "--confirm")
                proxy.until("offline")
                Path("/run/flow-check/released-ns").write_text(str(time.monotonic_ns()))
                multicast_probe(49003)
                print("PASS: helper restart with live engine invalidates proof and holds guard until recovery")
                return
            if "--link" in sys.argv:
                Path("/run/flow-check/route").touch()
                response = recheck(response, host)
                print("PASS: route change invalidates the previous HTTPS observation")
                Path("/run/flow-check/ipv6-rule").touch()
                response = recheck(response, host)
                print("PASS: transient IPv6 policy rule requires a fresh observation")
            if "--neighbor" in sys.argv:
                Path("/run/flow-check/neighbor").touch()
                held = proxy.until("blocked", timeout=15)
                require(not held["last_check"] and not held["generation"], "guard retained stale proof")
                proxy.control("recover", "--confirm")
                restored = proxy.until("offline")
                require(not restored["capabilities"]["tunnel"] and restored["capabilities"]["tunnel_conflict"],
                        "another VPN was not reported after release")
                proxy.control("connect", "tunnel", "--confirm", error="network_in_use")
                require("8670:" in command("ip", "-4", "rule"), "other policy was modified")
                Path("/run/flow-check/unblock").touch()
                wait_until(lambda: Path("/run/flow-check/done").exists())
                require(proxy.control("doctor")["service"]["tunnel"], "capability was not restored")
                Path("/run/flow-check/released-ns").write_text(str(time.monotonic_ns()))
                multicast_probe(49003)
                print("PASS: unrelated policy rules survive explicit release; another tunnel is refused")
                return
            if "--pause" in sys.argv:
                os.kill(p.pid, signal.SIGSTOP)
                try:
                    time.sleep(5.4)
                finally:
                    os.kill(p.pid, signal.SIGCONT)
                response = recheck(response, host)
                print("PASS: paused flowd requires a new HTTPS confirmation")
            if "--budget" in sys.argv or "--retry" in sys.argv:
                for _ in range(3 if "--budget" in sys.argv else 1):
                    response = restart(p, response, host)
                print("PASS: engine restart keeps the guard and requires new HTTPS confirmation")
            if "--budget" in sys.argv:
                os.kill(engine_pid(p), signal.SIGKILL)
                last = proxy.until("blocked")
                require(last["error"] == "engine_stopped" and not last["generation"], "retry limit missing")
                proxy.control("doctor")
                held = proxy.control("status")
                require(held["phase"] == "blocked" and held["error"] == "engine_stopped"
                        and held["session"] == last["session"] and not held["generation"],
                        "checking the guard erased the reason recovery is required")
                proxy.control("recover", "--confirm")
                proxy.until("offline")
                Path("/run/flow-check/released-ns").write_text(str(time.monotonic_ns()))
                multicast_probe(49003)
                print("PASS: three retries, fourth crash stays blocked until explicit recovery")
                return
            os.kill(p.pid, signal.SIGKILL)
            p.wait(timeout=5)
            p = None
            time.sleep(0.4)
            settings = home / "state/flow/settings-v1.json"
            original = b'{"version":'
            late = "--late-helper" in sys.argv
            corrupt = late or "--corrupt" in sys.argv
            if late:
                Path("/run/flow-check/stop-helper").touch()
                wait_until(lambda: Path("/run/flow-check/helper-down").exists())
            if corrupt:
                settings.write_bytes(original)
            p = proxy.startup(home)
            if late:
                missing = proxy.control("status")
                require(missing["recovery_only"] and missing["phase"] == "unverified"
                        and missing["error"] == "recovery_required" and missing["session"] == 0
                        and not missing["generation"] and not missing["last_check"],
                        "missing helper reported a known session or network state")
                proxy.control("doctor")
                require(proxy.control("status")["phase"] == "unverified",
                        "failed Doctor check was treated as idle")
                Path("/run/flow-check/start-helper").touch()
                # Only status polling after the restart: Doctor must not be needed.
                s = proxy.until("blocked", timeout=24)
                require(not s["generation"] and not s["last_check"], "stale proof after recovery")
            else:
                s = proxy.until("blocked", "unverified")
            require(s["phase"] == "blocked" and s["session"] == response["session"], "guard not recovered")
            if check_exit:
                multicast_probe(49002)
            if corrupt:
                require(s["recovery_only"], "expected read-only recovery")
                proxy.control("import", text="socks5://127.0.0.1:4141", error="settings_unavailable")
            if "--lost" in sys.argv:
                from filter_trace import withdraw
                withdraw(home, False)
            proxy.control("disconnect", error="confirm_release_required")
            proxy.control("recover", "--confirm")
            proxy.until("offline")
            require(not Path("/sys/class/net/flowtun0").exists(), "TUN leaked")
            if check_exit:
                Path("/run/flow-check/released-ns").write_text(str(time.monotonic_ns()))
                multicast_probe(49003)
            if corrupt:
                require(settings.read_bytes() == original, "recovery modified a damaged settings file")
            if late:
                print("PASS: late helper rediscovered the original guard before explicit recovery")
            print("PASS: IPv4 + IPv6 application traffic via inherited TUN, HTTP 503, crash and recovery")
        finally:
            if p is not None and p.poll() is None:
                proxy.shutdown(p)


def system_services():
    # Test policy lives only in the throwaway container. It authorizes exactly
    # the fixture user for Flow's two actions. It is not part of either package.
    require("nameserver 127.0.0.53" in Path("/etc/resolv.conf").read_text(),
            "pass --dns 127.0.0.53 to the offline container")
    shutil.copy("org.flowvpn.Net1.conf", "/usr/share/dbus-1/system.d/")
    shutil.copy("org.flowvpn.Net1.policy", "/usr/share/polkit-1/actions/")
    rules = Path("/etc/polkit-1/rules.d/01-flow-offline-test.rules")
    with rules.open("x") as rule:
        decision = "NO" if "--deny" in sys.argv else "YES"
        rule.write("""polkit.addRule(function(action, subject) {
            if (subject.user == "flowtest" &&
                (action.id == "org.flowvpn.net1.acquire" || action.id == "org.flowvpn.net1.release"))
                return polkit.Result.%s;
        });""" % decision)
    command("install", "-d", "-o", "systemd-resolve", "-g", "systemd-resolve",
            "-m", "755", "/run/systemd/resolve")
    command("dbus-daemon", "--system", "--fork")
    services = [subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for args in
                [["/usr/lib/polkit-1/polkitd", "--no-debug"], ["/usr/lib/systemd/systemd-resolved"]]]
    for name in ("org.freedesktop.PolicyKit1", "org.freedesktop.resolve1"):
        wait_until(lambda: "true" in command("dbus-send", "--system", "--print-reply",
                         "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                         "org.freedesktop.DBus.NameHasOwner", "string:" + name))
    require("org.flowvpn.net1.acquire" in command("pkaction"), "test policy missing")
    return services


def driver():
    require(os.geteuid() == 0 and Path("/.dockerenv").is_file(), "container required")
    require(os.listdir("/sys/class/net") == ["lo"], "use --network none")
    require(not Path("/run/dbus/system_bus_socket").exists(), "non-isolated D-Bus")
    require("--cancel" not in sys.argv or "--system" not in sys.argv, "use the permission fixture")
    require("--deny" not in sys.argv or "--system" in sys.argv, "test denial with real polkit")
    scenario = set(sys.argv[1:]) - {"--strict-request"}
    if scenario.intersection(("--cancel-watch", "--crash-watch", "--old-helper")):
        require(len(scenario) == 1, "use the dedicated watch fixture")
    if "--late-helper" in sys.argv:
        require("--system" in sys.argv and scenario <= {"--system", "--late-helper", "--corrupt"},
                "run --system --late-helper as a separate recovery scenario")
    if set(sys.argv).intersection(("--foreign", "--saturation", "--mismatch")):
        require("--system" in sys.argv and "--managed" in sys.argv, "managed system fixture required")
    if "--lost-retry" in scenario:
        require("--system" in scenario and scenario <= {"--lost-retry", "--system", "--managed", "--ipv6"},
                "dedicated retry fixture required")
    if scenario.intersection(("--lost-active", "--lost-before", "--firewall-event")):
        require("--system" in sys.argv and scenario <= {
            "--lost-active", "--lost-before", "--firewall-event", "--system", "--managed", "--ipv6"}
            and len(scenario.intersection(("--lost-active", "--lost-before", "--firewall-event"))) == 1,
            "guard fixture required")
    if "--vless-udp" in sys.argv:
        require("--system" in sys.argv and scenario <= {
            "--vless-udp", "--system", "--ipv6", "--gateway", "--check-policy"}, "ordinary VLESS fixture required")
    os.umask(0o022)
    command("useradd", "-M", "-u", "10001", "flowtest")
    command("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
            "-keyout", "test.key", "-out", "test.crt", "-subj", "/CN=Flow isolated fixture",
             "-addext", "subjectAltName=IP:198.51.100.42,DNS:cloudflare-dns.com,DNS:flow-probe.example.com,DNS:slow-probe.example.com,IP:1.1.1.1")
    if shutil.which("update-ca-certificates"):
        command("install", "-m", "644", "test.crt", "/usr/local/share/ca-certificates/flow-test.crt")
        command("update-ca-certificates")
    else:
        command("install", "-m", "644", "test.crt", "/etc/pki/ca-trust/source/anchors/flow-test.crt")
        command("update-ca-trust")
    Path("/run/dbus").mkdir(exist_ok=True, parents=True)
    command("dbus-uuidgen", "--ensure")
    services = []
    if "--system" in sys.argv:
        services = system_services()
    else:
        command("dbus-daemon", "--config-file=tests/system.conf", "--fork")
    external_v6 = "--ipv6" in sys.argv
    uplink = subprocess.Popen(["./uplink"] + (["--ipv6"] if external_v6 else []),
                              stdout=subprocess.PIPE, text=True)
    netd = None
    try:
        require(uplink.stdout.readline().strip() == "ready", "synthetic uplink not ready")
        # The broker must see an Ethernet path, never a competing TUN
        # (including when only a /32 or /128 selects that TUN).
        # A late link notification from a bridge port would invalidate the
        # observation correctly but prevent testing expiration in isolation.
        command("ip", "link", "add", "uplink0", "type", "bridge", "mcast_snooping", "0",
                "forward_delay", "0")
        command("ip", "link", "set", "fixture0", "master", "uplink0")
        # Do not let asynchronous DAD on these two synthetic links race the
        # baseline or create an unrelated network event during the first probe.
        for dev in ["uplink0", "fixture0"]:
            command("ip", "link", "set", "dev", dev, "addrgenmode", "none")
        command("ip", "link", "set", "fixture0", "up")
        command("ip", "-6", "addr", "add", "fe80::7:1/64", "dev", "uplink0", "nodad")
        if external_v6:
            command("ip", "-6", "addr", "add", "2001:db8:7::1/64", "dev", "uplink0", "nodad")
        else:
            command("ip", "addr", "add", "192.0.2.1/24", "dev", "uplink0")
        command("ip", "link", "set", "uplink0", "up")
        wait_until(lambda: Path("/sys/class/net/uplink0/carrier").read_text().strip() == "1")
        if external_v6:
            if "--gateway" in sys.argv:
                command("ip", "-6", "route", "add", "2001:db8:7::2/128", "via",
                        "2001:db8:7::fe", "dev", "uplink0")
            require("2001:db8:7::" not in command("ip", "-6", "neigh", "show", "dev", "uplink0"),
                    "the test needs a cold IPv6 neighbor cache")
            command("nft", "-f", "-", input="""add table inet witness
add chain inet witness allowed { type filter hook output priority 301; policy accept; }
add rule inet witness allowed oifname "uplink0" ip6 daddr 2001:db8:7::2 tcp dport 14443 meta skuid 10001 counter
""")
        netd = subprocess.Popen(["/usr/libexec/flow/flow-netd" if services else "tests/netd"])
        wait_until(lambda: "true" in command("dbus-send", "--system", "--print-reply",
                         "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                         "org.freedesktop.DBus.NameHasOwner", "string:org.flowvpn.Net1"))
        command("install", "-d", "-o", "10001", "-g", "10001", "-m", "700", "/run/flow-check")
        if "--cancel" in sys.argv:
            Path("/run/flow-netd-test/pause-acquire").touch()
        for flag, name in (("--cancel-watch", "pause-watch"), ("--crash-watch", "crash-watch"),
                           ("--old-helper", "old-methods")):
            if flag in sys.argv:
                Path("/run/flow-netd-test", name).touch()
        def network_state():
            return [command(*args) for args in [
                ["ip", "-4", "rule"], ["ip", "-6", "rule"], ["nft", "list", "ruleset"],
                ["ip", "-br", "link"]]] + [Path("/etc/resolv.conf").read_bytes()]
        initial = network_state()
        if "--firewall-event" in scenario:
            idle_fds = len(list(Path(f"/proc/{netd.pid}/fd").iterdir()))
        trace = None
        if not scenario.intersection(("--cancel", "--deny", "--lost", "--lost-active", "--lost-before", "--lost-retry",
                                      "--expect-unavailable", "--cancel-watch", "--crash-watch", "--old-helper")):
            from filter_trace import FilterTrace
            trace = FilterTrace()
        user = subprocess.Popen([sys.executable, "-B", __file__, "user", *sys.argv[1:]], user=10001, group=10001,
                                extra_groups=[])
        if trace is not None:
            trace.start()
        if "--firewall-event" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/update-filter").exists() or user.poll() is not None, 55)
            if user.poll() is None:
                for _ in range(24):
                    command("nft", "add", "table", "inet", "fixture_event")
                    command("nft", "delete", "table", "inet", "fixture_event")
                    time.sleep(.007)
                Path("/run/flow-check/updated-filter").touch()
        if "--lost-active" in sys.argv or "--lost-before" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/drop-active").exists() or user.poll() is not None, 65)
            if user.poll() is None:
                with Path("/run/flow-check/dropped-active").open("x") as f:
                    f.write(str(time.monotonic_ns()))
                command("nft", "delete", "table", "inet", "flow_net1")
        if "--cancel" in sys.argv or "--cancel-watch" in sys.argv:
            wait_until(lambda: Path("/run/flow-netd-test/waiting").is_file() or user.poll() is not None)
            require(user.poll() is None, "client stopped before authorization")
            Path("/run/flow-check/prompt").touch()
        if "--crash-watch" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/restart-after-watch").exists() or user.poll() is not None, 25)
            if user.poll() is None:
                require(netd.wait(timeout=3) == 77, "helper did not stop at the guard notification")
                require("policy drop" in command("nft", "list", "table", "inet", "flow_net1"),
                        "guard missing after watch failure")
                Path("/run/flow-netd-test/crash-watch").rename("/run/flow-netd-test/triggered")
                netd = subprocess.Popen(["tests/netd"])
        if "--foreign" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/foreign").exists() or user.poll() is not None, 45)
            if user.poll() is None:
                command(sys.executable, "-B", str(Path(__file__).with_name("managed_tun.py")), "foreign",
                        user=10002, group=10002, extra_groups=[], env={"PATH": "/usr/bin:/bin"})
                Path("/run/flow-check/foreign-done").touch()
        if "--saturation" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/retire").exists() or user.poll() is not None, 105)
            if user.poll() is None:
                command("ip", "route", "add", "198.18.92.0/24", "dev", "uplink0")
                command("ip", "route", "del", "198.18.92.0/24", "dev", "uplink0")
        if "--gateway" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/probe-neighbor").exists() or user.poll() is not None, 45)
            if user.poll() is None:
                command("ip", "-6", "neigh", "change", "2001:db8:7::fe", "nud", "probe", "dev", "uplink0")
                wait_until(lambda: "REACHABLE" in command("ip", "-6", "neigh", "show", "2001:db8:7::fe", "dev", "uplink0"))
                Path("/run/flow-check/neighbor-ready").touch()
        if "--late-helper" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/stop-helper").exists() or user.poll() is not None, 90)
            if user.poll() is None:
                netd.kill()
                netd.wait(timeout=5)
                wait_until(lambda: "false" in command("dbus-send", "--system", "--print-reply",
                           "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                           "org.freedesktop.DBus.NameHasOwner", "string:org.flowvpn.Net1"))
                Path("/run/flow-check/helper-down").touch()
                wait_until(lambda: Path("/run/flow-check/start-helper").exists() or user.poll() is not None, 25)
                if user.poll() is None:
                    require("policy drop" in command("nft", "list", "table", "inet", "flow_net1"),
                            "guard disappeared while the helper was unavailable")
                    netd = subprocess.Popen(["/usr/libexec/flow/flow-netd"])
        if "--helper-restart" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/restart").exists() or user.poll() is not None, 45)
            if user.poll() is None:
                require("--system" in sys.argv, "use the real helper")
                netd.kill()
                netd.wait(timeout=5)
                require("policy drop" in command("nft", "list", "table", "inet", "flow_net1"),
                        "guard disappeared with the helper")
                netd = subprocess.Popen(["/usr/libexec/flow/flow-netd"])
        if "--expire" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/outage").exists() or user.poll() is not None, 45)
            if user.poll() is None:
                monitor = subprocess.Popen(["ip", "-ts", "monitor", "link", "address", "route", "rule"],
                                           stdout=subprocess.PIPE, text=True)
                uplink.send_signal(signal.SIGSTOP)
                try:
                    wait_until(lambda: Path("/run/flow-check/resume").exists() or user.poll() is not None, 88)
                finally:
                    uplink.send_signal(signal.SIGCONT)
                    monitor.terminate()
                    events = monitor.communicate(timeout=3)[0]
                    if events:
                        print("Network changes during outage:", events[:600], flush=True)
                Path("/run/flow-check/ready").touch()
        if "--link" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/route").is_file() or user.poll() is not None, 45)
            if user.poll() is None:
                command("ip", "route", "add", "198.18.91.0/24", "dev", "uplink0")
                command("ip", "route", "del", "198.18.91.0/24", "dev", "uplink0")
            wait_until(lambda: Path("/run/flow-check/ipv6-rule").is_file() or user.poll() is not None, 25)
            if user.poll() is None:
                command("ip", "-6", "rule", "add", "pref", "8690", "lookup", "main")
                command("ip", "-6", "rule", "del", "pref", "8690", "lookup", "main")
        if "--neighbor" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/neighbor").is_file() or user.poll() is not None, 45)
            if user.poll() is None:
                command("ip", "-4", "rule", "add", "pref", "8670", "lookup", "main")
                wait_until(lambda: Path("/run/flow-check/unblock").exists() or user.poll() is not None, 40)
                command("ip", "-4", "rule", "del", "pref", "8670", "lookup", "main")
                Path("/run/flow-check/done").touch()
        if "--lost" in sys.argv or "--lost-retry" in sys.argv:
            wait_until(lambda: Path("/run/flow-check/drop").is_file() or user.poll() is not None, 65)
            if user.poll() is None:
                with Path("/run/flow-check/dropped").open("x") as f:
                    f.write(str(time.monotonic_ns()))
                command("nft", "delete", "table", "inet", "flow_net1")
        user.wait(timeout=95)
        if trace is not None:
            trace.finish()
        if user.returncode:
            for cmd in (["ip", "-br", "address"], ["ip", "rule"], ["nft", "list", "tables"]):
                print(command(*cmd), flush=True)
            raise SystemExit(user.returncode)
        require("flow_net1" not in command("nft", "list", "tables"), "guard leaked")
        if "--firewall-event" in sys.argv:
            wait_until(lambda: len(list(Path(f"/proc/{netd.pid}/fd").iterdir())) <= idle_fds, 4)
            print("PASS: 48 unrelated nft commits, no retained watch descriptors after release")
        final = network_state()
        if initial != final:
            for kind, a, b in zip(("IPv4", "IPv6", "nft", "links", "resolver"), initial, final):
                if a != b:
                    print("changed:", kind, repr(a)[:520], repr(b)[:520])
            raise RuntimeError("unexpected persistent link, firewall, DNS or route-policy change")
        for af in ["-4", "-6"]:
            require("52525" not in command("ip", af, "rule"), "route policy leaked")
        print("PASS: original links, resolver file, firewall and route policy restored")
    finally:
        for child in (netd, uplink, *services):
            if child is not None and child.poll() is None:
                child.terminate()
                child.wait(timeout=4)
        seen = uplink.stdout.read()
        print("Independent receiver:", seen[:350])
    if services and not scenario.intersection(("--expect-unavailable", "--deny", "--mismatch", "--lost-before")):
        require("DoH fixture query" in seen, "DNS was not seen at the fixture exit")
    if trace is not None:
        verify_observations(seen, trace)
    if external_v6:
        require("transport ipv6 [2001:db8:7::1] -> [2001:db8:7::2]:14443" in seen,
                "the receiver did not observe the IPv6 transport")
        require("unexpected" not in seen, "the TAP receiver saw an unauthorized packet or destination")
        require("counter packets 0 bytes 0" in command("nft", "-n", "list", "chain", "inet", "witness", "allowed"),
                "ordinary client bypassed the IPv6 guard")
        print("PASS: IPv6 upstream, cold neighbor discovery, no unmarked TCP at the independent exit")
    if "--check-policy" in sys.argv:
        require("unexpected blocked destination" not in seen, "blocked target reached the upstream")
        print("PASS: blocked IP and SNI stopped before reaching the independent exit")
    if "--mismatch" in sys.argv:
        require("managed " not in seen and "upstream " not in seen, "incompatible core emitted traffic")
    elif "--managed" in sys.argv and not scenario.intersection(("--cancel", "--deny", "--lost-before")):
        import managed_tun
        managed_tun.received(seen)
    elif "--vless-udp" in sys.argv:
        for dst in ("198.51.100.42", "2001:db8::42"):
            require(f"managed UDP {dst} 14444" in seen, "missing VLESS peer datagram")
        sizes = [int(s.split()[-1]) for s in seen.splitlines() if s.startswith("managed echo UDP ")]
        require(sizes == [8] * 4, "unexpected UDP payload count")
        print("PASS: independent receiver counted 32 UDP bytes in the ordinary tunnel")


if __name__ == "__main__":
    if sys.argv[1:2] == ["user"]:
        user_main()
    else:
        driver()
