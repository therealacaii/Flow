"""Verify provenance and completeness of the reviewed two-platform benchmark run."""
import datetime as dt
import hashlib
import json
import math
import re
from pathlib import Path


BASE = "c5b567f2732f6de1ee439fc08d74ce998b92ab06"
QEMU = "c711b91928267ef1e32e342e57c0a4d46b46f656ecc6ee65019c3e8b107d9226"
# Keep the measurement inputs independent of the report templates. This set
# covers both application cores and the code which produces the raw records.
FIXTURE_SCOPE = (
    "Package.swift", "Package.resolved", "Cargo.toml", "Cargo.lock", "Packaging/Info.plist",
    "Sources", "Tests/FlowMeterTests/TrafficPerformanceTests.swift", "Backend/relay.py",
    "Backend/service.py", "Backend/test_relay.py", "crates", "contracts", "linux/flowd",
    "linux/flowctl", "linux/flow-ui", "linux/engines", "linux/integration/idle.py",
    "linux/integration/stream.py", "linux/integration/perf.py", "linux/integration/udp_perf.py",
    "linux/integration/udp.py", "linux/integration/proxy.py", "linux/integration/measure.py",
    "Scripts/qa/measure-native.py", "Scripts/qa/measure-history.py", "Scripts/qa/measure-relay.py",
    "Scripts/qa/measure-colima.py", "Scripts/qa/measure-suite.py", "Scripts/qa/HistoryRoundtrip.swift", "Scripts/qa/HistoryLoad.swift",
    "Scripts/qa/swift-testing-main.c", "Scripts/reports/record.py",
)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     allow_nan=False, separators=(",", ":")).encode()).hexdigest()


def tool_sources(snapshot):
    return {name: h for name, h in snapshot.items() if name in ("Cargo.toml", "Cargo.lock")
            or name.startswith(("crates/", "contracts/", "linux/flow-ui/", "linux/flowctl/", "linux/flowd/"))}


def tool_receipt(folder, plan):
    path = folder / "supporting/linux-benchmarks.json"
    require(path.is_file() and not path.is_symlink(), "missing benchmark build receipt")
    item = json.loads(path.read_bytes())
    require(item["schema"] == 1 and item["sources"] and item["sources"] == tool_sources(plan["run"]["files"])
            and item["fixture_sha256"] == plan["run"]["fixture_sha256"]
            and re.fullmatch("[a-f0-9]{64}", item["builder_image_sha256"]) and item["rust"] and item["cargo"],
            "wrong benchmark build inputs")
    first = min(stamp(r["start"]) for r in plan["steps"] if r["name"].endswith(("-gtk", "-database")))
    require(stamp(item["started"]) <= stamp(item["finished"]) <= first, "benchmark built after measurement")
    return item["programs"]


def expected():
    cases = set()
    for cpu in ("arm64", "x86_64"):
        cases.update(f"mac-{stage}{cpu}" for stage in ("", "old-", "history-", "history-old-", "relay-"))
    for arch in ("arm64", "amd64"):
        cases.update((f"{arch}-database", f"{arch}-gtk"))
        for variant in ("", "old-"):
            cases.update(f"{arch}-{variant}{stage}" for stage in ("idle", "profile", "stream", "udp-perf"))
            for repetition in range(1, 4):
                cases.update(f"{arch}-{variant}{stage}-{repetition}" for stage in ("rate", "upload"))
    return cases


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def scenario(name, data):
    """The filename selects the workload; a digest alone cannot identify it."""
    require(data.get("ok", True) is True and not data.get("quick") and not data.get("smoke")
            and not data.get("debug_assertions") and not data.get("metadata", {}).get("debug")
            and not data.get("metadata", {}).get("quick"), "pilot, debug or failed measurement")
    if name.startswith("mac-"):
        if "-history-" in name:
            ok = data.get("rows") == 518400 and {"15m", "24h", "7d", "30d", "30d_app"} <= data.keys()
        elif "-relay-" in name:
            ok = data.get("schema") == 2 and data.get("repeats") == 3 and "rows" in data and "standby" in data
        else:
            modes = {"closed", "panel"}
            if "-old-" not in name:
                modes.add("history_live")
            ok = ("profiles" in data and "traffic" in data and data.get("metadata", {}).get("choices") == 101
                  and {r["mode"] for r in data["traffic"]} == modes)
    else:
        job = name.split("-", 1)[1].removeprefix("old-")
        kind = data.get("mode")
        if re.fullmatch("(rate|upload)-[123]", job):
            mode = job.split("-")[0]
            ok = (kind == mode and data.get("rate", {}).get("direction") ==
                  ("upload" if mode == "upload" else "download") and data.get("stage") == "done")
        elif job == "profile":
            ok = kind == job and data.get("stage") == "done" and "flowd_sing_box_fixture" in data
        elif job == "stream":
            ok = not kind and "target_pps" not in data and data.get("repeats") == 3 and len(data.get("cases", [])) == 54
        elif job == "udp-perf":
            ok = (not kind and data.get("stage") == "done" and data.get("repeats") == 5
                  and data.get("target_pps") == 512 and data.get("seconds") == 4 and len(data.get("cases", [])) == 9)
        elif job == "idle":
            ok = not kind and "startup" in data and data.get("repeats") == 20
        elif job == "gtk":
            ok = not kind and "runs" in data and data.get("samples_per_size") == 101
        elif job == "database":
            ok = not kind and len(data.get("scenarios", [])) == 2 and data.get("settings", {}).get("repeats") == "101"
        else:
            ok = False
        # Reject hybrids where a second payload could win the reducer's dispatch.
        markers = {"profiles", "30d", "runs", "startup", "scenarios", "rate", "flowd_sing_box_fixture", "target_pps"}
        ok = ok and len(markers & data.keys()) == (0 if job == "stream" else 1)
    require(ok, "incorrect workload for " + name)


def stamp(value):
    result = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.tzinfo is not None, "missing UTC offset")
    return result.timestamp()


def validate_run(plan):
    """Keep aborted attempts in the same chronology as completed measurements."""
    header = plan.get("run", {})
    require(re.fullmatch("[0-9a-f]{32}", header.get("id", "")), "missing run identity")
    files = header.get("files", {})
    require(files and all(re.fullmatch("[a-f0-9]{64}", v) for v in files.values())
            and digest(files) == header["fixture_sha256"], "invalid measurement source manifest")
    require(plan["mac_baseline_commit"] == BASE, "wrong Mac baseline")
    require(plan["swift_fixture_sha256"] == files["Tests/FlowMeterTests/TrafficPerformanceTests.swift"]
            and plan["history_sha256"]["current"] == files["Sources/FlowMeter/HistoryStore.swift"]
            and plan["relay_sha256"]["current"] == files["Backend/relay.py"], "wrong fixture inputs")
    previous_end = stamp(header["created"])
    attempts = plan["steps"] + plan.get("other_attempts", [])
    for ordinal, row in enumerate(sorted(attempts, key=lambda a: a["attempt"]), 1):
        require(row.get("run_id") == header["id"] and row.get("fixture_sha256") == header["fixture_sha256"]
                and row["attempt"] == ordinal and row["name"] in expected(), "foreign or missing attempt")
        require(type(row["exit"]) is int and (row["exit"] == 0) == (row in plan["steps"]),
                "inconsistent exit status")
        when = stamp(row["start"])
        require(math.isfinite(row["wall_s"]) and row["wall_s"] > 0, "missing timing")
        require(when + .005 >= previous_end, "overlapping benchmarks")
        previous_end = when + row["wall_s"]
    require([a["attempt"] for a in plan["steps"]] == sorted(a["attempt"] for a in plan["steps"]),
            "out-of-order steps")
    return previous_end


def stream_failure(name, raw, versions, baselines):
    """Reconcile the partial stream fixture, which exits before the ELF inventory is added."""
    old = "-old-" in name
    version = baselines["Linux"] if old else versions["linux"]
    require(name in expected() and name.endswith("-stream") and raw.get("ok") is False
            and raw.get("arch") == "aarch64" and raw.get("flow_version") == version.split("-")[0]
            and raw.get("ipc") == {"major": 1, "minor": 2 if old else 5}
            and "package_version" in raw and raw["package_version"] == (None if old else version)
            and not raw.get("smoke") and raw.get("repeats") == 3 and type(raw.get("exit")) is int
            and raw["exit"] != 0, "wrong failed TCP workload or IPC")
    cases = raw["cases"]
    require(type(raw.get("completed_cases")) is int and raw["completed_cases"] == len(cases) <= 54,
            "inconsistent partial TCP case count")
    # Match the rotation in integration/stream.py. A failure during setup
    # can occur after some connections of the next case already opened.
    modes = ["sing-box", "flow", "flow-monitor"]
    order = []
    for i, count in enumerate((1, 8, 64)):
        for j, rate in enumerate((None, 100, 1000)):
            shift = (i+j) % len(modes)
            for mode in modes[shift:] + modes[:shift]:
                for direction in ("rx", "tx"):
                    order.append((mode, count, direction, rate))

    def key(case):
        return tuple(case.get(k) for k in ("mode", "connections", "direction", "target_Mbit_s"))

    require([key(case) for case in cases] == order[:len(cases)]
            and all(len(case.get("samples", [])) == 3 for case in cases), "incorrect partial TCP sequence")
    status = {field: raw[field] for field in ("stage", "completed_cases", "ipc", "flow_version", "package_version",
                                            "arch", "error", "exit", "receiver")}
    if raw["stage"] == "transfer":
        p = raw["progress"]
        require(len(cases) < len(order) and p.get("case_index") == len(cases)+1
                and key(p) == order[len(cases)], "incorrect interrupted transfer")
        if "socks_rep" in p:
            require(p.get("phase") == "connect" and type(p["socks_rep"]) is int and 1 <= p["socks_rep"] <= 8
                    and type(p.get("connect_ns")) is int and p["connect_ns"] > 0
                    and type(p.get("connection_index")) is int and 1 <= p["connection_index"] <= p["connections"],
                    "invalid partial SOCKS5 handshake")
            completed = sum(c["connections"] for c in cases) + p["connection_index"] - 1
            require(p.get("before") == p.get("after") == raw["receiver"] ==
                    {"accepted": completed, "handshake_ok": completed, "handler_errors": 0},
                    "receiver did not confirm the interrupted handshake count")
        status["progress"] = p
    return status


def interrupted(plan, tests):
    """Keep unsuccessful attempts visible, linked to the matching complete workload."""
    by_id = {row["id"]: row for row in tests}
    failures = {row["attempt"]: row for row in plan.get("other_attempts", [])}
    successes = {row["name"]: row for row in plan["steps"]}
    shown = [t for t in tests if t.get("series") == "measurement-attempts" or "completed_as" in t]
    require(len(shown) == len(failures) and {r.get("attempt") for r in shown} == failures.keys(),
            "unreported or repeated benchmark failure")
    for row in shown:
        original = failures[row["attempt"]]
        name = original["name"]
        success = successes[name]
        linked = by_id.get(row.get("completed_as"))
        raw = f"supporting/attempt-{original['attempt']}-{name}.json"
        if original.get("sha256") in (None, hashlib.sha256(b"").hexdigest()):
            raw = None
        mac = name.startswith("mac-")
        emulated = "amd64" in name or "x86_64" in name
        require(row.get("series") == "measurement-attempts" and row.get("measurement") == name
                and row.get("source") == raw and row["started_utc"] == original["start"]
                and row["seconds"] == original["wall_s"] and row["result"] == "fail"
                and type(row["exit"]) is int and row["exit"] == original["exit"] != 0
                and not (row.get("physical") or row.get("earlier") or row.get("repeat_of") or row.get("rerun"))
                and row.get("emulated") is emulated and row.get("container") is (not mac),
                "mismatched interrupted measurement")
        require(linked and success["attempt"] > original["attempt"] and linked.get("series") == plan["profile"]
                and linked["platform"] == row["platform"] == ("macOS" if mac else "Linux")
                and linked["arch"] == row["arch"] == ("x86_64" if emulated else "arm64")
                and linked.get("source") == f"raw/{name}.json" and linked["seconds"] == success["wall_s"]
                and linked["exit"] == success["exit"] == 0 and linked["result"] in ("pass", "partial"),
                "interrupted measurement linked to another workload")


def check(folder, evidence):
    plan = evidence.get("collection")
    named = {v[4:-5] for v in evidence["input_sha256"] if v.startswith("raw/")}
    if evidence.get("kind") == "ci":
        require("collection" not in evidence and not named and not evidence["findings"], "CI cannot inherit local results")
        return
    require(plan, "benchmark receipts required")
    require(plan["profile"] == "mac-linux-v1" and named == expected(), "unexpected benchmark matrix")
    records = {row["name"]: row for row in plan["steps"]}
    require(len(records) == len(plan["steps"]) and records.keys() == named, "missing or repeated benchmark step")
    require(validate_run(plan) <= stamp(evidence["date"]) + 1, "future measurements")
    tools = tool_receipt(folder, plan)
    for row in plan.get("other_attempts", []):
        if row.get("sha256") in (None, hashlib.sha256(b"").hexdigest()):
            continue
        ref = f"supporting/attempt-{row['attempt']}-{row['name']}.json"
        require(evidence["input_sha256"].get(ref) == row["sha256"]
                and hashlib.sha256((folder / ref).read_bytes()).hexdigest() == row["sha256"],
                "missing failed measurement evidence")
        if row["name"].endswith("-stream") and "tests" in evidence:
            raw = json.loads((folder / ref).read_bytes())
            expected_failure = stream_failure(row["name"], raw, evidence["versions"], evidence["baselines"])
            matches = [r for r in evidence["tests"] if r.get("source") == ref]
            require(len(matches) == 1 and expected_failure["exit"] == row["exit"]
                    and matches[0].get("stream_failure") == expected_failure, "changed interrupted TCP observation")
    if "tests" in evidence:
        interrupted(plan, evidence["tests"])
    limits = set()
    images, runtimes = {}, {}
    for row in plan["steps"]:
        name = row["name"]
        path = folder / "raw" / (name + ".json")
        require(path.is_file() and not path.is_symlink() and row["exit"] == 0
                and hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
                and row["sha256"] == evidence["input_sha256"]["raw/" + path.name], "unverified benchmark step")
        data = json.loads(path.read_bytes())
        scenario(name, data)
        if name.startswith("mac-"):
            arch = name.split("-")[-1]
            translated = arch == "x86_64"
            if name.startswith("mac-relay-"):
                require(data["baseline"] == plan["mac_baseline_commit"] and
                        data["relay_sha256"] == plan["relay_sha256"], "different relay sources")
                require(data["translated"] == translated and data["arch"] == arch, "wrong execution mode")
                require(data["sing_box_sha256"] == applications(folder, "mac", arch)["sing-box"],
                        "wrong macOS engine")
            elif name.startswith("mac-history-"):
                require(data["emulated"] == translated and data["arch"] == arch, "wrong history target")
                require(data["source_sha256"] == plan["history_sha256"]["old" if "old-" in name else "current"]
                        and re.fullmatch(r"[a-f0-9]{64}", data["test_sha256"]),
                        "wrong history source")
            else:
                require(data["metadata"]["translated"] == translated and data["metadata"]["arch"] == arch,
                        "wrong Swift translation mode")
                receipt = row["swift"]
                prior = "old-" in name
                require(receipt["prior"] == prior and receipt["arch"] == arch and
                        receipt["version"] == (evidence["baselines"]["macOS"] if prior else evidence["versions"]["version"])
                        and receipt["output_sha256"] == row["sha256"]
                        and receipt["fixture_sha256"] == plan["swift_fixture_sha256"]
                        and re.fullmatch(r"[a-f0-9]{64}", receipt["test_sha256"]), "unverified Swift fixture")
                if not prior:
                    bom = json.loads((folder / "inventories" / f"mac-{arch}.cdx.json").read_bytes())
                    policies = [p for p in bom["components"] if p["name"] == "flow-policy"]
                    require(len(policies) == 1 and policies[0]["hashes"][0]["content"] == receipt["policy_sha256"],
                            "different Swift policy archive")
        else:
            cpu = name.split("-")[0]
            if "rate" in data:
                # The limiter expires on the guest's wall clock in this trial.
                # Neither different file names nor different JSON metadata can
                # turn one measured transfer into several independent repeats.
                sample = data["rate"]
                start = stamp(row["start"])
                require(row["wall_s"] >= 60 and start - 3 <= sample["expires_unix_s"] <= start + row["wall_s"] + 3,
                        "rate measurement outside the recorded interval")
                key = digest(sample["measured"])
                require(key not in limits, "repeated rate measurement")
                limits.add(key)
            require(data["arch"] in (("x86_64", "amd64") if cpu == "amd64" else ("arm64", "aarch64")),
                    "wrong Linux target")
            require(data["emulated"] == (cpu == "amd64"), "wrong Linux execution mode")
            desktop = name.endswith(("-gtk", "-idle"))
            host = "desktop-" + cpu if desktop else "generator"
            runtime = data["test_runtime_sha256"]
            require(re.fullmatch(r"[a-f0-9]{64}", data["image_sha256"])
                    and images.setdefault(host, data["image_sha256"]) == data["image_sha256"],
                    "different Linux image for matching jobs")
            require(runtimes.setdefault((host, cpu), runtime) == runtime
                    and (runtime.get("qemu-x86_64") == QEMU if cpu == "amd64" else not runtime),
                    "different Linux test runtime")
            require(data["generator_arch"] == ("x86_64" if desktop and cpu == "amd64" else "aarch64"),
                    "mixed traffic generators")
            if name.endswith(("-gtk", "-database")):
                tool = tools[cpu][name.rsplit("-", 1)[1]]
                require(tool["target"] == ("flow" if name.endswith("-gtk") else "bench_history")
                        and tool["sha256"] == data["test_sha256"], "wrong benchmark build product")
            if name.endswith("-database"):
                require(data["settings"].get("api") == "compare_range" and not data.get("debug_assertions") and
                        data["settings"]["arch"] == ("x86_64" if cpu == "amd64" else "aarch64") and
                        re.fullmatch(r"[a-f0-9]{64}", data["test_sha256"]), "missing SQLite benchmark binary")
            if name.endswith("-stream"):
                require(data.get("stage") == "done" and data.get("receiver") ==
                        {"accepted": 1314, "handshake_ok": 1314, "handler_errors": 0},
                        "missing TCP handshake checks")
            old = "-old-" in name
            binary = plan["linux_baseline"][cpu] if old else applications(folder, "linux", cpu)
            targets = {"flowctl", "flowd", "sing-box", "xray"}
            if desktop:
                targets.add("flow")
            if name.endswith("-gtk"):
                require(re.fullmatch(r"[a-f0-9]{64}", data["test_sha256"]), "missing GTK benchmark binary")
            elif not name.endswith("-database"):
                require(data["ipc"] == {"major": 1, "minor": 2 if old else 5}, "wrong tested IPC")
                require(data["package_version"] == (None if old else evidence["versions"]["linux"]),
                        "unexpected reported package release")
            require(data["sha256"] == {k: binary[k] for k in targets}, "different Linux binaries")


def applications(folder: Path, product, cpu):
    bom = json.loads((folder / "inventories" / f"{product}-{cpu}.cdx.json").read_bytes())
    return {entry["name"]: entry["hashes"][0]["content"] for entry in bom["components"]
            if entry["type"] == "application"}
