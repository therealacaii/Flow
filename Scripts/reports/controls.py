"""Verify optional reruns against the approved programs, without pooling them into performance results."""
import json
import itertools
import re

import collection
import metrics
from collection import require, stamp


MAC_CASES = {"interruptAutomaticProxyWinnerWrite": 5, "interruptRunningProxyWinnerWrite": 5,
             "automaticProxyUsesOnlyLatestRequest": 1, "networkChangeStopsSelectionAndRejectsLateSuccess": 1,
             "disconnectDuringTwoCoreProxyReplacement": 1, "selectedServerWinsOverAConcurrentCoreExit": 4}
NATIVE_MODES = ("profile", "gtk", "database", "idle", "stream", "udp-perf", "rate", "upload")
NATIVE_SOURCES = {"linux/integration/" + name for name in
                  ("measure.sh", "measure.py", "perf.py", "udp.py", "udp_perf.py", "proxy.py",
                   "stream.py", "idle.py", "xhttp.py", "xhttp_perf.py")}


def cancellation(data, arch, binaries, policy, inventory):
    require(data["arch"] == arch and data["host"] == "arm64" and data["repeats"] == 100
            and data["ok"] is True and data["cases"] == MAC_CASES and len(data["tests"]) == len(MAC_CASES)
            and set(data["tests"]) == MAC_CASES.keys(), "wrong Mac cancellation matrix")
    require(data["helpers"] == {key: binaries[key] for key in ("sing-box", "xray", "FlowVPNHost")}
            and data["policy_sha256"] == policy and re.fullmatch("[0-9a-f]{64}", data["test_sha256"])
            and data["case_source_sha256"] == inventory["Tests/FlowMeterTests/VPNModelTests.swift"]["sha256"]
            and data["script_sha256"] == inventory["Scripts/qa/check-cancellation.py"]["sha256"],
            "wrong Mac cancellation inputs")
    rows = data["attempts"]
    require([r["number"] for r in rows] == list(range(1, 101))
            and all(type(r["exit"]) is int and r["exit"] == 0 and r["ok"] is True
                    and r["passed"] == data["tests"] and r["wall_s"] > 0 for r in rows)
            and sum(r["wall_s"] for r in rows) <= stamp(data["finished"]) - stamp(data["start"]) + .005,
            "incomplete Mac cancellation exercise")


def check_inputs(data, cpu, primary, inventory, script, helper, *more):
    require(data["arch"] == cpu and data["emulated"] == (cpu == "amd64") and data["generator_arch"] == "aarch64"
            and data["image_sha256"] == primary["image_sha256"]
            and data["sha256"] == {**primary["sha256"], **primary["test_runtime_sha256"]}
            and data["version"] == primary["version"] and data["ipc"] == primary["ipc"],
            "different Linux peer or history test bundle")
    expected = {"linux/integration/" + name + ".py" for name in (script, helper, "proxy", "perf", "udp", *more)}
    require(data["source_sha256"] == {k: inventory[k]["sha256"] for k in expected}
            and data["script_sha256"] == data["source_sha256"]["linux/integration/" + script + ".py"],
            "different Linux peer or history test sources")


def peer(data, cpu, primary, inventory):
    check_inputs(data, cpu, primary, inventory, "peer_check", "stream")
    peer_counts(data)


def peer_counts(data):
    require(data["ok"] is True and data["stage"] == "done" and type(data["exit"]) is int and data["exit"] == 0
            and data["completed"] == data["attempt"] == data["connections"] == 12288 and data["payload_B"] == 65536
            and data["receiver"] == {"accepted": 12288, "handshake_ok": 12288, "handler_errors": 0}
            and "error" not in data and "socks_rep" not in data, "incomplete Linux peer exercise")


def history(data, cpu, primary, inventory):
    check_inputs(data, cpu, primary, inventory, "history_series", "history")
    history_counts(data)


def history_counts(data):
    require(data["ok"] is True and type(data["exit"]) is int and data["exit"] == 0 and data["reopened"] is True
            and data["completed"] == data["pairs"] == 2048 and data["baseline_B"] == 5
            and data["expected"] == 11264 and data["first"] == data["second"] == [11264, 11264]
            and "error" not in data, "incomplete Linux history exercise")


def association(data, cpu, primary, inventory):
    check_inputs(data, cpu, primary, inventory, "association_check", "udp")
    association_cases(data, False)


def sharing_under_load(data, cpu, primary, inventory):
    check_inputs(data, cpu, primary, inventory, "association_check", "association_load", "udp_perf")
    association_cases(data, True)


def group_datagrams(data, cpu, primary, inventory):
    check_inputs(data, cpu, primary, inventory, "group_datagrams", "udp")
    require(data["ok"] is True and data["stage"] == "done" and type(data["exit"]) is int and data["exit"] == 0
            and not data.get("prototype") and not data.get("instrumented")
            and data["quotas_B"] == {"alpha": 32, "beta": 64} and data["tx_B"] == data["rx_B"] == 48
            and data["rejected"] == 2 and len(data["rows"]) == 4, "incomplete UDP group budget check")
    expected = (("warm", 12, 12, 2, 2), ("parallel", 32, 40, 4, 4),
                ("alpha_denied", 32, 64, 4, 6), ("restart", 32, 64, 4, 6))
    for row, (stage, first, second, n, m) in zip(data["rows"], expected):
        require(row["stage"] == stage and row["used_B"] == {"alpha": first, "beta": second}
                and row["global_B"] == first + second and row["gateway_B"] == {"alpha": first//2, "beta": second//2}
                and row["packets"] == {"alpha": n, "beta": m}, "UDP group or gateway counters disagree")


def association_cases(data, churn):
    expected = set(itertools.product(("control", "datagram", "both"), (False, True), (False, True)))
    require(data["ok"] is True and data["stage"] == "done" and type(data["exit"]) is int and data["exit"] == 0
            and data.get("churn", False) is churn and len(data["cases"]) == len(expected)
            and not data.get("prototype") and not data.get("instrumented"),
            "wrong UDP ownership test")
    for row in data["cases"]:
        key = row["shared"], row["pending_reply"], row["limited"]
        require(key in expected and type(row["pending_reply"]) is bool and type(row["limited"]) is bool
                and row["closed"] is True and row["confirmed_before"] == 2 and row["delivered_after"] == 0
                and row.get("child_exits", 0) == (96 if churn else 0)
                and row["charged_delta"] == (4 if row["limited"] and row["pending_reply"] else 0),
                "inconsistent UDP ownership result")
        expected.remove(key)


def association_load(data, cpu, primary, inventory):
    """Keep failures in the record and reject summaries that count unsent requests as replies."""
    check_inputs(data, cpu, primary, inventory, "association_load", "udp_perf")
    expected = set(itertools.product((0, 1024, 4096), (False, True)))
    require(data["stage"] == "done" and type(data["exit"]) is int and data["nofile"] == 8192
            and data["connections"] == 8 and data["rounds"] == 12 and len(data["cases"]) == len(expected)
            and not data.get("prototype") and not data.get("instrumented"), "invalid descriptor load control")
    success = True
    for row in data["cases"]:
        case = row["added_fds"], row["churn"]
        require(case in expected and type(case[0]) is int and type(case[1]) is bool
                and row["child_exits"] == (96 if row["churn"] else 0)
                and type(row["sent"]) is int and row["sent"] in range(8, 97, 8)
                and type(row["received"]) is int and row["sent"] - 8 <= row["received"] <= row["sent"]
                and len(set(row["closed"])) == len(row["closed"])
                and all(type(slot) is int and 0 <= slot < 8 for slot in row["closed"])
                and type(row["elapsed_ns"]) is int and row["elapsed_ns"] > 0, "invalid descriptor load row")
        expected.remove(case)
        success &= row["sent"] == row["received"] == 96 and not row["closed"]
    require(data["ok"] is success and data["exit"] == int(not success), "incorrect descriptor load outcome")


def quota_wait(data, cpu, primary, inventory):
    """A diagnostic ELF must be identified separately from the six release programs."""
    build = data["test_build"]
    writer, manifest = "crates/flow-history/src/budget.rs", "linux/flowd/Cargo.toml"
    expected = collection.tool_sources({k: v["sha256"] for k, v in inventory.items()})
    require(data.get("instrumented") is True and data.get("prototype") is True
            and data["offline"] is True and data["synthetic"] is True and data["uid"] == 10001
            and build["inputs"] == expected and set(build["changes"]) == {writer, manifest}
            and all(re.fullmatch("[a-f0-9]{64}", v) and expected[k] != v for k, v in build["changes"].items())
            and re.fullmatch("[a-f0-9]{64}", build["sha256"]) and build["sha256"] != primary["sha256"]["flowd"],
            "quota test build must be distinct and use the measured sources")
    instrumented = {**primary, "sha256": {**primary["sha256"], "flowd": build["sha256"]}}
    check_inputs(data, cpu, instrumented, inventory, "association_quota", "association_check")
    quota_wait_cases(data)


def quota_wait_cases(data):
    expected = set(itertools.product(("upload", "download"), ("none", "control", "datagram")))
    require(data["stage"] == "done" and data["ok"] is True and type(data["exit"]) is int and data["exit"] == 0
            and data["journal"] == "delete" and data["payload_B"] == 4 and data["followup_payload_B"] == 15
            and len(data["cases"]) == len(expected), "incomplete quota handoff check")
    for row in data["cases"]:
        case = row["direction"], row["shared"]
        returning = row["direction"] == "download"
        shared = row["shared"] != "none"
        base = 14 if returning else 10
        require(case in expected and row["writer_pending"] is True and row["duplicate_ack"] is shared
                and type(row["before_commit_us"]) is int and 0 <= row["before_commit_us"] < 200_000
                and all(type(row[k]) is int for k in ("gateway_held", "gateway_followup", "client_held"))
                and row["admission_B"] == 4 and row["used_before_B"] == base and row["used_after_B"] == base + 4
                and row["followup_B"] == (0 if shared else 30)
                and row["reopened_B"] == (base + 4 if shared else 48)
                and row["gateway_held"] == int(returning or not shared)
                and row["client_held"] == row["gateway_followup"] == int(not shared)
                and row["gateway_packets"] == 1 + row["gateway_followup"] + row["gateway_held"],
                "inconsistent quota handoff result")
        expected.remove(case)


def queue_units(data, cpu, inventory):
    files = ("identity.rs", "identity/association.rs", "identity/association/tests.rs",
             "relay.rs", "relay/datagram.rs")
    keys = ["linux/flowd/src/" + path for path in files]
    tests = data["tests"]
    required = {"delayed_follower_cannot_replenish_the_entry_budget",
                "delayed_follower_rescans_new_holder_with_the_original_budget",
                "stop_wakes_a_thread_waiting_for_a_slot", "permission_denial_never_skips_an_unverified_process",
                "a_second_process_invalidates_only_the_socket_it_shares", "fresh_arrivals_cannot_starve_rechecks"}
    require(data["arch"] == cpu and data["emulated"] is (cpu == "amd64")
            and data["sources"] == {k: inventory[k]["sha256"] for k in keys}
            and type(data["exit"]) is int and data["exit"] == 0
            and data["repeats"] == len(data["results"]) == 20
            and len(tests) == len(set(tests)) >= 15 and required <= set(tests)
            and all(line.startswith(f"test result: ok. {len(tests)} passed; 0 failed; 0 ignored;")
                    for line in data["results"]), "incomplete owner queue test evidence")


def verifier_tests(data, report, inventory):
    """Local negative controls are neither hosted Actions nor physical device tests."""
    expected = {"report-tap": "test_tap_fixture_cannot_pass_on_restoration_alone",
                "report-archive": "test_archived_failure_cannot_disappear_or_borrow_current_programs",
                "report-repeat": "test_repeat_cannot_point_to_an_identical_scenario_from_another_build",
                "report-device": "test_verified_status_needs_a_successful_physical_observation",
                "report-privacy": "test_no_unsafe_text_or_script_interpolation",
                "report-resources": "test_resource_totals_need_matching_process_counters"}
    paths = [f"Scripts/reports/{name}.py" for name in ("network", "controls", "generate", "metrics",
                                                    "test_runner", "test_reports", "test_resources")]
    proof = {r["id"]: r for r in report["tests"] if r.get("source") == "supporting/report-guards.json"}
    checks = data["checks"]
    require(len(checks) == len(expected) and {r["id"] for r in checks} == proof.keys() == expected.keys()
            and data["sources"] == {p: inventory[p]["sha256"] for p in paths},
            "incomplete report verifier controls")
    for check in checks:
        key = check["id"]
        row = proof[key]
        module = "test_reports.ReportTests" if key in ("report-device", "report-privacy") else "test_runner.NativeRunnerTests"
        cases = [expected[key]]
        if key == "report-resources":
            cases.extend(["test_idle_process_totals", "test_relay_bulk_latency_and_standby",
                          "test_swift_selection_and_each_traffic_mode", "test_tcp_aggregate_clock_resolution",
                          "test_udp_checks_each_process_clock_before_combining"])
        require(check["test"] == module + "." + expected[key] and check["cases"] == cases
                and check["passed"] == len(cases) and check["exit"] == 0
                and stamp(check["start"]) <= stamp(report["date"]) + 1 and row.get("series") == "report-guards"
                and row["platform"] == "CI" and not row.get("physical") and row["result"] == "pass" and row["exit"] == 0
                and row["checks"] == [*(name + " ... ok" for name in cases), check["start"]],
                "report verifier receipt does not match the test")


def client_outcome(data, installed):
    """A closed test pipe alone cannot identify the child exit status."""
    completed = data["completed"]
    require(data["repetitions"] == 100 and type(completed) is int and 0 <= completed <= 100
            and type(data.get("attempt")) is int,
            "invalid handoff count")
    if installed:
        require(data.get("installed", True) is True and data.get("original_B", 0) == 6 * completed
                and data.get("unknown_B", 0) == 11 * completed, "incorrect handoff accounting")
    else:
        require(data.get("installed") is False and not ({"original_B", "unknown_B", "ipc", "version"} & data.keys()),
                "application data in a standalone client control")
    if data["ok"] is True:
        require(data["stage"] == "done" and data["attempt"] == completed == 100
                and not ({"error", "child_exit", "child_phase"} & data.keys()), "incomplete client control")
        return "pass"
    require(data["ok"] is False and data["stage"] == "monitor" and data["attempt"] == completed + 1 <= 100
            and data["error"] == "ClientExit" and data["child_phase"] == "payload"
            and type(data["child_exit"]) is int and data["child_exit"] == -11,
            "invalid failed client control")
    return "fail"


def client_profile(key):
    wrapper = re.fullmatch(r"handoff-(default|explicit|temporary)-(installed|standalone)", key)
    if wrapper:
        mode, setup = wrapper.groups()
        require(mode != "temporary" or setup == "standalone", "temporary driver requires the direct fixture")
        driver = {"default": "native", "explicit": "explicit", "temporary": "binfmt"}[mode]
        return driver, setup == "installed", False, mode == "temporary"
    match = re.fullmatch(r"tcp-client-(control-|baseline-|temphome-)?(binfmt|explicit|native)-([123])", key)
    require(match is not None, "invalid client control ID")
    group, driver, repeat = match.groups()
    require(group in (None, "control-") or driver == "binfmt", "unexpected auxiliary client driver")
    require(driver != "native" or repeat == "1", "unexpected native repeat")
    return driver, group in (None, "baseline-"), group == "baseline-", group == "temphome-"


def clients(directory, report, inventory, load):
    file = "supporting/client-controls.json"
    data = load(file)
    environments = load("supporting/environments.json")["images"]
    packages = {v["name"]: v["sha256"] for v in report["artifacts"]}
    images = {v["arch"]: v["image_sha256"] for v in environments
              if v["role"] == "package" and v["release"] == "13"}
    tests = {r["id"]: r for r in report["tests"] if r.get("source") == file}
    expected = {f"tcp-client-{prefix}{driver}-{n}" for prefix in ("", "control-")
                for driver in ("native", "binfmt", "explicit") for n in range(1, 2 if driver == "native" else 4)}
    expected.update(f"tcp-client-{prefix}-binfmt-{n}" for prefix in ("baseline", "temphome") for n in range(1, 4))
    scripts = {f"handoff-{mode}-{setup}" for mode in ("default", "explicit") for setup in ("installed", "standalone")}
    scripts.add("handoff-temporary-standalone")
    archived = load("supporting/earlier-06.json")
    require(data["cases"].keys() == expected and data["script_checks"].keys() == scripts
            and tests.keys() == expected | scripts and data["binfmt_version"] == "7.0.0"
            and re.fullmatch("[0-9a-f]{64}", data["binfmt_sha256"]), "incomplete Debian client controls")
    for key, raw in {**data["cases"], **data["script_checks"]}.items():
        row = tests[key]
        driver, installed, prior, private_home = client_profile(key)
        cpu = "arm64" if driver == "native" else "amd64"
        script = "ownership" if installed else "client_control"
        sources = {f"linux/integration/{name}.py" for name in (script, "ownership", "proxy")}
        if key in scripts:
            sources.add("linux/integration/handoff-driver.sh")
        require(raw.get("public_driver", False) is (key in scripts)
                and row["series"] == ("handoff-driver" if key in scripts else "client-controls"),
                "mismatched Debian client reproduction command")
        result = raw["data"]
        runtime = {"native": "native", "binfmt": "Colima binfmt 7", "explicit": "QEMU 10.2.1"}[driver]
        require(raw["driver"] == row["driver"] == driver and raw["arch"] == cpu and raw["runtime"] == runtime
                and raw.get("older", False) is row.get("earlier", False) is prior
                and raw.get("temporary_home", False) is row.get("temporary_home", False) is private_home
                and raw["image_sha256"] == images[cpu] and raw["script_sha256"] == {p: inventory[p]["sha256"] for p in sources}
                and result["script_sha256"] == raw["script_sha256"][f"linux/integration/{script}.py"]
                and result["generator_arch"] == ("aarch64" if cpu == "arm64" else "x86_64")
                and raw["qemu_sha256"] == (collection.QEMU if cpu == "amd64" and (installed or driver == "explicit") else None),
                "wrong client control inputs")
        name = f"flow_{report['versions']['linux']}_{cpu}.deb" if installed else None
        package_set = archived["packages"] if prior else packages
        programs = archived["binaries"][cpu] if prior else collection.applications(directory, "linux", cpu)
        require(row["installed"] is installed and raw["package"] == name
                and raw["package_sha256"] == (package_set[name] if installed else None)
                and raw["sha256"] == (programs if installed else {})
                and (not installed or (result["version"] == report["versions"]["linux"]
                                      and result["ipc"] == {"major": 1, "minor": 5})),
                "mismatched Debian client package")
        outcome = client_outcome(result, installed)
        require(row["platform"] == "Linux" and row["container"] is True and row["emulated"] is (cpu == "amd64")
                and row["arch"] == ("arm64" if cpu == "arm64" else "x86_64") and row["result"] == outcome
                and type(raw["exit"]) is int and type(row["exit"]) is int and row["exit"] == raw["exit"] == int(outcome == "fail")
                and row["checks"] == [raw["start"], "completed " + str(result["completed"]), "image " + raw["image_sha256"]]
                and row["seconds"] == raw["wall_s"] > 0
                and stamp(raw["start"]) + raw["wall_s"] <= stamp(report["date"])+1,
                "incorrect client control result")


def desktop_checks(data, focus):
    """A general desktop success line cannot replace per-backend and AT-SPI checks."""
    atspi = ("PASS: AT-SPI names, X11 keyboard navigation, upload to panel and back, panel close" if focus
             else "PASS: AT-SPI names, X11 keyboard navigation, focus restoration and panel close")
    expected = ["PASS: GTK X11 en session", "PASS: GTK X11 ru session", "PASS: GTK Wayland en scale 1 session",
                "PASS: GTK Wayland ru scale 2 session",
                "PASS: Secret Service rollback, superseded import, replacement and temporary profiles",
                atspi, atspi, "PASS: native desktop"]
    checks = data["checks"]
    require(len(checks) == 12 and [v for v in checks if v.startswith("PASS:")] == expected
            and sum(v.startswith("test result: ok. 1 passed; 0 failed; 0 ignored;") for v in checks) == 4,
            "incomplete desktop checks")


def desktops(directory, report, load):
    file = "supporting/desktop-controls.json"
    data = load(file)
    revisions = load("supporting/linux-repeats.json")["fixture_sha256"]
    tests = {t["id"]: t for t in report["tests"] if t.get("source") == file}
    tree = data["tree"]
    require(tree["passed"] == len(set(tree["tests"])) == len(tree["tests"]) == 5
            and tree["changes"] == revisions["after"] and tree["exit"] == 0
            and tests["atspi-tree"]["checks"] == tree["tests"] and tests["atspi-tree"]["platform"] == "macOS",
            "invalid AT-SPI tree control")
    expected = {f"atspi-{n}-{cpu}" for n in (1, 2) for cpu in ("arm64", "amd64")}
    newer = {"focus-" + key for key in expected}
    require(set(data["desktop"]) == expected and set(data["focus"]) == newer
            and tests.keys() == expected | newer | {"atspi-tree"}, "incomplete AT-SPI repeat sets")
    for key, raw in {**data["desktop"], **data["focus"]}.items():
        cpu = key.rsplit("-", 1)[-1]
        emulated = cpu == "amd64"
        focus = key in newer
        row = tests[key]
        binaries = collection.applications(directory, "linux", cpu)
        desktop_checks(raw, focus)
        require(raw["arch"] == cpu and row["arch"] == ("x86_64" if emulated else cpu)
                and row["platform"] == "Linux" and row["emulated"] is raw["emulated"] is emulated
                and row["container"] is True and row["checks"] == raw["checks"] and row["warnings"] == raw["warnings"]
                and row["sha256"] == raw["sha256"] == {k: binaries[k] for k in ("flow", "flowctl", "flowd")}
                and raw["script_sha256"] == revisions["focus" if focus else "after"]
                and raw["both_arch_wall_s"] > 0 and stamp(raw["start"]) + raw["both_arch_wall_s"] <= stamp(report["date"])+1
                and (not focus or raw["tree"] == tree["tests"]), "mismatched GTK programs or driver")
    require(all(t["result"] == "pass" and t["exit"] == 0 and not t.get("physical") for t in tests.values()),
            "invalid AT-SPI result")


def native_job(name, data, cpu, version, binaries, tools):
    """Check a native Docker run independently of the Colima comparison protocol."""
    collection.scenario(name, data)
    arch = {"arm64": "aarch64", "amd64": "x86_64"}[cpu]
    mode = name.split("-", 1)[1]
    expected = {"flowctl", "flowd", "sing-box", "xray"}
    if mode in ("gtk", "idle"):
        expected.add("flow")
    require(data["arch"] == data["generator_arch"] == arch and data["emulated"] is False
            and data["execution"] == "native (operator supplied)" and data["version"] == version
            and data["sha256"] == {k: binaries[k] for k in expected}, "wrong native application")
    if mode in ("gtk", "database"):
        require(data["test_sha256"] == tools[mode]["sha256"], "wrong native test binary")
    else:
        require(data["ipc"] == {"major": 1, "minor": 5} and data["package_version"] == version,
                "wrong native service version")
    if mode == "database":
        require(data["settings"].get("api") == "compare_range" and data["settings"]["arch"] == arch,
                "wrong native SQLite API")
    if mode == "stream":
        require(data.get("stage") == "done" and data.get("receiver") ==
                dict(accepted=1314, handshake_ok=1314, handler_errors=0), "missing native TCP handshake checks")


def native(directory, report, receipt, inventory):
    """Rehearsal of the installed-package entry point in a native ARM64 container."""
    import runner
    rows = receipt["jobs"]
    cases = runner.workloads("arm64")
    require(len(rows) == len(cases) and {r["name"] for r in rows} == cases, "missing native entry point")
    deb, = [a for a in report["artifacts"] if a["name"] == f"flow_{report['versions']['linux']}_arm64.deb"]
    images = json.loads((directory / "supporting/environments.json").read_bytes())["images"]
    image, = [v for v in images if v["role"] == "package" and v["arch"] == "arm64"
              and v["os"] == "ubuntu" and v["release"] == "24.04"]
    binaries = collection.applications(directory, "linux", "arm64")
    tools = json.loads((directory / "supporting/linux-benchmarks.json").read_bytes())["programs"]["arm64"]
    info = receipt["inputs"]
    expected = {key: binaries[key] for key in ("flowctl", "flow", "flowd", "sing-box", "xray")}
    expected.update({key: tools[key]["sha256"] for key in ("database", "gtk")})
    require(info["program_sha256"] == expected and info["package_sha256"] == deb["sha256"]
            and info["script_sha256"] == {k: inventory[k]["sha256"] for k in runner.SOURCES},
            "native input inventory mismatch")
    scheduled = []
    paths = {}
    for row in rows:
        name = row["name"]
        path = "supporting/native-" + name + ".json"
        require(report["input_sha256"].get(path) == row["sha256"] and row["inputs_sha256"] == collection.digest(info)
                and row["image_sha256"] == image["image_sha256"] and type(row["exit"]) is int and row["exit"] == 0,
                "unverified native measurement input")
        paths[name] = directory / path
        start = stamp(row["start"])
        scheduled.append((start, start + row["wall_s"]))
    require(runner.samples(paths, "arm64", report["versions"], info) ==
            {row["name"] + ".json":row["sha256"] for row in rows}, "native run digest mismatch")
    return scheduled


def check(directory, report):
    def load(name):
        require(name in inputs, "missing control data: " + name)
        return json.loads((directory / name).read_bytes())

    def included(*names):
        prefixes = tuple(f"supporting/{name}-" for name in names)
        return any(key.startswith(prefixes) for key in inputs)

    def linked(name, cpu):
        rows = [r for r in report["tests"] if r.get("source") == name]
        require(len(rows) == 1 and rows[0]["platform"] == "Linux" and rows[0]["container"] is True
                and rows[0]["arch"] == ("arm64" if cpu == "arm64" else "x86_64")
                and rows[0]["emulated"] is (cpu == "amd64"), "missing or mismatched Linux control: " + name)
        return rows[0]

    inputs = report.get("input_sha256", {})
    inventory = report.get("source", {}).get("inventory", {})
    scheduled = []
    owner_checks = {"fd-load": association_load, "quota-wait": quota_wait,
                    "fd-share": sharing_under_load, "group-udp": group_datagrams}
    checks = {"peer-check": peer, "history-series": history, "association": association, **owner_checks}
    guards = "supporting/report-guards.json"
    if (guards not in inputs and "supporting/client-controls.json" not in inputs and "supporting/desktop-controls.json" not in inputs
            and not included("proxy-cancellation", "native", "queue-unit", "pressure", *checks)):
        return scheduled
    require(report["kind"] == "local", "unexpected CI control data")
    if guards in inputs:
        verifier_tests(load(guards), report, inventory)
    if "supporting/client-controls.json" in inputs:
        clients(directory, report, inventory, load)
    if "supporting/desktop-controls.json" in inputs:
        desktops(directory, report, load)
    if included("queue-unit", "pressure", *owner_checks):
        required = ("association", "queue-unit", *owner_checks)
        require(all(f"supporting/{key}-{cpu}.json" in inputs for key in required for cpu in ("arm64", "amd64"))
                and included("pressure"), "incomplete owner checks across architectures")
        for cpu in ("arm64", "amd64"):
            path = f"supporting/queue-unit-{cpu}.json"
            data = load(path)
            queue_units(data, cpu, inventory)
            proof = linked(path, cpu)
            require(proof["checks"] == data["tests"] and proof["result"] == "pass" and proof["exit"] == 0,
                    "inconsistent owner queue test record")
        expected = {f"supporting/pressure-r{n}-{cpu}.json" for cpu in ("arm64", "amd64") for n in range(1, 10)}
        require(expected == {p for p in inputs if p.startswith("supporting/pressure-")},
                "incomplete descriptor load repeats")
        for cpu in ("arm64", "amd64"):
            first = load(f"supporting/fd-load-{cpu}.json")
            end = stamp(first["start"]) + first["wall_s"]
            primary = load(f"raw/{cpu}-profile.json")
            for n in range(1, 10):
                path = f"supporting/pressure-r{n}-{cpu}.json"
                row = load(path)
                association_load(row, cpu, primary, inventory)
                start = stamp(row["start"])
                require(start >= end - .005 and row["wall_s"] > 0, "overlapping descriptor load repeats")
                end = start + row["wall_s"]
                proof = linked(path, cpu)
                require(proof["repeat_of"] == "fd-load-" + cpu and proof["exit"] == row["exit"]
                        and proof["seconds"] == round(row["wall_s"], 3)
                        and proof["result"] == ("pass" if row["ok"] else "fail"),
                        "wrong descriptor load repeat outcome")
                scheduled.append((start, end))
    if included("proxy-cancellation"):
        for arch in ("arm64", "x86_64"):
            data = load(f"supporting/proxy-cancellation-{arch}.json")
            bom = load(f"inventories/mac-{arch}.cdx.json")
            policy, = [item["hashes"][0]["content"] for item in bom["components"] if item["name"] == "flow-policy"]
            cancellation(data, arch, collection.applications(directory, "mac", arch), policy, inventory)
            scheduled.append((stamp(data["start"]), stamp(data["finished"])))
    for key, validate in checks.items():
        if not included(key):
            continue
        for cpu in ("arm64", "amd64"):
            path = f"supporting/{key}-{cpu}.json"
            data = load(path)
            validate(data, cpu, load(f"raw/{cpu}-profile.json"), inventory)
            if key in owner_checks:
                proof = linked(path, cpu)
                require(proof["exit"] == data["exit"] and proof["seconds"] == round(data["wall_s"], 3)
                        and proof["result"] == ("pass" if data["ok"] else "fail")
                        and proof.get("instrumented", False) is (validate is quota_wait),
                        "wrong control record for the tested binary")
            start = stamp(data["start"])
            require(0 < data["wall_s"] and start + data["wall_s"] <= stamp(report["date"]) + 1,
                    "invalid functional check time")
            # This functional stress test can overlap the Mac cancellation
            # tests; neither is part of the timed performance experiment.
            for step in report["collection"]["steps"] + report["collection"].get("other_attempts", []):
                when = stamp(step["start"])
                require(when + step["wall_s"] <= start or start + data["wall_s"] <= when,
                        "stress test during primary measurements")
    if included("native"):
        scheduled.extend(native(directory, report, load("supporting/native-entry.json"), inventory))
    return scheduled
