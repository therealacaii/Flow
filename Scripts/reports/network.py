"""Reconcile Linux exit status, restoration and independent TAP evidence as distinct results."""
import json
import re
from collections import Counter

import metrics
from collection import digest, require, stamp


SOURCE = "supporting/linux-scenarios.json"
REPEATS = "supporting/linux-repeats.json"
# Pin the assignments, not their outcomes. A new suite needs a new profile.
PROFILES = {
    "linux-v1": (132, "7d598e4d7a222c870f29f44877b75dd14c61432b7de8e40fe6462c9f5f58d4a0"),
    "watch-v1": (29, "0e04f1a606e5a180500406f68ba10cd1ac48714e7d9aa2844aeafabc732e4e35"),
}
RESTORED = "PASS: original links, resolver file, firewall and route policy restored"
CONTROL = "PASS: both UDP controls arrived; no unauthorized plain TCP or UDP observed with the filter installed"
STRICT = "PASS: TAP saw no unauthorized plain TCP or UDP from request to offline"
DIRECT = "Timing: strict request-to-offline criterion FAILED; pre-filter LLMNR ms: "
WITHDRAWN = "Timing: filter removal request to subscription "
# Match the network observer selection in linux/integration/tunnel.py. Loss
# fixtures deliberately remove the guard and measure status withdrawal.
LOSS = {"lost", "lost-active", "lost-before", "lost-retry"}
NO_TAP = LOSS | {"cancel", "deny", "expect-unavailable", "cancel-watch", "crash-watch", "old-helper"}


def observation(raw):
    """Zero exit on a phase check need not satisfy the stricter time interval."""
    code = raw["exit"]
    lines = raw.get("checks", [])
    times = raw["timing"]
    tunnel = raw["case"][0] == "tunnel"
    require(type(code) is int and (code != 0 or lines), "missing Linux exit or checks")
    restored, controls, strict = (key in lines for key in (RESTORED, CONTROL, STRICT))
    failures = [line for line in times if "criterion FAILED" in line]
    require(not (restored or controls or strict or failures) or tunnel, "inconsistent tunnel evidence")
    require(not tunnel or code or restored, "missing network restoration check")
    require(not strict or controls, "strict result without TAP controls")
    flags = set(raw["case"][2:])
    if tunnel and code == 0:
        require(controls == flags.isdisjoint(NO_TAP), "missing or unexpected TAP controls for this scenario")
    require(not controls or bool(failures) != strict, "missing or contradictory TAP interval")
    if controls:
        require(any(re.fullmatch(r"Timing: UDP control rejected with EPERM \d+(?:\.\d+)? ms after request", s)
                    for s in times),
                "missing blocked UDP control")
    packets = []
    if failures:
        require(len(failures) == 1 and failures[0].startswith(DIRECT), "unknown strict failure")
        packets = [float(value) for value in failures[0][len(DIRECT):].split(", ")]
        absent = [float(match[1]) for line in times
                  if (match := re.search(r"\blast_absent_query=(\d+(?:\.\d+)?)\b", line))]
        require(len(absent) == 1 and all(0 <= t < absent[0] for t in packets),
                "unconfirmed pre-filter observation")
    delays = [s for s in times if s.startswith(WITHDRAWN)]
    require(len(delays) <= 1, "duplicate withdrawal measurement")
    if tunnel and code == 0:
        require(bool(delays) == bool(flags & LOSS), "missing or unexpected status withdrawal measurement")
    delay = None
    if delays:
        match = re.fullmatch(r"(\d+(?:\.\d+)?) ms", delays[0][len(WITHDRAWN):])
        require(tunnel and match, "invalid IPC withdrawal time")
        delay = float(match[1])
    return dict(result="fail" if code else "partial" if failures else "pass",
                tunnel=tunnel, restored=restored, controls=controls, strict=strict,
                before_filter_ms=packets, withdrawal_ms=delay)


def reconcile(group, tests, prefix, deadline):
    raw = group["cases"]
    size, expected = PROFILES[group["profile"]]
    require(len(raw) == size and digest({key: r["case"] for key, r in raw.items()}) == expected,
            "unexpected network matrix")
    series = group["series"]
    require({prefix + key for key in raw} ==
            {key for key, v in tests.items() if v.get("series") == series and "scenario" in v},
            "unaccounted Linux scenario")
    results = {}
    platforms = {}
    for key, case in raw.items():
        row = tests[prefix + key]
        arch = "x86_64" if any("amd64" in part for part in case["case"]) else "arm64"
        result = observation(case)
        require(row["scenario"] == case["case"] and row["platform"] == "Linux" and row["arch"] == arch
                and row["container"] is True and row["emulated"] is (arch == "x86_64")
                and row.get("source") == SOURCE and not row.get("earlier") and not row.get("repeat_of")
                and row["started_utc"] == case["started_utc"] and row["seconds"] == case["seconds"] > 0
                and stamp(case["started_utc"]) + case["seconds"] <= deadline + 1
                and type(row["exit"]) is int and row["exit"] == case["exit"] and row["result"] == result["result"]
                and row["timing"] == case["timing"] and row["checks"] == case.get("checks", [])
                and row.get("warnings", []) == case.get("warnings", []), "Linux record differs from fixture: " + key)
        results[row["id"]] = result
        platforms.setdefault(arch, []).append(row)
    return dict(series=series, profile=group["profile"], count=len(raw),
                zero_exit=sum(v["exit"] == 0 for v in raw.values()),
                outcomes=dict(Counter(v["result"] for v in results.values())),
                **{k: sum(v[k] for v in results.values()) for k in ("tunnel", "restored", "controls", "strict")},
                before_filter_ms={k: v["before_filter_ms"] for k, v in results.items() if v["before_filter_ms"]},
                withdrawal_ms=metrics.summary([v["withdrawal_ms"] for v in results.values() if v["withdrawal_ms"] is not None]),
                platforms={arch: dict(count=len(rows), seconds=round(sum(r["seconds"] for r in rows), 3),
                                      zero_exit=sum(r["exit"] == 0 for r in rows))
                           for arch, rows in platforms.items()})


def verify(directory, report):
    archives = {match[1] for path in report["input_sha256"]
                if (match := re.match(r"supporting/(earlier-\d+)(?:-|\.)", path))}
    if SOURCE not in report["input_sha256"]:
        require("primary_linux_series" not in report and "network" not in report
                and REPEATS not in report["input_sha256"] and not archives, "missing Linux evidence")
        return
    data = json.loads((directory / SOURCE).read_bytes())
    primary = report.get("primary_linux_series")
    require(report["kind"] == "local" and data["schema"] == 1 and primary
            and primary == data["primary"]["series"] != data["watch"]["series"]
            and data["primary"]["profile"] == "linux-v1" and data["watch"]["profile"] == "watch-v1",
            "incorrect network study")
    packages = {a["name"]: a["sha256"] for a in report["artifacts"] if a["platform"] == "Linux"}
    require(packages and packages == data["primary"]["packages"] == data["watch"]["packages"],
            "network suite ran on different packages")
    tests = {row["id"]: row for row in report["tests"]}
    end = stamp(report["date"])
    expected = {key: reconcile(data[key], tests, prefix, end) for key, prefix in (("primary", ""), ("watch", "watch-"))}
    require(digest(expected) == digest(report["network"]), "network summary disagrees with observations")
    if REPEATS in report["input_sha256"]:
        copies = json.loads((directory / REPEATS).read_bytes())
        require(copies["series"] == primary and copies["packages"] == packages, "different Linux repeat inputs")
        verify_drivers(copies, tests, report["source"]["inventory"])
        from collection import applications
        binaries = applications(directory, "linux", "amd64")
        repeats(copies["attempts"], tests, binaries, primary)
    for tag in archives:
        archived(directory, report, tag, tests, packages, end)


def verify_drivers(copies, tests, inventory):
    """Distinguish same-fixture repeats from rechecks that changed only a diagnostic script."""
    scenarios = {key for key, raw in copies["attempts"].items() if "case" in raw}
    if "fixture_sha256" not in copies and "drivers" not in copies:
        require(not any("fixture_revision" in tests[k] for k in scenarios), "missing repeat fixture inventory")
        return
    before = copies["fixture_sha256"]["before"]
    after = copies["fixture_sha256"]["after"]
    latest = copies["fixture_sha256"].get("focus", after)
    if "focus" in copies["fixture_sha256"]:
        require(latest.keys() == after.keys()
                and {k for k in after if after[k] != latest[k]} == {"linux/integration/accessibility.py"}
                and re.fullmatch(r"[a-f0-9]{64}", after["linux/integration/accessibility.py"]),
                "unexpected script change in follow-up focus check")
    require(before and before.keys() <= after.keys() and all(
        re.fullmatch(r"[a-f0-9]{64}", digest) and digest != after[key] for key, digest in before.items())
        and all(key.startswith("linux/integration/") and inventory[key]["sha256"] == digest
                for key, digest in latest.items()), "incorrect repeat fixture sources")
    labels = copies["drivers"]
    require(labels.keys() == scenarios and set(labels.values()) == {"original", "revised"}
            and all(tests[k].get("fixture_revision") == v for k, v in labels.items()),
            "inconsistent repeat fixture labels")


def archived(directory, report, tag, tests, packages, end):
    """Compare archived failures with their own packages, independent of the current run."""
    def load(suffix):
        name = f"supporting/{tag}{suffix}.json"
        require(name in report["input_sha256"], "missing archived evidence: " + name)
        return json.loads((directory / name).read_bytes())

    proof = load("")
    scenarios = load("-linux-scenarios")
    reruns = load("-linux-repeats")
    old = {r["id"]: r for r in proof["tests"]}
    require(len(old) == len(proof["tests"]) and proof["series"] != report["primary_linux_series"]
            and proof["series"] == scenarios["primary"]["series"] == reruns["series"]
            and scenarios["watch"]["series"] != scenarios["primary"]["series"]
            and proof["packages"].keys() == packages.keys() and proof["packages"] != packages
            and proof["packages"] == scenarios["primary"]["packages"] == scenarios["watch"]["packages"]
            == reruns["packages"], "mixed or reused network builds")
    before = {k: reconcile(scenarios[k], old, prefix, end) for k, prefix in (("primary", ""), ("watch", "watch-"))}
    require(digest(before) == digest(proof["network"]), "different archived network summary")
    repeats(reruns["attempts"], old, proof["binaries"]["amd64"], proof["series"])
    for key, row in old.items():
        replay = row.get("source") == REPEATS
        current = tests.get(key if replay else tag + "-" + key)
        if current is None and not replay and row["result"] == "pass":
            continue
        require(current and current.get("earlier") is True
                and current["source"] == f"supporting/{tag}-linux-{'repeats' if replay else 'scenarios'}.json"
                and all(current.get(k) == row.get(k) for k in (
                    "series", "platform", "arch", "emulated", "scenario", "seconds", "checks",
                    "timing", "result", "exit", "started_utc", "observed", "expected", "limits"))
                and current.get("repeat_of") == (tag + "-" + row["repeat_of"] if "repeat_of" in row else None),
                "archived failure or replay was dropped or relabeled: " + key)
    sources = proof["udp_sources"]
    expected = {f"{tag}-{pattern.format(cpu)}.json" for pattern in ("{}-udp-perf", "udp-tail-{}", "udp-delivery-{}", "fd-load-{}")
                for cpu in ("arm64", "amd64")}
    require(set(sources) == expected, "missing archived UDP control")
    from collection import applications
    for name, sha256 in sources.items():
        require(report["input_sha256"].get("supporting/" + name) == sha256, "archived UDP checksum mismatch")
        cpu = "amd64" if "amd64" in name else "arm64"
        original = proof["binaries"][cpu]
        binary = applications(directory, "linux", cpu)
        raw = json.loads((directory / "supporting" / name).read_bytes())
        # Primary measurements use machine names; the supplemental drivers
        # record the package architecture alongside the generator machine.
        arch = {"amd64": "x86_64", "arm64": "aarch64"}[cpu] if name.endswith("-udp-perf.json") else cpu
        require(original.keys() == binary.keys() and {k for k in binary if original[k] != binary[k]} == {"flowd"}
                and raw["arch"] == arch and raw["emulated"] is (cpu == "amd64")
                and not raw.get("prototype") and not raw.get("instrumented")
                and all(raw["sha256"][key] == original[key] for key in ("flowd", "flowctl", "sing-box", "xray")),
                "archived UDP program or architecture mismatch")
        key = name[len(tag)+1:-5]
        result = archived_udp_result(directory, report, cpu, key, raw)
        expected_id = tag + ("-" if key.startswith("fd-load-") else "-bench-") + key
        matching = [r for r in tests.values() if r.get("source") == "supporting/" + name]
        require(len(matching) == 1 and matching[0]["id"] == expected_id
                and matching[0].get("earlier") is True and matching[0]["platform"] == "Linux"
                and matching[0]["arch"] == ("x86_64" if cpu == "amd64" else cpu)
                and matching[0].get("emulated") is (cpu == "amd64")
                and type(matching[0]["exit"]) is int and matching[0]["exit"] == raw.get("exit", 0)
                and matching[0]["result"] == result, "archived UDP outcome differs from the original observations")


def archived_udp_result(directory, report, cpu, key, raw):
    """Recalculate archived outcomes without adding their samples to the new run."""
    import collection
    import comparisons
    import controls
    import supplement

    if key.startswith("fd-load-"):
        primary = json.loads((directory / f"raw/{cpu}-profile.json").read_bytes())
        # The old executable was verified against the separate archived inventory.
        programs = {**primary["sha256"], "flowd": raw["sha256"]["flowd"]}
        controls.association_load(raw, cpu, {**primary, "sha256": programs}, report["source"]["inventory"])
        return "pass" if raw["ok"] else "fail"
    versions, baselines = report["versions"], report["baselines"]
    dataset = metrics.Dataset(versions, baselines)
    require(raw["stage"] == "done" and raw["ok"] is True and raw["version"] == versions["linux"]
            and raw["generator_arch"] == "aarch64", "incomplete archived UDP experiment")
    if key.endswith("-udp-perf"):
        collection.scenario(key, raw)
        dataset.read(key + ".json", raw)
        series = [{**dict(zip(metrics.FIELDS, (i, *ident))), **metrics.summary(vector)}
                  for i, (ident, (vector, _)) in enumerate(dataset.data.items(), 1)]
        targets = comparisons.calculate(series, versions, baselines)["targets"]
        require(targets, "missing archived UDP thresholds")
        partial = not raw["lossless"] or not raw["on_schedule"] or any(not t["met"] for t in targets)
    else:
        require(type(raw["exit"]) is int and raw["exit"] == 0 and not raw["quick"], "failed archived UDP experiment")
        dataset.source = key
        dataset.key = "Linux", "x86_64" if cpu == "amd64" else cpu, versions["linux"]
        delivery = key.startswith("udp-delivery-")
        (supplement.udp_delivery if delivery else supplement.udp_tail)(dataset, raw)
        partial = any(r["later"] or r["unanswered"] or
                      (delivery and (r["after_window"] or r["closed"] or r["probe_unanswered"])) for r in raw["rows"])
    return "partial" if partial else "pass"


def repeats(attempts, tests, binaries, primary=None):
    """Same-package reruns and controls using a separate driver have different scopes."""
    require(attempts and attempts.keys() == {k for k, row in tests.items() if row.get("source") == REPEATS},
            "incomplete repeat records")
    for key, raw in attempts.items():
        row = tests[key]
        require(type(row["exit"]) is int and type(raw["exit"]) is int
                and row["exit"] == raw["exit"] and row["checks"] == raw.get("checks", [])
                and row["platform"] == "Linux" and row["container"] is True and not row.get("earlier"),
                "repeat output differs from fixture")
        if "case" in raw:
            original = tests.get(row.get("repeat_of"))
            require(primary and original and original.get("series") == primary
                    and original.get("source") == SOURCE and not original.get("earlier")
                    and not original.get("repeat_of") and original["scenario"] == raw["case"]
                    and row["arch"] == original["arch"] and row["emulated"] is original["emulated"]
                    and row["result"] == observation(raw)["result"]
                    and row["scenario"] == raw["case"] and row["timing"] == raw["timing"]
                    and row["started_utc"] == raw["started_utc"] and row["seconds"] == raw["seconds"] > 0
                    and row.get("warnings", []) == raw.get("warnings", []),
                    "unverified repeat")
        else:
            require(row.get("rerun") and not row.get("repeat_of") and row["arch"] == "x86_64"
                    and row["emulated"] is True and row["seconds"] == round(raw["seconds"], 3)
                    and row["result"] == ("fail" if raw["exit"] else "pass")
                    and row["sha256"] == raw["sha256"] == {k: binaries[k] for k in ("flowctl", "flowd", "sing-box", "xray")},
                    "incorrect alternate driver control")
