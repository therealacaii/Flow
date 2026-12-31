"""Recalculate the separate XHTTP, delayed UDP reply and GUI prototype trials."""
import json
import math
import re

import collection
import controls
import metrics
from collection import require


def toolkit(dataset, value, backend, scale):
    require(value["backend"] == backend and value["expected_scale"] == scale and len(value["runs"]) == 60,
            "wrong toolkit fixture")
    dataset.key = "Linux", "arm64", "prototype"
    for kind in ("gtk", "qt"):
        runs = [r for r in value["runs"] if r["toolkit"] == kind]
        require(sorted(r["pair"] for r in runs) == list(range(1, 31))
                and all(r["surface_scale"] == scale and r["scale_matches"] and r["focus_forward"]
                        and r["focus_backward"] and len(r["synthetic_selection_ms"]) == 40 for r in runs),
                "incomplete toolkit run")
        key = f"{kind}/{backend}/{scale}"
        selections = [s for row in runs for s in row["synthetic_selection_ms"]]
        dataset.add("toolkit", key, "first_draw", "ms", [v["first_graph_draw_ms"] for v in runs])
        dataset.add("toolkit", key, "pss", "MiB", [v["pss_kib"] / 1024 for v in runs])
        for field in ("callback", "graph_draw"):
            dataset.add("toolkit", key, field, "ms", [s[field] for s in selections])


def xhttp(dataset, value):
    require(len(value["rows"]) == 18, "incomplete XHTTP trial")
    for n in (1, 8, 64):
        for mode in ("xray", "flow"):
            runs = [r for r in value["rows"] if r["connections"] == n and r["mode"] == mode]
            require([v["repeat"] for v in runs] == [1, 2, 3], "missing XHTTP repeat")
            for row in runs:
                require(row["bytes_each_way"] == 2**21 and len(row["rtt_ns"]) == max(8 * n, 128)
                        and row["elapsed_s"] > 0 and metrics.same(row["rx_MiB_s"], 2 / row["elapsed_s"]),
                        "incorrect XHTTP payload")
                require(row["proxy_memory"].keys() == row["proxy_cpu_s"].keys() ==
                        ({"flowd", "sing-box", "xray"} if mode == "flow" else {"xray"}),
                        "incorrect XHTTP process set")
            key = f"{mode}/{n}"
            dataset.add("xhttp", key, "rtt", "ms", [t / 1e6 for v in runs for t in v["rtt_ns"]])
            dataset.add("xhttp", key, "throughput", "MiB/s", [r["rx_MiB_s"] for r in runs])
            dataset.add("xhttp", key, "cpu_per_gib", "s/GiB",
                        [math.fsum(r["proxy_cpu_s"].values()) * 512 for r in runs])
            for field in ("pss", "rss"):
                dataset.add("xhttp", key, field, "MiB",
                            [sum(v[field + "_KiB"] for v in r["proxy_memory"].values()) / 1024 for r in runs])


def tail_counts(row, pps):
    lags, times = row["send_lag_ns"], row["rtt_ns"]
    require(len(times) == len(lags) == row["sent"] == pps * 4 and min(lags) >= 0, "missing UDP drain slots")
    sent = [i * 10**9 // pps + t for i, t in enumerate(lags)]
    end = max(sent[-1], 4 * 10**9)
    require(sent == sorted(sent) and sent[-1] < 5 * 10**9 and all(t is None or t >= 0 for t in times),
            "invalid UDP drain timestamps")
    received = [s + t for s, t in zip(sent, times) if t is not None]
    on_time = sum(t <= end + 10**9 for t in received)
    require(all(t <= end + 15 * 10**9 for t in received) and row["by_1s"] == on_time
            and row["later"] == len(received) - on_time and row["unanswered"] == row["sent"] - len(received)
            and row["after_window"] == sum(t >= 4 * 10**9 for t in sent),
            "UDP drain counts disagree with send and receive timestamps")


def udp_tail(dataset, value):
    require(value["connections"] == 64 and value["seconds"] == 4 and value["grace"] == 15
            and value["payload_B"] == 1200 and len(value["rows"]) == 27, "incorrect UDP drain setup")
    for pps in (128, 256, 512):
        for mode in ("sing-box", "flow", "flow-monitor"):
            runs = [r for r in value["rows"] if r["pps"] == pps and r["mode"] == mode]
            require([v["repeat"] for v in runs] == [1, 2, 3], "missing UDP drain repeat")
            for row in runs:
                tail_counts(row, pps)
            key = f"{mode}/{pps}"
            for field in ("sent", "by_1s", "later", "unanswered", "duplicates"):
                dataset.add("udp-tail", key, field, "packets", [v[field] for v in runs])
            dataset.add("udp-tail", key, "rtt", "ms",
                        [None if t is None else t / 1e6 for r in runs for t in r["rtt_ns"]])
            dataset.add("udp-tail", key, "send_lag", "ms", [t / 1e6 for r in runs for t in r["send_lag_ns"]])
            dataset.add("udp-tail", key, "elapsed", "ms", [r["elapsed_s"] * 1000 for r in runs])
            dataset.add("udp-tail", key, "cpu_seconds", "s", [math.fsum(r["proxy_cpu_s"].values()) for r in runs])


def delivery_counts(row):
    """Distinguish gateway receipt, a completed echo send, and client receipt by the deadline."""
    tail_counts(row, 512)
    missing = {i for i,value in enumerate(row["rtt_ns"]) if value is None}
    for key in ("not_at_gateway", "gateway_send_failed", "closed", "closed_after_probe", "probe_unanswered"):
        ids = row[key]
        limit = row["sent"] if key in ("not_at_gateway", "gateway_send_failed") else 64
        require(sorted(set(ids)) == ids and all(type(i) is int and 0 <= i < limit for i in ids),
                "invalid UDP observation identifiers")
    absent, failed = set(row["not_at_gateway"]), set(row["gateway_send_failed"])
    require(not absent & failed and absent | failed <= missing
            and set(row["closed"]) <= set(row["closed_after_probe"])
            and not set(row["closed"]) & set(row["probe_unanswered"]), "inconsistent UDP gateway observations")
    require(set(row["udp_counters"]) == {"NoPorts", "InErrors", "RcvbufErrors", "SndbufErrors"}
            and all(type(n) is int and n >= 0 for n in [*row["udp_counters"].values(),
                    row["gateway_errors"], row["duplicate_requests"], row["duplicates"]]),
            "incomplete UDP diagnostic counters")
    require(row["elapsed_s"] + 1e-8 >= max(4, row["last_send_ns"] / 1e9) + (15 if missing else 0)
            and row["last_send_ns"] == (row["sent"] - 1) * 10**9 // 512 + row["send_lag_ns"][-1],
            "UDP diagnostic stopped before the cutoff")
    return len(missing - absent - failed)


def udp_delivery(dataset, value):
    require(value["connections"] == 64 and value["seconds"] == 4 and value["grace"] == 15
            and value["payload_B"] == 1200 and value["pps"] == 512 and value["repeats"] == 6
            and len(value["rows"]) == 18, "incorrect UDP diagnostic setup")
    for mode in ("sing-box", "flow", "flow-monitor"):
        runs = [r for r in value["rows"] if r["mode"] == mode]
        require([v["repeat"] for v in runs] == list(range(1,7)), "missing UDP diagnostic repeat")
        key = mode + "/512"
        def add(metric, unit, vector):
            dataset.add("udp-delivery", key, metric, unit, vector)
        add("after_gateway", "packets", [delivery_counts(r) for r in runs])
        for field in ("sent", "by_1s", "later", "unanswered", "duplicates"):
            add(field, "packets", [r[field] for r in runs])
        for field in ("not_at_gateway", "gateway_send_failed", "closed", "probe_unanswered"):
            add(field, "sockets" if field in ("closed","probe_unanswered") else "packets", [len(r[field]) for r in runs])
        add("rtt", "ms", [None if t is None else t / 1e6 for r in runs for t in r["rtt_ns"]])
        add("send_lag", "ms", [t / 1e6 for r in runs for t in r["send_lag_ns"]])


def debits(dataset, value, report):
    require(len(value["rows"]) == 27 and value["size_B"] == 16384 and value["warmups"] == 16,
            "incomplete quota storage comparison")
    for mode in ("previous", "previous-strict", "current"):
        samples = [v for v in value["rows"] if v["case"] == mode]
        require([v["repeat"] for v in samples] == list(range(1, 10)), "missing debit trial")
        for r in samples:
            require(len(r["elapsed_ns"]) == 101 and min(r["elapsed_ns"]) > 0
                    and r["charged_B"] == 117 * 16384, "incorrect quota storage counters")
            require((r["journal"] == "wal" if mode == "previous"
                     else (r["journal"], r["synchronous"]) == ("delete", 3)), "incorrect quota storage mode")
        version = report["versions"]["version"] if mode == "current" else report["baselines"]["macOS"]
        dataset.key = "macOS", value["arch"], version
        dataset.add("debit", mode, "debit_duration", "ms", [t / 1e6 for r in samples for t in r["elapsed_ns"]])


def build(directory, output, report):
    sources = directory / "supporting"
    dataset = metrics.Dataset(report["versions"], {})
    plan = report.get("collection", {})
    scheduled = [(collection.stamp(s["start"]), collection.stamp(s["start"]) + s["wall_s"])
                 for s in plan.get("steps", []) + plan.get("other_attempts", [])]
    scheduled.extend(controls.check(directory, report))
    prototypes = sorted(sources.glob("toolkit30-*.json"))
    if prototypes:
        require(len(prototypes) == 4, "incomplete prototype matrix")
        applications, times = set(), []
        for path in prototypes:
            target = re.fullmatch(r"toolkit30-(x11|wayland)-([12])\.json", path.name)
            require(target, "unexpected prototype name")
            dataset.source = "supporting/" + path.name
            data = json.loads(path.read_bytes())
            receipt = data["receipt"]
            require(receipt["arch"] == "aarch64" and re.fullmatch("[0-9a-f]{32}", receipt["run_id"])
                    and receipt["source_sha256"] == {
                        name: report["source"]["inventory"][name]["sha256"]
                        for name in ("linux/integration/toolkit/probe.py", "linux/integration/toolkit/window.cpp",
                                     "linux/integration/toolkit/series.py")}
                    and set(receipt["program_sha256"]) == {"gtk", "qt"}
                    and all(re.fullmatch("[a-f0-9]{64}", s) for s in receipt["program_sha256"].values()),
                    "unverified prototype sources")
            applications.add(collection.digest({k: v for k, v in receipt.items() if k not in ("started", "finished")}))
            start, end = collection.stamp(receipt["started"]), collection.stamp(receipt["finished"])
            require(collection.stamp(receipt["build_started"]) <= collection.stamp(receipt["built_at"])
                    <= start < end <= collection.stamp(report["date"]) + 1, "invalid prototype interval")
            times.append((start, end))
            toolkit(dataset, data, target[1], int(target[2]))
        times.sort()
        require(len(applications) == 1 and all(a[1] <= b[0] for a, b in zip(times, times[1:])),
                "mixed or overlapping prototype runs")
        scheduled.extend(times)
    for name, tool, reduce in (("xhttp", "xhttp_perf", xhttp), ("udp-tail", "udp_tail", udp_tail),
                               ("udp-delivery", "udp_delivery", udp_delivery)):
        files = [sources / f"{name}-{cpu}.json" for cpu in ("arm64", "amd64")]
        if not any(path.exists() for path in files):
            continue
        require(all(p.is_file() for p in files), "incomplete supplementary matrix")
        for path, cpu in zip(files, ("arm64", "amd64")):
            value = json.loads(path.read_bytes())
            start = collection.stamp(value["start"])
            scheduled.append((start, start + value["wall_s"]))
            version = report["versions"]["linux"]
            require(value["arch"] == cpu and value["emulated"] == (cpu == "amd64")
                    and value["generator_arch"] == "aarch64" and value["version"] == version
                    and value["ok"] and not value["quick"] and value["exit"] == 0 and value["stage"] == "done"
                    and not value.get("prototype") and not value.get("instrumented"),
                    "unverified supplemental trial")
            filesums = value["source_sha256"]
            helpers = ("xhttp", "xhttp_perf") if name == "xhttp" else ("udp_perf", "udp_tail")
            if name == "udp-delivery":
                helpers += ("udp_delivery",)
            require(set(filesums) == {f"linux/integration/{k}.py" for k in ("perf", "udp", "proxy", *helpers)}
                    and filesums[f"linux/integration/{tool}.py"] == value["script_sha256"]
                    and value["ipc"] == {"major": 1, "minor": 5}
                    and all(report["source"]["inventory"][filename]["sha256"] == digest
                            for filename, digest in filesums.items()), "supplemental fixture changed")
            expected = collection.applications(directory, "linux", cpu)
            primary = json.loads((directory / f"raw/{cpu}-profile.json").read_bytes())
            require(all(value["sha256"][key] == expected[key] for key in ("flowctl", "flowd", "sing-box", "xray"))
                    and value["image_sha256"] == primary["image_sha256"]
                    and all(value["sha256"][k] == h for k, h in primary["test_runtime_sha256"].items())
                    and (cpu != "amd64" or value["sha256"]["qemu-x86_64"] == collection.QEMU),
                    "supplemental programs changed")
            dataset.source = "supporting/" + path.name
            dataset.key = "Linux", "x86_64" if cpu == "amd64" else cpu, version
            reduce(dataset, value)
    if any(sources.glob("debits-*.json")):
        for cpu in ("arm64", "x86_64"):
            path = sources / f"debits-{cpu}.json"
            require(path.is_file() and not path.is_symlink(), "incomplete debit architectures")
            obj = json.loads(path.read_bytes())
            scheduled.append((collection.stamp(obj["start"]), collection.stamp(obj["finished"])))
            expected = report["collection"]["relay_sha256"]
            require(obj["arch"] == cpu and obj["translated"] == (cpu == "x86_64")
                    and obj["baseline"] == collection.BASE
                    and obj["script_sha256"] == report["source"]["inventory"]["Scripts/qa/measure-debits.py"]["sha256"]
                    and obj["relay_sha256"] == {"previous": expected["2.7.1"], "current": expected["current"]}
                    and obj["python_sha256"] == collection.applications(directory, "mac", cpu)["CPython"]
                    and collection.stamp(obj["start"]) < collection.stamp(obj["finished"]) <= collection.stamp(report["date"]) + 1,
                    "unverified quota storage benchmark")
            dataset.source = "supporting/" + path.name
            debits(dataset, obj, report)
    if report["kind"] == "ci":
        require(not dataset.data, "CI cannot carry supplemental measurements")
    if scheduled:
        scheduled.sort()
        require(all(a < b <= collection.stamp(report["date"]) + 1 for a, b in scheduled)
                and all(a[1] <= b[0] + .005 for a, b in zip(scheduled, scheduled[1:])),
                "overlap or invalid measurement timestamp")
    return dataset.export(output, "additional-") if dataset.data else []
