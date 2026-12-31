"""Reduce the project's raw fixtures without averaging percentiles or dropping failed cases."""
import csv
import hashlib
import itertools
import json
import math
import re
import statistics


FIELDS = ("id", "platform", "arch", "version", "group", "case", "metric", "unit",
          "n", "missing", "min", "p50", "p95", "p99", "max", "source")


def summary(data):
    numbers = sorted(v for v in data if v is not None)
    if not all(type(v) in (float, int) and math.isfinite(v) for v in numbers):
        raise ValueError("Invalid numeric sample")
    values = {"n": len(numbers), "missing": len(data) - len(numbers)}
    if not numbers:
        return {**values, **dict.fromkeys(("min", "p50", "p95", "p99", "max"))}
    if len(numbers) == 1:
        return {**values, "min": numbers[0], "p50": numbers[0], "p95": None, "p99": None, "max": numbers[0]}
    return {**values, "min": numbers[0], "p50": statistics.median(numbers),
            "p95": numbers[(95 * len(numbers) - 1) // 100],
            "p99": numbers[(99 * len(numbers) - 1) // 100], "max": numbers[-1]}


def values(rows, key, factor=1):
    return [None if row.get(key) is None else row[key] * factor for row in rows]


def csv_field(text):
    if isinstance(text, str) and text.lstrip().startswith(("=", "+", "-", "@")):
        raise ValueError("Unsafe spreadsheet cell")
    return text


def same(actual, expected):
    return type(actual) in (float, int) and math.isclose(actual, expected, rel_tol=1e-10, abs_tol=1e-10)


def counter(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def swift_cpu(process):
    user, system, wall = (process.get(k) for k in ("user_us", "system_us", "wall_ms"))
    if (not all(counter(v) for v in (user, system, wall)) or wall == 0
            or not same(process.get("cpu_percent_one_core"), (user + system) / (wall * 10))):
        raise ValueError("Swift CPU disagrees with process time")


def relay_resources(sample, count):
    """Rebuild the combined reading; only the energy counter may be unavailable."""
    parts = sample["processes"]
    fields = {"cpu_ms", "energy_nJ", "rss_B", "footprint_B", "interrupt_wakes", "pkg_wakes"}
    if (len(parts) != count or sample["total"].keys() != fields or any(p.keys() != fields for p in parts)
            or not counter(sample["seconds"]) or sample["seconds"] == 0):
        raise ValueError("Incomplete relay process counters")
    for field in fields:
        readings = [p[field] for p in parts]
        if any(not counter(v) or (field != "cpu_ms" and type(v) is not int)
               for v in readings if v is not None or field != "energy_nJ"):
            raise ValueError("Invalid relay resource counter")
        observed = sample["total"][field]
        if None in readings:
            if observed is not None:
                raise ValueError("Missing relay energy reported as measured")
        elif not counter(observed) or observed != sum(readings):
            raise ValueError("Relay resource total disagrees with processes")


def idle_resources(row, expected, hz):
    processes = row["processes"]
    if processes.keys() != expected or type(hz) is not int or hz <= 0:
        raise ValueError("Incomplete Linux idle processes or clock")
    for p in processes.values():
        if (not all(type(p[k]) is int and p[k] >= 0 for k in ("user_ticks", "sys_ticks", "rss_KiB", "pss_KiB"))
                or not counter(p["elapsed_s"]) or p["elapsed_s"] == 0
                or not same(p["cpu_s"], (p["user_ticks"] + p["sys_ticks"]) / hz)
                or not same(p["cpu_pct_one_core"], 100 * p["cpu_s"] / p["elapsed_s"])):
            raise ValueError("Linux idle CPU or memory counters disagree")
    for field in ("cpu_s", "cpu_pct_one_core", "rss_KiB", "pss_KiB"):
        if not same(row[field], math.fsum(p[field] for p in processes.values())):
            raise ValueError("Linux idle resource total disagrees with processes")


def integral_ticks(seconds, hz):
    if not counter(seconds) or type(hz) is not int or hz <= 0:
        return False
    ticks = seconds * hz
    # perf.cpu subtracts two tick readings after converting each to seconds.
    return math.isfinite(ticks) and abs(ticks - round(ticks)) <= 1e-8


def udp_resources(row, mode, hz):
    expected = {"sing_box"} if mode == "sing-box" else {"sing_box", "flowd"}
    cpu, pss = row["proxy_cpu_s"], row["proxy_end_pss_KiB"]
    if (cpu.keys() != expected or pss.keys() != expected or not all(integral_ticks(v, hz) for v in cpu.values())
            or not all(type(v) is int and v >= 0 for v in pss.values())
            or type(row["end_pss_KiB"]) is not int or row["end_pss_KiB"] != sum(pss.values())):
        raise ValueError("Invalid UDP process counters")
    seconds = math.fsum(cpu.values())
    cost = row["proxy_cpu_s_per_GiB_rx"]
    if (not counter(row["elapsed_s"]) or row["elapsed_s"] == 0
            or not same(row["cpu_pct_one_core"], 100 * seconds / row["elapsed_s"])
            or (not same(cost, seconds * 2**30 / row["rx_B"]) if row["rx_B"] else cost is not None)):
        raise ValueError("UDP CPU disagrees with process time or received bytes")


def stream_ticks(sample, size, hz):
    # This fixture records the aggregate cost only. Its implied CPU time
    # must still be a nonnegative integral number of kernel clock ticks.
    cost = sample.get("proxy_cpu_s_per_GiB")
    if not counter(cost) or not integral_ticks(cost * size / 2**30, hz):
        raise ValueError("TCP CPU cost inconsistent with clock resolution")


def rate_error(sample):
    key = sample["direction"]
    target, measured = sample["target_B_s"], sample["measured"]
    if (target != 2**20 or sample["window_s"] != 60 or measured["elapsed_s"] < 60
            or key not in ("upload", "download") or not sample["expired"]
            or sample["warmup"]["elapsed_s"] < 5 or sample["tolerance_pct"] != 5):
        raise ValueError("Incomplete rate benchmark")
    for phase in ("before", "after", "warmup", "measured"):
        row = sample[phase]
        if (row["elapsed_s"] <= 0 or row["rx_B"] <= 0 or not same(row["rx_B_s"], row["rx_B"] / row["elapsed_s"])
                or (phase in ("before", "after") and (row["elapsed_s"] < 2 or row["rx_B_s"] < 2 * target))):
            raise ValueError("Invalid rate counter or insufficient demand")
    error = 100 * (measured["rx_B_s"] / target - 1)
    if not same(sample["error_pct"], error) or sample["within_tolerance"] != (abs(error) <= 5):
        raise ValueError("Rate deviation disagrees with delivered bytes")
    return error


def udp_result(row, sockets):
    received = sum(t is not None for t in row["rtt_ns"])
    per_socket = [sum(t is not None for t in row["rtt_ns"][i::sockets]) for i in range(sockets)]
    if (row["received"] != received or row["received_per_association"] != per_socket
            or row["rx_B"] != 1200 * received or row["tx_B"] != 1200 * row["sent"]
            or not same(row["loss_pct"], 100 * row["lost"] / row["sent"])
            or row["elapsed_s"] <= 0 or not same(row["Mbit_s"], row["rx_B"] * 8 / 1e6 / row["elapsed_s"])):
        raise ValueError("UDP totals disagree with replies")


def send_timing(row, pps, seconds):
    lags = row["send_lag_ns"]
    if len(lags) != pps * seconds or any(type(v) is not int or v < 0 for v in lags):
        raise ValueError("Invalid generator timing vector")
    ticks = [i * 10**9 // pps + lag for i, lag in enumerate(lags)]
    end = seconds * 10**9
    if (ticks != sorted(ticks) or row["last_send_ns"] != ticks[-1] or ticks[-1] >= end + 10**9
            or row["send_overrun_ns"] != max(0, ticks[-1] - end)
            or row["after_window"] != sum(t >= end for t in ticks)
            or row["elapsed_s"] + 1e-8 < max(seconds, ticks[-1] / 1e9)
            or not same(row["max_send_lag_us"], max(lags) / 1000)):
        raise ValueError("UDP deadline accounting mismatch")


def history_observations(scenario):
    """Reconcile the first query with the seeded minutes, including the comparison range."""
    count = int(scenario["interfaces"])
    combined = count * (count + 1) // 2
    expected = {f"{p}/{s}" for p in ("day", "month") for s in ("union", "one")}
    timings, snapshots = {}, set()
    full = f"verified_full_rows={(count + 1) * 43200} rx={combined * (43200000 + 303)} tx={combined * (37 * 43200 + 606)}"
    lines = scenario["observations"]
    if full not in lines or len(lines) != 8:
        raise ValueError("Invalid SQLite fixture totals")
    for line in lines:
        label = line.split()[0]
        if label in ("day", "month"):
            result = re.fullmatch(r"\w+ pinned_snapshots=101 api_overlap=(\d+)/101", line)
            if not result or int(result[1]) > 101 or label in snapshots:
                raise ValueError("Invalid SQLite overlap count")
            snapshots.add(label)
        if label not in expected:
            continue
        parts = line.split()[1:]
        first = {k: int(v) for k, v in (s.split("=") for s in parts)}
        minutes = 1440 if label.startswith("day/") else 43200
        union = label.endswith("/union")
        weight, coverage = (combined, 60) if union else (1, 30)
        prior = 1440 if minutes == 1440 else 0
        shift = first["shift_minutes"]
        span = minutes - shift
        if (len(parts) != 8 or not 0 <= shift < minutes or first["first_ns"] <= 0 or first != dict(
                first_ns=first["first_ns"], shift_minutes=shift, buckets=span if prior else (span + 59) // 60,
                rx=1000 * weight * span, tx=37 * weight * span, samples=coverage * span,
                previous_buckets=prior, previous_samples=coverage * prior)):
            raise ValueError("Wrong SQLite interval, coverage or totals")
        timings[label + "/first"] = first["first_ns"]
    if len(timings) != 4 or len(snapshots) != 2:
        raise ValueError("Missing SQLite interval")
    return timings


class Dataset:
    def __init__(self, versions, baselines):
        self.data = {}
        self.versions = {"macOS": versions["version"], "Linux": versions["linux"]}
        self.baselines = baselines
        self.inputs = {}

    def add(self, group, case, metric, unit, samples):
        if not isinstance(samples, list):
            samples = [samples]
        if not samples or any(type(v) not in (int, float) or not math.isfinite(v) for v in samples if v is not None):
            raise ValueError(f"Empty or invalid sample in {self.source}: {metric}")
        key = (*self.key, group, str(case), metric, unit)
        vector, sources = self.data.setdefault(key, ([], []))
        vector.extend(samples)
        if self.source not in sources:
            sources.append(self.source)

    def read(self, source, data):
        self.source = "raw/" + source
        if (data.get("quick") or data.get("smoke") or data.get("mode") == "smoke"
                or data.get("ok") is False or data.get("metadata", {}).get("quick")):
            raise ValueError("Pilot or failed benchmark: " + source)
        if data.get("metadata", {}).get("debug") or data.get("debug_assertions"):
            raise ValueError("Debug benchmark: " + source)
        platform = "macOS" if source.startswith("mac-") else "Linux"
        arch = data.get("metadata", {}).get("arch", data.get("arch"))
        arch = {"amd64": "x86_64", "aarch64": "arm64"}.get(arch, arch)
        if arch not in {"arm64", "x86_64"}:
            raise ValueError("Unknown architecture: " + source)
        cpu = "amd64" if arch == "x86_64" and platform == "Linux" else arch
        if (platform == "macOS" and not source.endswith("-" + cpu + ".json")) or (
                platform == "Linux" and not source.startswith(cpu + "-")):
            raise ValueError("Filename disagrees with architecture: " + source)
        version = self.baselines[platform] if "old-" in source else self.versions[platform]
        if "version" in data and data["version"] != version:
            raise ValueError("Unexpected benchmark version: " + source)
        if "flow_version" in data:
            if (data["flow_version"] != version.split("-")[0] or
                    (data.get("package_version") != version and not
                     ("old-" in source and data.get("package_version") is None
                      and data.get("ipc") == {"major": 1, "minor": 2}))):
                raise ValueError("Incorrect daemon version: " + source)
        self.key = platform, arch, version
        self.inputs[source] = dict(platform=platform, arch=arch, version=version)
        if source.startswith("mac-relay-"):
            self.relay(data)
        elif "profiles" in data:
            self.swift(data)
        elif "30d" in data:
            for period in ("15m", "24h", "7d", "30d", "30d_app"):
                for metric in ("fresh", "repeated"):
                    if len(data[period][metric]) != 101 or data["unit"] != "ms":
                        raise ValueError("Incomplete history benchmark")
                    self.add("history", period, metric, "ms", data[period][metric])
        elif "runs" in data:
            if sorted(r["profiles"] for r in data["runs"]) != [100, 1000, 4096]:
                raise ValueError("Missing server list size")
            for run in data["runs"]:
                if len(run["samples"]) != 101:
                    raise ValueError("Incomplete GTK benchmark")
                for metric in ("pick", "refresh", "apply"):
                    if any(type(s.get(metric + "_ns")) is not int or s[metric + "_ns"] <= 0
                           for s in run["samples"]):
                        raise ValueError("Missing or invalid GTK timing")
                    self.add("servers", run["profiles"], metric, "ms", values(run["samples"], metric + "_ns", 1e-6))
                for metric in ("rss", "process_hwm"):
                    if metric + "_kib" in run["after"]:
                        self.add("servers", run["profiles"], metric, "MiB", run["after"][metric + "_kib"] / 1024)
        elif "startup" in data:
            self.linux_idle(data)
        elif "scenarios" in data:
            if (data["settings"]["minutes"] != "43200" or len(data["scenarios"]) != 2
                    or {s["interfaces"] for s in data["scenarios"]} != {"12", "100"}):
                raise ValueError("Missing SQLite dataset")
            for scenario in data["scenarios"]:
                labels = {"writer/alone"} | {f"{p}/{s}" for p in ("day", "month")
                                             for s in ("union/repeat", "one/repeat", "union/concurrent", "writer/concurrent")}
                count = int(scenario["interfaces"])
                if (int(scenario["physical_rows"]) != count * 43200 or scenario["union_rows"] != "43200"
                        or not any(v.startswith(f"verified interfaces={count} committed_frames=303 ")
                                   for v in scenario["observations"])
                        or set(scenario["times_ns"]) != labels
                        or not all(len(v) == 101 for v in scenario["times_ns"].values())):
                    raise ValueError("Incomplete SQLite benchmark")
                if data["settings"].get("api") == "compare_range":
                    for metric, first in history_observations(scenario).items():
                        self.add("history", scenario["physical_rows"], metric, "ms", first / 1e6)
                for metric, times in scenario["times_ns"].items():
                    if any(type(t) is not int or t <= 0 for t in times):
                        raise ValueError("Invalid SQLite timing")
                    self.add("history", scenario["physical_rows"], metric, "ms", [t / 1e6 for t in times])
        elif "rate" in data:
            sample = data["rate"]
            key = sample["direction"]
            error = rate_error(sample)
            self.add("limit", key, "throughput", "MiB/s", sample["measured"]["rx_B_s"] / 2**20)
            self.add("limit", key, "deviation", "%", error)
            for stage in ("before", "after"):
                self.add("limit", key, stage, "MiB/s", sample[stage]["rx_B_s"] / 2**20)
        elif "flowd_sing_box_fixture" in data:
            self.echo(data)
        elif "target_pps" in data:
            expected = set(itertools.product(("sing-box", "flow", "flow-monitor"), (1, 8, 64)))
            if (len(data["cases"]) != len(expected) or data["repeats"] < 3 or
                    {(c["mode"], c["connections"]) for c in data["cases"]} != expected):
                raise ValueError("Incomplete UDP benchmark")
            trials = [r for case in data["cases"] for r in case["samples"]]
            if (data["on_schedule"] != all(not r["after_window"] for r in trials)
                    or data["lossless"] != all(r["lost"] == 0 and r["duplicates"] == 0 for r in trials)):
                raise ValueError("Inconsistent UDP workload outcome")
            for case in data["cases"]:
                key = f'{case["mode"]}/{case["connections"]}'
                runs = case["samples"]
                if len(runs) != data["repeats"] or any(
                        len(r["rtt_ns"]) != r["sent"] or r["sent"] != data["target_pps"] * data["seconds"]
                        or r["rtt_ns"].count(None) != r["lost"] for r in runs):
                    raise ValueError("Inconsistent UDP sample count")
                for run in runs:
                    udp_result(run, case["connections"])
                    udp_resources(run, case["mode"], data.get("cpu_ticks_s"))
                    send_timing(run, data["target_pps"], data["seconds"])
                self.add("udp", key, "send_lag", "ms", [t / 1e6 for r in runs for t in r["send_lag_ns"]])
                self.add("udp", key, "overrun", "ms", values(runs, "send_overrun_ns", 1e-6))
                for field, metric, unit in (("loss_pct", "loss", "%"), ("lost", "lost", "packets"),
                                            ("duplicates", "duplicates", "packets"),
                                             ("after_window", "late_packets", "packets"),
                                            ("max_send_lag_us", "max_send_lag", "µs"),
                                            ("sent", "sent", "packets"), ("Mbit_s", "throughput", "Mbit/s"),
                                            ("cpu_pct_one_core", "cpu", "%"), ("end_pss_KiB", "pss", "KiB"),
                                            ("proxy_cpu_s_per_GiB_rx", "cpu_per_gib", "s/GiB")):
                    self.add("udp", key, metric, unit, values(runs, field))
                self.add("udp", key, "rtt", "ms", [t / 1e6 if t is not None else None
                                                  for r in runs for t in r["rtt_ns"]])
        elif platform == "Linux" and "cases" in data:
            expected = set(itertools.product(("sing-box", "flow", "flow-monitor"), ("rx", "tx"),
                                             (1, 8, 64), (0, 100, 1000)))
            if len(data["cases"]) != len(expected) or data["repeats"] < 3:
                raise ValueError("Incomplete TCP benchmark")
            if "receiver" in data:
                total = sum(v[2] for v in expected)
                if data["receiver"] != dict(accepted=total, handshake_ok=total, handler_errors=0):
                    raise ValueError("TCP handshakes disagree with the connection matrix")
            for case in data["cases"]:
                identity = (case["mode"], case["direction"], case["connections"], case["target_Mbit_s"] or 0)
                key = f"{identity[0]}/{identity[1]}/{identity[2]}/{int(identity[3])}"
                if (identity not in expected or len(case["samples"]) != data["repeats"]
                        or case["checked_app_totals"] != (case["mode"] == "flow-monitor")):
                    raise ValueError("Duplicate or incomplete TCP case")
                expected.remove(identity)
                size = int(identity[3] * 1e6 / 4) if identity[3] else 128 * 2**20
                size -= size % identity[2]
                if case["payload_B"] != size or any(r["elapsed_s"] <= 0 or not same(
                        r["Mbit_s"], size * 8 / 1e6 / r["elapsed_s"]) for r in case["samples"]):
                    raise ValueError("TCP throughput disagrees with payload")
                for sample in case["samples"]:
                    stream_ticks(sample, size, data.get("cpu_ticks_s"))
                self.add("tcp", key, "throughput", "Mbit/s", values(case["samples"], "Mbit_s"))
                self.add("tcp", key, "cpu_per_gib", "s/GiB", values(case["samples"], "proxy_cpu_s_per_GiB"))
                self.add("tcp", key, "elapsed", "ms", values(case["samples"], "elapsed_s", 1000))
        else:
            raise ValueError("Unknown benchmark: " + source)

    def swift(self, data):
        modes = ["closed", "panel"] if "old-" in self.source else ["closed", "panel", "history_live"]
        if data["metadata"].get("modes") != modes or [v["mode"] for v in data["traffic"]] != modes:
            raise ValueError("Incorrect Swift traffic modes")
        if sorted(p["n"] for p in data["profiles"]) != [100, 1000, 4096]:
            raise ValueError("Incomplete Swift benchmark")
        for item in data["profiles"]:
            if (len(item["selection_ms"]) != 101 or len(item["main_gap_ms"]) != 101 or len(item["parse_ms"]) != 31
                    or any(len(item["lookup"][m + "_ms"]) != 101 for m in ("names", "search", "indexed_search"))):
                raise ValueError("Incomplete selection series")
            for name in ("parse", "selection", "main_gap", "commit", "preview"):
                self.add("servers", item["n"], name, "ms", item[name + "_ms"])
            for name in ("names", "search", "indexed_search", "index"):
                self.add("servers", item["n"], name, "ms", item["lookup"][name + "_ms"])
            process = item["selection_process"]
            swift_cpu(process)
            self.add("servers", item["n"], "cpu", "%", process["cpu_percent_one_core"])
            for metric in ("rss", "footprint"):
                sample = process.get(metric + "_bytes")
                self.add("servers", item["n"], metric, "MiB", sample[-1] / 2**20 if sample else None)
        for case in data["traffic"]:
            name, windows = case["mode"], case["windows"]
            if len(windows) != 4 or any(len(w["ticks"]) != 5 for w in windows):
                raise ValueError("Incomplete traffic window")
            ticks = [tick for window in windows for tick in window["ticks"]]
            for metric in ("late", "publish", "update", "layout"):
                self.add("traffic", name, metric, "ms", values(ticks, metric + "_ms"))
            processes = [w["process"] for w in windows]
            for process in processes:
                swift_cpu(process)
            self.add("traffic", name, "cpu", "%", values(processes, "cpu_percent_one_core"))
            self.add("traffic", name, "interrupt_wakeups", "1/s", [
                p["interrupt_wakeups"] * 1000 / p["wall_ms"] if p.get("interrupt_wakeups") is not None else None
                for p in processes])
            for metric in ("rss", "footprint"):
                self.add("traffic", name, metric, "MiB", [
                    p[metric + "_bytes"][-1] / 2**20 if p.get(metric + "_bytes") else None for p in processes])

    def linux_idle(self, data):
        expected = {(phase, ui, monitor) for phase, ui, monitor in
                    itertools.product(("offline", "proxy"), ("none", "window", "panel"), (True, False))
                    if phase != "proxy" or ui != "panel"}
        cases = {(row["phase"], row["ui"], row["monitor"]) for row in data["cases"]}
        if (len(data["cases"]) != 10 or expected != cases or data["windows"] != 5 or data["window_s"] != 4
                or set(data["startup"]) != {"flowd", "window", "panel"}):
            raise ValueError("Incomplete idle measurement")
        for name, launches in data["startup"].items():
            if len(launches) != data["repeats"] or data["repeats"] < 15:
                raise ValueError("Incomplete launch series")
            self.add("startup", name, "elapsed", "ms", values(launches, "elapsed_ns", 1e-6))
            for metric in ("rss", "pss"):
                self.add("startup", name, metric, "MiB", values(launches, metric + "_KiB", 1 / 1024))
        for case in data["cases"]:
            key = f'{case["phase"]}/{case["ui"]}/{"on" if case["monitor"] else "off"}'
            rows = case["samples"]
            if (len(rows) != data["windows"] or not case["service_verified"]
                    or (case["phase"] == "proxy") != case["stream_verified"]):
                raise ValueError("Missing live process")
            expected_processes = {"flowd"}
            if case["ui"] != "none":
                expected_processes.add("flow")
            if case["phase"] == "proxy":
                expected_processes.add("sing_box")
            for row in rows:
                idle_resources(row, expected_processes, data["cpu_ticks_s"])
            self.add("idle", key, "cpu", "%", values(rows, "cpu_pct_one_core"))
            for metric in ("rss", "pss"):
                self.add("idle", key, metric, "MiB", values(rows, metric + "_KiB", 1 / 1024))
            for metric in ("sched_wakeups", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"):
                sums = []
                for row in rows:
                    ps = list(row["processes"].values())
                    if metric == "sched_wakeups" and data.get("sched_schedstats") is not True:
                        sums.append(None)
                        continue
                    sums.append(math.fsum(p[metric] / p["elapsed_s"] for p in ps)
                                if all(p.get(metric) is not None for p in ps) else None)
                self.add("idle", key, metric, "1/s", sums)

    def echo(self, data):
        if data["mode"] != "profile":
            raise ValueError("Unexpected echo benchmark")
        quota = data["quota"]
        if (quota["quota_B"] != 8192 or quota["used_B"] != 8192 or quota["rx_B"] != 3584
                or quota["tx_B"] != 4608 or quota["eof"] is not True):
            raise ValueError("Unverified quota boundary")
        for name, mode in (("fixture", "direct"), ("sing_box_fixture", "sing-box"),
                           ("flowd_sing_box_fixture", "flow")):
            path = data[name]
            if sorted(row["connections"] for row in path["tcp"]) != [1, 8, 64]:
                raise ValueError("Missing echo connection count")
            udp = path["udp_rtt_1200_B"]["rtt_ns"]
            if len(udp) != 200 or any(type(t) is not int or t <= 0 for t in udp):
                raise ValueError("Incomplete UDP echo")
            processes = {"direct": set(), "sing-box": {"sing_box"}, "flow": {"sing_box", "flowd"}}[mode]
            for tcp in path["tcp"]:
                key = mode + "/" + str(tcp["connections"])
                rounds = tcp["elapsed_s_per_round"]
                ticks = tcp["proxy_cpu_s_each_round"]
                if (len(tcp["rtt_ns"]) != max(1024, 32 * tcp["connections"])
                        or any(type(t) is not int or t <= 0 for t in tcp["rtt_ns"])
                        or tcp["echo_B_each_way_per_round"] != 16 * 2**20
                        or len(rounds) != 4 or len(ticks) != 4 or min(rounds) <= 0
                        or any(s.keys() != processes or any(v < 0 for v in s.values()) for s in ticks)
                        or not same(tcp["rx_MiB_s"], 64 / sum(rounds))):
                    raise ValueError("Incomplete TCP echo")
                if (tcp["proxy_cpu_s"].keys() != processes
                        or not all(same(tcp["proxy_cpu_s"][proc], math.fsum(s[proc] for s in ticks))
                                   for proc in processes)
                        or not same(tcp["proxy_cpu_s_per_GiB_rx"], 16 * math.fsum(tcp["proxy_cpu_s"].values()))):
                    raise ValueError("Inconsistent TCP echo CPU costs")
                self.add("echo", key, "rtt", "ms", [t / 1e6 for t in tcp["rtt_ns"]])
                self.add("echo", key, "throughput", "MiB/s",
                         [tcp["echo_B_each_way_per_round"] / t / 2**20 for t in tcp["elapsed_s_per_round"]])
                if mode != "direct":
                    self.add("echo", key, "cpu_per_gib", "s/GiB", [
                        math.fsum(sample.values()) * 2**30 / tcp["echo_B_each_way_per_round"]
                        for sample in tcp["proxy_cpu_s_each_round"]])
            self.add("echo", mode + "/udp", "rtt", "ms", [t / 1e6 for t in path["udp_rtt_1200_B"]["rtt_ns"]])
        for name in ("quota_B", "used_B", "rx_B", "tx_B"):
            self.add("quota", "tcp", name, "B", data["quota"][name])

    def relay(self, data):
        current = self.key
        clock = data["cpu_clock"]
        if abs(clock["cpu_ticks"] * clock["libproc_ns_per_tick"] / clock["process_cpu_ns"] - 1) >= .02:
            raise ValueError("Uncalibrated CPU cost")
        previous = self.baselines["macOS"]
        expected = {(repeat, mode, proto, n, quota)
                    for repeat, mode, proto, n, quota in itertools.product(
                        range(data["repeats"]), (previous, "current", "direct", "sing-box"),
                        ("tcp", "udp"), (1, 8, 64), (False, True))
                    if not quota or mode in ("current", previous)}
        if (data["schema"] != 2 or data["repeats"] < 3 or len(data["rows"]) != len(expected) or
                sorted(r["kind"] for r in data["standby"]) != sorted(["service", "sing-box"] * data["repeats"])):
            raise ValueError("Incomplete relay measurement")
        for row in data["rows"]:
            identity = tuple(row[k] for k in ("repeat", "kind", "protocol", "n", "quota"))
            if identity not in expected or len(row["rtt_us"]) != 384:
                raise ValueError("Missing, duplicate or incomplete relay case")
            expected.remove(identity)
            self.key = (*current[:2], previous) if row["kind"] == previous else current
            mode = "relay" if row["kind"] in (previous, "current") else row["kind"]
            payload = 8 * 2**20 if row["protocol"] == "tcp" else 768 * 1200
            if (row["warmup_per_stream"] != 3 or row["payload_B"] != payload
                    or row["bulk"]["seconds"] <= 0 or not same(row["payload_MiB_s"], payload / 2**20 / row["bulk"]["seconds"])):
                raise ValueError("Incorrect relay payload or throughput")
            case = f'{mode}/{row["protocol"]}/{row["n"]}/{"quota" if row["quota"] else "free"}'
            self.add("relay", case, "rtt", "ms", [t / 1000 for t in row["rtt_us"]])
            self.add("relay", case, "throughput", "MiB/s", row["payload_MiB_s"])
            if row["quota"]:
                charge = 2 * (row["payload_B"] + (row["warmup_per_stream"] * row["n"] + 384) * row["request_B"])
                if row["charged_B"] != charge:
                    raise ValueError("Incorrect durable quota charge")
                self.add("relay", case, "charged", "B", row["charged_B"])
            for kind in ("latency", "bulk"):
                sample = row[kind]
                processes = sample["processes"]
                relay_resources(sample, 1 if mode == "direct" else 2)
                scopes = {"relay": sample["total"]}
                if len(processes) == 2:
                    scopes["worker"] = processes[1]
                for group, stats in scopes.items():
                    for field, unit in (("cpu_ms", "ms"), ("energy_nJ", "mJ"), ("rss_B", "MiB"),
                                        ("footprint_B", "MiB"), ("interrupt_wakes", "wakes"), ("pkg_wakes", "wakes")):
                        value = stats[field]
                        if value is not None:
                            value /= {"MiB": 2**20, "mJ": 1e6}.get(unit, 1)
                        self.add(group, case, kind + "_" + field.split("_")[0], unit, value)
                    if kind == "bulk":
                        self.add(group, case, "cpu_per_gib", "s/GiB",
                                 stats["cpu_ms"] * 2**30 / (1000 * row["payload_B"]))
        self.key = current
        for row in data["standby"]:
            relay_resources(row["idle"], 1)
            name, idle = row["kind"], row["idle"]
            stats = idle["total"]
            self.add("standby", name, "ready", "ms", row["ready_ms"])
            self.add("standby", name, "cpu", "%", stats["cpu_ms"] / (10 * idle["seconds"]))
            self.add("standby", name, "rss", "MiB", stats["rss_B"] / 2**20)
            self.add("standby", name, "footprint", "MiB", stats["footprint_B"] / 2**20)
            self.add("standby", name, "interrupt_wakeups", "1/s", stats["interrupt_wakes"] / idle["seconds"])
            energy = stats.get("energy_nJ")
            self.add("standby", name, "estimated_power", "mW", None if energy is None else energy / 1e6 / idle["seconds"])

    def export(self, folder, prefix=""):
        result = []
        with (folder / (prefix + "performance.csv")).open("x", encoding="utf-8", newline="") as output, \
                (folder / (prefix + "samples.csv")).open("x", encoding="utf-8", newline="") as samples:
            table, raw = csv.writer(output, lineterminator="\n"), csv.writer(samples, lineterminator="\n")
            table.writerow(FIELDS)
            raw.writerow(("series", "index", "value"))
            for i, (key, (nums, files)) in enumerate(sorted(self.data.items()), 1):
                series_id = f"{prefix}{i}" if prefix else i
                row = dict(zip(FIELDS, (series_id, *key)))
                row.update(summary(nums), source=";".join(files))
                table.writerow([csv_field(row[k]) for k in FIELDS])
                raw.writerows((series_id, j, v) for j, v in enumerate(nums, 1))
                result.append(row)
        return result


def build(sources, output, versions, baselines):
    dataset = Dataset(versions, baselines)
    (output / "raw").mkdir()
    for path in sorted(sources):
        if path.is_symlink() or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*\.json", path.name):
            raise ValueError("Use simple, unique names for raw data")
        raw = path.read_bytes()
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON record: " + path.name)
        dataset.read(path.name, data)
        dataset.inputs[path.name]["sha256"] = hashlib.sha256(raw).hexdigest()
        with (output / "raw" / path.name).open("xb") as file:
            file.write(raw)
    return {"schema": 1, "percentiles": "p50: median; p95/p99: nearest rank, omitted for n=1; null is missing",
            "inputs": dataset.inputs,
            "series": dataset.export(output)}
