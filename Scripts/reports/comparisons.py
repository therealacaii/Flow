"""Pair like fixtures; never treat an emulator or a paced load as a device benchmark."""
import csv
import math


def calculate(series, versions, baselines):
    matrix = {}
    for row in series:
        key = tuple(row[k] for k in ("platform", "arch", "version", "group", "case", "metric"))
        if key in matrix:
            raise ValueError("ambiguous measurement series")
        matrix[key] = row
    current = {"macOS": versions["version"], "Linux": versions["linux"]}
    pairs, goals = [], []

    def compare(row, ref, statistic, higher, relation):
        if not ref or min(row["n"], ref["n"]) < 2:
            return
        if row["unit"] != ref["unit"]:
            raise ValueError("unit mismatch")
        a, b = ref[statistic], row[statistic]
        if a is None or b is None:
            return
        diff = b - a
        # Linux process CPU samples start as ticks. Subtracting two readings
        # expressed in seconds can give different floats for the same tick
        # count. Preserve both raw numbers and the delta in the export.
        roundoff = (row["platform"] == "Linux" and row["metric"] == "cpu_per_gib"
                    and a != b and math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-12))
        pairs.append(dict(series=row["id"], reference=ref["id"], comparison=relation,
                          statistic=statistic, unit=row["unit"], baseline=a, current=b, delta=diff,
                          percent=100 * diff / a if a else None, higher_is_better=higher,
                          roundoff=roundoff, regression=not roundoff and (b < a if higher else b > a)))

    def target(row, statistic, value, operator, threshold, unit, reference=None):
        if value is None:
            return
        passed = {"<": value < threshold, "<=": value <= threshold, ">=": value >= threshold}[operator]
        goals.append(dict(series=row["id"], reference=reference["id"] if reference else None,
                          platform=row["platform"], arch=row["arch"], group=row["group"], case=row["case"],
                          metric=row["metric"], statistic=statistic, value=value, operator=operator,
                          threshold=threshold, unit=unit, met=passed, emulated=row["arch"] == "x86_64"))

    for (platform, arch, version, group, case, metric), row in matrix.items():
        if current[platform] != version or not row["n"]:
            continue
        ref = matrix.get((platform, arch, baselines[platform], group, case, metric))
        if metric in {"selection", "main_gap", "parse", "names", "search", "fresh", "repeated",
                      "throughput", "cpu_per_gib", "rtt", "rss", "pss", "footprint", "cpu", "update",
                      "publish", "interrupt_wakeups", "loss"} or (group == "startup" and metric == "elapsed"):
            if group != "limit":
                stat = "p95" if metric in {"rtt", "main_gap", "update", "publish"} else "p50"
                compare(row, ref, stat, metric == "throughput", "previous-kit" if platform == "Linux" else "previous-source")
        if platform == "macOS":
            if group == "servers" and metric in ("selection", "main_gap"):
                target(row, "p95", row["p95"], "<", 50 if metric == "selection" else 16, "ms")
            continue
        if group == "idle" and case.startswith("offline/none/") and metric in ("cpu", "pss"):
            target(row, "p50", row["p50"], "<=", .5 if metric == "cpu" else 40, row["unit"])
        if group == "history" and case == "518400" and metric in ("day/union/repeat", "month/union/repeat"):
            target(row, "p95", row["p95"], "<", 100 if metric.startswith("day") else 300, "ms")
        if group == "limit" and metric == "deviation":
            target(row, "max-absolute", max(abs(row["min"]), abs(row["max"])), "<=", 5, "%")
        if group == "udp" and metric in ("lost", "duplicates", "late_packets"):
            target(row, "max", row["max"], "<=", 0, "packets")
        if group not in ("tcp", "udp", "echo") or not case.startswith(("flow/", "flow-monitor/")):
            continue
        mode, params = case.split("/", 1)
        standalone = matrix.get((platform, arch, version, group, "sing-box/" + params, metric))
        if not standalone:
            raise ValueError("unpaired standalone engine")
        if metric in ("throughput", "rtt", "cpu_per_gib"):
            compare(row, standalone, "p95" if metric == "rtt" else "p50", metric == "throughput", "same-engine")
        if metric == "rtt" and row["p95"] is not None and standalone["p95"] is not None:
            target(row, "p95-difference", row["p95"] - standalone["p95"], "<=", 1, "ms", standalone)
        # A paced transfer, including UDP at 512 pps, cannot establish capacity.
        if group == "echo" or (group == "tcp" and case.endswith("/0")):
            if metric == "throughput" and standalone["p50"]:
                target(row, "p50-ratio", 100 * row["p50"] / standalone["p50"], ">=", 90, "%", standalone)
            if group == "tcp" and metric == "cpu_per_gib" and mode == "flow-monitor":
                plain = matrix.get((platform, arch, version, group, "flow/" + params, metric))
                if plain and plain["p50"]:
                    target(row, "p50-change", 100 * (row["p50"] / plain["p50"] - 1), "<", 5, "%", plain)
    return {"pairs": pairs, "targets": goals,
            "scope": "Direction only. No significance tests. Linux CPU seconds per GiB use a relative and absolute "
                     "tolerance of 1e-12 for floating-point roundoff. Linux kit comparisons include engine changes. "
                     "Only the same-engine rows isolate the proxy path within one version. "
                     "Targets are fixture observations, not hardware qualification."}


def write(folder, data):
    for field in ("pairs", "targets"):
        rows = data[field]
        if not rows:
            continue
        with (folder / f"{field}.csv").open("x", encoding="utf-8", newline="") as out:
            table = csv.DictWriter(out, fieldnames=tuple(rows[0]), lineterminator="\n")
            table.writeheader()
            table.writerows(rows)
