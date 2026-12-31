"""Verify resource checks through the JSON reducer, independently of any lab files."""
import itertools
import unittest
from unittest.mock import patch

import metrics


def reduce_fixture(name, value):
    data = metrics.Dataset({"version": "2.7.2", "linux": "0.1.0-2"}, {"macOS": "2.7.1", "Linux": "0.1.0-1"})
    data.read(name + ".json", value)
    return data.data


class ResourceTests(unittest.TestCase):
    def test_swift_selection_and_each_traffic_mode(self):
        cpu = dict(user_us=2500, system_us=1000, wall_ms=1000, cpu_percent_one_core=.35)
        lookup = dict(names_ms=[1]*101, search_ms=[1]*101, indexed_search_ms=[1]*101, index_ms=1)
        profiles = [dict(n=n, selection_ms=[1]*101, main_gap_ms=[1]*101, parse_ms=[1]*31, commit_ms=1,
                         preview_ms=1, lookup=lookup, selection_process=cpu.copy()) for n in (100, 1000, 4096)]
        for old in (True, False):
            name = "mac-old-arm64" if old else "mac-arm64"
            modes = ["closed", "panel"] if old else ["closed", "panel", "history_live"]
            traffic = [dict(mode=m, windows=[dict(process=cpu.copy(), ticks=[{"update_ms": 1}]*5)
                                             for _ in range(4)]) for m in modes]
            row = dict(metadata=dict(arch="arm64", modes=modes), profiles=profiles, traffic=traffic)
            self.assertTrue(reduce_fixture(name, row))
            for process in (profiles[0]["selection_process"], traffic[-1]["windows"][-1]["process"]):
                with patch.dict(process, user_us=0), self.assertRaisesRegex(ValueError, "Swift CPU"):
                    reduce_fixture(name, row)
            for changed in (traffic[:-1], traffic+[traffic[0]], traffic[:-1]+[traffic[0]]):
                with patch.dict(row, traffic=changed), self.assertRaisesRegex(ValueError, "traffic modes"):
                    reduce_fixture(name, row)
            with patch.dict(row["metadata"], modes=modes[::-1]), self.assertRaisesRegex(ValueError, "traffic modes"):
                reduce_fixture(name, row)

    def test_relay_bulk_latency_and_standby(self):
        def sample(n):
            parts = [dict(cpu_ms=.125, rss_B=4096, footprint_B=5000, interrupt_wakes=1, pkg_wakes=0,
                          energy_nJ=78) for _ in range(n)]
            return dict(seconds=1, processes=parts, total={k: v*n for k, v in parts[0].items()})

        calls = []
        for i, n, proto, kind in itertools.product(range(3), (1, 8, 64), ("tcp", "udp"),
                                                    ("2.7.1", "current", "direct", "sing-box")):
            count = 1 if kind == "direct" else 2
            payload = 8*2**20 if proto == "tcp" else 768*1200
            size = 1024 if proto == "tcp" else 1200
            for quota in ((True, False) if kind in ("2.7.1", "current") else (False,)):
                calls.append(dict(repeat=i, kind=kind, n=n, protocol=proto, quota=quota, rtt_us=[123]*384,
                                  payload_B=payload, payload_MiB_s=payload/2**20, request_B=size, warmup_per_stream=3,
                                  charged_B=2*(payload+(3*n+384)*size) if quota else 0,
                                  latency=sample(count), bulk=sample(count)))
        standby = [dict(kind=k, ready_ms=10, idle=sample(1)) for k in ("service", "sing-box") for _ in range(3)]
        raw = dict(arch="arm64", schema=2, repeats=3, rows=calls, standby=standby,
                   cpu_clock=dict(cpu_ticks=24000, libproc_ns_per_tick=125/3, process_cpu_ns=10**6))
        self.assertTrue(reduce_fixture("mac-relay-arm64", raw))
        for s in (calls[0]["bulk"], calls[0]["latency"], standby[-1]["idle"]):
            with patch.dict(s["total"], cpu_ms=42), self.assertRaisesRegex(ValueError, "Relay resource total"):
                reduce_fixture("mac-relay-arm64", raw)

    def test_idle_process_totals(self):
        launch = dict(elapsed_ns=10, rss_KiB=1024, pss_KiB=512)
        rows = []
        for phase, ui, monitor in itertools.product(("offline", "proxy"), ("none", "window", "panel"), (True, False)):
            if phase == "proxy" and ui == "panel":
                continue
            names = ["flowd"] + ["flow"]*(ui != "none") + ["sing_box"]*(phase == "proxy")
            counters = dict(cpu_s=.01, cpu_pct_one_core=.25, rss_KiB=1024, pss_KiB=512)
            part = dict(counters, elapsed_s=4, user_ticks=1, sys_ticks=0)
            sample = dict(processes=dict.fromkeys(names, part), **{k: v*len(names) for k, v in counters.items()})
            rows.append(dict(phase=phase, ui=ui, monitor=monitor, service_verified=True,
                             stream_verified=phase == "proxy", samples=[sample]*5))
        raw = dict(arch="aarch64", cases=rows, windows=5, window_s=4, repeats=20, cpu_ticks_s=100,
                   startup=dict.fromkeys(("flowd", "panel", "window"), [launch]*20))
        self.assertTrue(reduce_fixture("arm64-idle", raw))
        with patch.dict(rows[-1]["samples"][0], pss_KiB=1), self.assertRaisesRegex(ValueError, "idle resource total"):
            reduce_fixture("arm64-idle", raw)

    def test_udp_checks_each_process_clock_before_combining(self):
        rows = []
        for mode, n in itertools.product(("sing-box", "flow", "flow-monitor"), (1, 8, 64)):
            cpu = {"sing_box": .12} if mode == "sing-box" else {"sing_box": .12, "flowd": .38}
            total = sum(cpu.values())
            sample = dict(sent=64, received=64, lost=0, duplicates=0, rx_B=76800, tx_B=76800, elapsed_s=1,
                          Mbit_s=.6144, loss_pct=0, rtt_ns=[123]*64, received_per_association=[64//n]*n,
                          send_lag_ns=[0]*64, after_window=0, max_send_lag_us=0, send_overrun_ns=0,
                          last_send_ns=63*10**9//64, cpu_pct_one_core=100*total, proxy_cpu_s=cpu,
                          proxy_cpu_s_per_GiB_rx=total*2**30/76800, proxy_end_pss_KiB=dict.fromkeys(cpu, 500),
                          end_pss_KiB=len(cpu)*500)
            rows.append(dict(mode=mode, connections=n, samples=[sample]*5))
        raw = dict(arch="aarch64", cases=rows, cpu_ticks_s=100, seconds=1, target_pps=64, repeats=5,
                   on_schedule=True, lossless=True)
        self.assertTrue(reduce_fixture("arm64-udp-perf", raw))
        times = rows[-1]["samples"][0]["proxy_cpu_s"]
        with patch.dict(times, sing_box=.125, flowd=.375), self.assertRaisesRegex(ValueError, "UDP process"):
            reduce_fixture("arm64-udp-perf", raw)

    def test_tcp_aggregate_clock_resolution(self):
        rows = []
        for mode, direction, n, rate in itertools.product(("sing-box", "flow", "flow-monitor"), ("rx", "tx"),
                                                          (1, 8, 64), (0, 100, 1000)):
            size = rate * 250000 if rate else 128 * 2**20
            size -= size % n
            sample = dict(elapsed_s=2, Mbit_s=size*8/2e6, proxy_cpu_s_per_GiB=.06*2**30/size)
            rows.append(dict(mode=mode, connections=n, direction=direction, target_Mbit_s=rate or None,
                             checked_app_totals=mode == "flow-monitor", payload_B=size, samples=[sample]*3))
        raw = dict(arch="aarch64", cases=rows, cpu_ticks_s=100, repeats=3)
        self.assertTrue(reduce_fixture("arm64-stream", raw))
        with patch.dict(rows[0]["samples"][0], proxy_cpu_s_per_GiB=.481), self.assertRaisesRegex(ValueError, "TCP CPU"):
            reduce_fixture("arm64-stream", raw)
