import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import collection
import controls
import generate
import metrics
import network
import runner
import supplement


class NativeRunnerTests(unittest.TestCase):
    def test_interrupted_measurement_stays_visible_and_does_not_replace_a_complete_run(self):
        workload = "arm64-old-stream"
        original = dict(attempt=17, name=workload, exit=1, start="2026-12-31T02:11:00Z", wall_s=131.5, sha256="d"*64)
        complete = dict(attempt=19, name=workload, exit=0, wall_s=215)
        trial = dict(id="failure", series="measurement-attempts", attempt=17, measurement=workload, result="fail",
                     exit=1, started_utc=original["start"], seconds=131.5, arch="arm64", platform="Linux",
                     source="supporting/attempt-17-arm64-old-stream.json", completed_as="completed",
                     emulated=False, container=True)
        success = dict(id="completed", series="mac-linux-v1", source="raw/arm64-old-stream.json", arch="arm64",
                       platform="Linux", result="pass", exit=0, seconds=215)
        plan = dict(profile="mac-linux-v1", steps=[complete], other_attempts=[original])
        collection.interrupted(plan, [trial, success])
        for rows in ([success], [trial], [trial, trial, success]):
            with self.assertRaises(ValueError):
                collection.interrupted(plan, rows)
        for target, change in ((trial, dict(result="pass")), (trial, dict(seconds=1)), (trial, dict(rerun=True)),
                               (trial, dict(emulated=True)), (trial, dict(completed_as="failure")),
                               (success, dict(source="raw/arm64-stream.json")), (complete, dict(attempt=16))):
            with patch.dict(target, **change), self.assertRaises(ValueError):
                collection.interrupted(plan, [trial, success])

    def test_partial_stream_cutoff_is_bound_to_the_generator_ipc_and_receivers(self):
        rx = dict(mode="sing-box", connections=1, direction="rx", target_Mbit_s=None, samples=[{}]*3)
        total = dict(accepted=1, handshake_ok=1, handler_errors=0)
        p = dict(mode="sing-box", connections=1, direction="tx", target_Mbit_s=None, case_index=2,
                 connection_index=1, connect_ns=1500, socks_rep=1, phase="connect", before=total, after=total)
        data = dict(stage="transfer", ok=False, exit=1, arch="aarch64", flow_version="0.1.0", package_version=None,
                    ipc=dict(major=1, minor=2), repeats=3, completed_cases=1, cases=[rx], progress=p,
                    receiver=total.copy(), error="AssertionError")

        def verify(name="arm64-old-stream"):
            return collection.stream_failure(name, data, {"linux": "0.1.0-2"}, {"Linux": "0.1.0-1"})

        self.assertEqual(verify()["progress"]["socks_rep"], 1)
        with self.assertRaises(ValueError):
            verify("arm64-stream")
        for target, change in ((data, dict(ok=True)), (data, dict(arch="x86_64")), (data, dict(flow_version="9")),
                               (data, dict(completed_cases=2)), (data["ipc"], dict(minor=5)),
                               (p, dict(connection_index=2)), (p, dict(phase="setup")), (p, dict(socks_rep=0)),
                               (total, dict(handshake_ok=0)), (rx, dict(direction="tx")), (rx, dict(samples=[]))):
            with patch.dict(target, **change), self.assertRaises(ValueError):
                verify()

    def test_resource_totals_need_matching_process_counters(self):
        swift = dict(user_us=2500, system_us=1000, wall_ms=1000, cpu_percent_one_core=.35)
        metrics.swift_cpu(swift)
        for change in (dict(system_us=1), dict(wall_ms=0), dict(cpu_percent_one_core=1), dict(user_us=-1)):
            with patch.dict(swift, **change), self.assertRaises(ValueError):
                metrics.swift_cpu(swift)

        one = dict(cpu_ms=.75, energy_nJ=78, rss_B=512, footprint_B=625, interrupt_wakes=1, pkg_wakes=0)
        sample = dict(seconds=1, processes=[one, one.copy()], total={k: 2*v for k, v in one.items()})
        metrics.relay_resources(sample, 2)
        for key in one:
            with patch.dict(sample["total"], {key: 0 if one[key] else 1}), self.assertRaises(ValueError):
                metrics.relay_resources(sample, 2)
        with patch.dict(one, energy_nJ=None):
            with self.assertRaisesRegex(ValueError, "energy"):
                metrics.relay_resources(sample, 2)
            with patch.dict(sample["total"], energy_nJ=None):
                metrics.relay_resources(sample, 2)

        idle = dict(cpu_s=.03, cpu_pct_one_core=.75, rss_KiB=150, pss_KiB=125)
        daemon = dict(**idle, user_ticks=2, sys_ticks=1, elapsed_s=4)
        idle["processes"] = {"flowd": daemon}
        metrics.idle_resources(idle, {"flowd"}, 100)
        with self.assertRaises(ValueError):
            metrics.idle_resources(idle, {"flowd", "flow"}, 100)
        for part, key in ((daemon, "sys_ticks"), (daemon, "elapsed_s"), (idle, "rss_KiB"), (idle, "cpu_pct_one_core")):
            with patch.dict(part, {key: 0}), self.assertRaises(ValueError):
                metrics.idle_resources(idle, {"flowd"}, 100)

        udp = dict(proxy_cpu_s={"sing_box": .12, "flowd": .38}, elapsed_s=4, rx_B=2**20, cpu_pct_one_core=12.5,
                   proxy_cpu_s_per_GiB_rx=512, proxy_end_pss_KiB={"sing_box": 200, "flowd": 300}, end_pss_KiB=500)
        metrics.udp_resources(udp, "flow-monitor", 100)
        with patch.dict(udp, proxy_cpu_s={"sing_box": .125, "flowd": .375}), self.assertRaisesRegex(ValueError, "UDP process"):
            metrics.udp_resources(udp, "flow-monitor", 100)
        for key in ("elapsed_s", "rx_B", "cpu_pct_one_core", "proxy_cpu_s_per_GiB_rx", "end_pss_KiB"):
            with patch.dict(udp, {key: 0}), self.assertRaises(ValueError):
                metrics.udp_resources(udp, "flow-monitor", 100)
        with patch.dict(udp, rx_B=0, proxy_cpu_s_per_GiB_rx=None):
            metrics.udp_resources(udp, "flow", 100)
        with self.assertRaisesRegex(ValueError, "UDP process"):
            metrics.udp_resources(udp, "sing-box", 100)
        metrics.stream_ticks({"proxy_cpu_s_per_GiB": .15999999999999}, 128 * 2**20, 100)
        for cost in (.161, -.16, None, False, float("inf")):
            with self.assertRaisesRegex(ValueError, "TCP CPU"):
                metrics.stream_ticks({"proxy_cpu_s_per_GiB": cost}, 128 * 2**20, 100)

    def test_delivery_trial_distinguishes_closed_controls_and_missing_echoes(self):
        trial = dict(sent=2048, send_lag_ns=[0]*2048, last_send_ns=2047*10**9//512,
                     rtt_ns=[None]*3+[1000]*2045, elapsed_s=19.01, after_window=0,
                     by_1s=2045, later=0, unanswered=3, not_at_gateway=[0], gateway_send_failed=[1],
                     closed=[0], closed_after_probe=[0], probe_unanswered=[1], duplicates=0,
                     duplicate_requests=0, gateway_errors=1,
                     udp_counters=dict(NoPorts=1, InErrors=0, RcvbufErrors=0, SndbufErrors=0))
        self.assertEqual(supplement.delivery_counts(trial), 1)
        for change in (dict(elapsed_s=4), dict(closed_after_probe=[]), dict(closed=[64]), dict(probe_unanswered=[0]),
                       dict(not_at_gateway=[1]), dict(gateway_send_failed=[100]), dict(not_at_gateway=[0,0])):
            with patch.dict(trial, **change), self.assertRaises(ValueError):
                supplement.delivery_counts(trial)

    def test_native_receipt_recheck_is_read_only(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            receipt = {"schema":1, "commit":"a"*40}
            runner.save_or_check(folder, receipt)
            file = folder / "runner.json"
            original = file.stat()
            runner.save_or_check(folder, receipt)
            self.assertEqual(original.st_mtime_ns, file.stat().st_mtime_ns)
            with self.assertRaisesRegex(ValueError, "changed native"):
                runner.save_or_check(folder, {**receipt,"commit":"b"*40})
            self.assertEqual(file.read_text(), generate.encode(receipt))

    def test_echo_requires_fixed_volume_processes_and_quota_directions(self):
        q = dict(quota_B=8192, used_B=8192, rx_B=3584, tx_B=4608, eof=True)
        obj = dict(mode="profile", arch="aarch64", quota=q)
        for key, workers in [("fixture", []), ("sing_box_fixture", ["sing_box"]),
                             ("flowd_sing_box_fixture", ["sing_box", "flowd"])]:
            tcp = [dict(connections=n, rtt_ns=[123] * max(1024,32*n), echo_B_each_way_per_round=16*2**20,
                        elapsed_s_per_round=[1.0]*4, rx_MiB_s=16.0, proxy_cpu_s_each_round=[dict.fromkeys(workers,.01)]*4,
                        proxy_cpu_s=dict.fromkeys(workers,.04), proxy_cpu_s_per_GiB_rx=.64*len(workers))
                   for n in (1,8,64)]
            obj[key] = dict(tcp=tcp, udp_rtt_1200_B=dict(rtt_ns=[456]*200))
        def verify():
            metrics.Dataset(generate.versions(), {}).read("arm64-profile.json", obj)
        verify()
        with patch.dict(q, rx_B=4608, tx_B=3584), self.assertRaisesRegex(ValueError, "quota boundary"):
            verify()
        for change in (dict(echo_B_each_way_per_round=1), dict(rx_MiB_s=15), dict(proxy_cpu_s={}),
                       dict(proxy_cpu_s_per_GiB_rx=0), dict(elapsed_s_per_round=[0]*4)):
            with patch.dict(obj["flowd_sing_box_fixture"]["tcp"][0], **change), self.assertRaisesRegex(ValueError, "TCP echo"):
                verify()

    def test_native_ci_job_names_and_missing_or_extra_trials(self):
        experiments = {k for k in controls.NATIVE_MODES if k not in ("rate", "upload")}
        experiments.update(f"{m}-{n}" for m in ("rate", "upload") for n in (1,2,3))
        experiments.update(runner.EXTRAS)
        for arch in ("arm64", "amd64"):
            wanted = {arch + "-" + task for task in experiments}
            self.assertEqual(wanted, runner.workloads(arch))
            for wrong in (wanted - {arch + "-history_series"}, wanted | {"old-sample"}):
                with self.assertRaisesRegex(ValueError, "job list"):
                    runner.samples(dict.fromkeys(wrong), arch, {}, {})

    def test_control_with_a_different_driver_cannot_replace_the_package_check(self):
        binaries = dict.fromkeys(("flowctl", "flowd", "sing-box", "xray"), "a"*64)
        raw = dict(seconds=67.1234, exit=0, checks=["PASS"], sha256=binaries)
        row = dict(raw, arch="x86_64", platform="Linux", seconds=67.123, emulated=True,
                   container=True, rerun=True, source=network.REPEATS, result="pass")
        def verify():
            network.repeats({"driver":raw}, {"driver":row}, binaries)
        verify()
        for value in (dict(emulated=False), dict(repeat_of="matrix"), dict(sha256={}), dict(earlier=True),
                      dict(result="fail"), dict(seconds=10), dict(source=network.SOURCE)):
            with patch.dict(row, **value), self.assertRaises(ValueError):
                verify()

    def test_repack_and_path_checks_require_the_measured_files(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "supporting").mkdir()
            name = "flow_1.0.0-1_arm64.deb"
            files = {name:"a"*64}
            apps = dict.fromkeys(("sing-box", "xray", "flowd"), "b"*64)
            tools = {path: {"sha256":"d"*64} for path in ("Scripts/security/inventory.py", "Scripts/qa/verify-dmg.sh")}
            report = dict(primary_linux_series="test", source={"inventory":tools},
                          artifacts=[dict(name=name, platform="Linux", arch="arm64", bytes=64, sha256=files[name])])
            scans = dict(package=dict(scanner_sha256="d"*64,
                                      files={name:dict(sha256=files[name], package_B=64, payload_stream_B=100, control_B=5)}),
                         image=dict(scanner_sha256="d"*64, verify_sha256="d"*64, files={}))
            builds = dict(sha256=files, toolchain_image_sha256="e"*64, path_scans=scans,
                          repack=dict(sha256=files, identical=True, toolchain_image_sha256="e"*64),
                          clean={cpu:dict(changed=[], sha256={**apps,**(files if cpu=="arm64" else {})})
                                 for cpu in ("arm64","amd64")},
                          go_archives={cpu:dict(sha256="f"*64, programs={k:apps[k] for k in ("sing-box","xray")})
                                       for cpu in ("arm64","amd64")},
                          file_payload_B={name:99})
            def verify():
                (folder / "supporting/builds.json").write_text(generate.encode(builds))
                with patch.object(generate.collection, "applications", return_value=apps):
                    generate.verify_rebuild(folder, report)
            verify()
            for entry, change in ((builds["repack"], dict(identical=False)),
                                  (builds["clean"]["arm64"], dict(sha256=apps)),
                                  (builds["go_archives"]["amd64"], dict(programs={})),
                                  (scans["package"], dict(scanner_sha256="c"*64)),
                                  (scans["package"]["files"][name], dict(package_B=63)),
                                  (scans["package"]["files"][name], dict(payload_stream_B=1))):
                with patch.dict(entry, **change), self.assertRaises(ValueError):
                    verify()

    def test_strict_interval_is_separate_from_the_command_exit(self):
        trial = dict(case=["tunnel", "test"], exit=0, checks=[network.RESTORED, network.CONTROL],
                     timing=["Timing: UDP control rejected with EPERM 400 ms after request",
                             "Timing: ms from request last_absent_query=120.51 newtable_received=130.84",
                             network.DIRECT+"20.11, 20.25"])
        hit = network.observation(trial)
        self.assertEqual(hit["result"], "partial")
        self.assertTrue(hit["controls"] and hit["restored"])
        self.assertFalse(hit["strict"])
        self.assertEqual(hit["before_filter_ms"], [20.11, 20.25])
        with patch.dict(trial, timing=trial["timing"][:-1]+[network.DIRECT+"120.51"]), \
                self.assertRaisesRegex(ValueError, "unconfirmed"):
            network.observation(trial)
        trial["checks"].append(network.STRICT)
        with self.assertRaisesRegex(ValueError, "contradictory"):
            network.observation(trial)
        trial["timing"].pop()
        self.assertEqual(network.observation(trial)["result"], "pass")
        trial["checks"].remove(network.CONTROL)
        with self.assertRaisesRegex(ValueError, "without TAP"):
            network.observation(trial)
        trial.update(exit=139, checks=[])
        self.assertEqual(network.observation(trial)["result"], "fail")

    def test_tap_fixture_cannot_pass_on_restoration_alone(self):
        trial = dict(case=["tunnel", "trixie", "system", "managed", "check-policy"],
                     exit=0, checks=[network.RESTORED], timing=[])
        with self.assertRaisesRegex(ValueError, "TAP controls"):
            network.observation(trial)
        with patch.dict(trial, case=["tunnel", "resolute", "system", "deny"]):
            self.assertEqual(network.observation(trial)["result"], "pass")
        with patch.dict(trial, case=["tunnel", "resolute", "system", "lost-active"]):
            with self.assertRaisesRegex(ValueError, "withdrawal"):
                network.observation(trial)
            trial["timing"] = [network.WITHDRAWN + "1.25 ms"]
            self.assertEqual(network.observation(trial)["withdrawal_ms"], 1.25)
        trial.update(checks=[network.RESTORED, network.CONTROL, network.STRICT], timing=["no UDP control rejected with EPERM"])
        with self.assertRaisesRegex(ValueError, "blocked UDP"):
            network.observation(trial)

    def test_repeat_cannot_point_to_an_identical_scenario_from_another_build(self):
        raw = dict(case=["matrix","noble-amd64"], checks=["PASS"], exit=0, started_utc="2026-01-02T00:00:00Z",
                   seconds=1.5, timing=[])
        case = dict(arch="x86_64", platform="Linux", container=True, emulated=True, scenario=raw["case"],
                    source=network.SOURCE, result="pass", series="current", **raw)
        rows = {"main": case, "previous": dict(case, series="old", earlier=True),
                "retry": dict(case, source=network.REPEATS, series="repeat", repeat_of="main")}
        network.repeats({"retry": raw}, rows, {}, "current")
        for change in (dict(repeat_of="previous"), dict(repeat_of="missing"), dict(emulated=False)):
            with patch.dict(rows["retry"], **change), self.assertRaisesRegex(ValueError, "unverified repeat"):
                network.repeats({"retry": raw}, rows, {}, "current")
        with patch.dict(case, series="old"), self.assertRaisesRegex(ValueError, "unverified repeat"):
            network.repeats({"retry": raw}, rows, {}, "current")

    def test_driver_revisions_require_the_specific_earlier_and_later_scripts(self):
        source = "linux/integration/check.py"
        receipts = dict(attempts={"retry": {"case": ["check"]}, "recheck": {"case": ["check"]}},
                        drivers={"retry": "original", "recheck": "revised"},
                        fixture_sha256={"before": {source: "a"*64}, "after": {source: "b"*64}})
        rows = {name: {"fixture_revision": version} for name, version in receipts["drivers"].items()}
        tree = {source: {"sha256": "b"*64}}
        network.verify_drivers(receipts, rows, tree)
        with patch.dict(rows["retry"], fixture_revision="revised"), self.assertRaisesRegex(ValueError, "labels"):
            network.verify_drivers(receipts, rows, tree)
        with patch.dict(tree[source], sha256="a"*64), self.assertRaisesRegex(ValueError, "sources"):
            network.verify_drivers(receipts, rows, tree)

    def test_client_control_cannot_exchange_a_signal_for_a_success_or_device_result(self):
        failed = dict(ok=False, stage="monitor", completed=33, attempt=34, repetitions=100,
                      original_B=198, unknown_B=363, child_phase="payload", child_exit=-11, error="ClientExit")
        self.assertEqual(controls.client_outcome(failed, True), "fail")
        for update in (dict(ok=True), dict(child_exit=0), dict(child_exit=1), dict(attempt=33),
                       dict(stage="owner_policy"), dict(unknown_B=364)):
            with patch.dict(failed, **update), self.assertRaises(ValueError):
                controls.client_outcome(failed, True)
        clean = dict(ok=True, stage="done", completed=100, attempt=100, repetitions=100, installed=False)
        self.assertEqual(controls.client_outcome(clean, False), "pass")
        with self.assertRaises(ValueError):
            controls.client_outcome(clean, True)
        for update in (dict(child_exit=-11), dict(unknown_B=1100), dict(completed=99), dict(installed=True)):
            with patch.dict(clean, **update), self.assertRaises(ValueError):
                controls.client_outcome(clean, False)

    def test_client_profiles_distinguish_installed_and_direct_comparisons(self):
        self.assertEqual(controls.client_profile("tcp-client-binfmt-1"), ("binfmt", True, False, False))
        self.assertEqual(controls.client_profile("tcp-client-control-explicit-2"), ("explicit", False, False, False))
        self.assertEqual(controls.client_profile("tcp-client-baseline-binfmt-3"), ("binfmt", True, True, False))
        self.assertEqual(controls.client_profile("tcp-client-temphome-binfmt-1"), ("binfmt", False, False, True))
        self.assertEqual(controls.client_profile("handoff-default-installed"), ("native", True, False, False))
        self.assertEqual(controls.client_profile("handoff-explicit-standalone"), ("explicit", False, False, False))
        with self.assertRaises(ValueError):
            controls.client_profile("handoff-temporary-installed")
        for key in ("baseline-explicit-2", "temphome-native-1", "native-2", "control-1", "control-baseline-binfmt-1"):
            with self.assertRaises(ValueError):
                controls.client_profile("tcp-client-" + key)

    def test_desktop_pass_alone_cannot_confirm_focus_and_wayland(self):
        sessions = ["PASS: GTK X11 en session", "PASS: GTK X11 ru session", "PASS: GTK Wayland en scale 1 session",
                    "PASS: GTK Wayland ru scale 2 session",
                    "PASS: Secret Service rollback, superseded import, replacement and temporary profiles"]
        focus = "PASS: AT-SPI names, X11 keyboard navigation, upload to panel and back, panel close"
        old = "PASS: AT-SPI names, X11 keyboard navigation, focus restoration and panel close"
        checks = ["test result: ok. 1 passed; 0 failed; 0 ignored;"] * 4 + sessions + [focus, focus, "PASS: native desktop"]
        controls.desktop_checks({"checks": checks}, True)
        for invalid in ([checks[-1]], checks[:-3] + [focus, checks[-1]], [s.replace(focus, old) for s in checks],
                        [s.replace("scale 2", "scale 1") for s in checks], [s.replace("1 passed", "0 passed") for s in checks]):
            with self.assertRaisesRegex(ValueError, "incomplete desktop checks"):
                controls.desktop_checks({"checks": invalid}, True)

    def test_network_study_rejects_relabelled_trials(self):
        case = dict(case=["proxy","arm64"], exit=1, timing=[],
                    started_utc="2026-01-02T00:00:00Z", seconds=3.0)
        group = dict(cases={"case":case}, series="local", profile="test")
        row = dict(id="case", scenario=case["case"], result="fail", checks=[], platform="Linux", arch="arm64",
                   series="local", emulated=False, container=True, source=network.SOURCE, **case)
        def verify():
            return network.reconcile(group, {"case":row}, "", network.stamp("2026-01-03T00:00:00Z"))
        with patch.dict(network.PROFILES, test=(1, network.digest({"case": case["case"]}))):
            self.assertEqual(verify()["zero_exit"], 0)
            for change in (dict(earlier=True), dict(emulated=True), dict(exit=0), dict(result="pass"),
                           dict(seconds=1), dict(repeat_of="another")):
                with patch.dict(row, **change), self.assertRaisesRegex(ValueError, "differs from fixture"):
                    verify()
            with patch.dict(case, case=["other"]), self.assertRaisesRegex(ValueError, "matrix"):
                verify()

    def test_archived_failure_cannot_disappear_or_borrow_current_programs(self):
        trial = dict(case=["proxy", "arm64"], exit=1, timing=[],
                     started_utc="2026-01-02T00:00:00Z", seconds=3.0)
        replay = dict(trial, exit=0, checks=["PASS"])
        original = dict(id="case", scenario=trial["case"], result="fail", checks=[], platform="Linux", arch="arm64",
                        series="old", emulated=False, container=True, source=network.SOURCE, **trial)
        repeat = dict(original, id="retry", result="pass", source=network.REPEATS,
                      repeat_of="case", series="retry", **replay)
        watch = dict(original, id="watch-case", result="pass", series="watch", **replay)
        old = {r["id"]: r for r in (original, watch, repeat)}
        packages = {"x.deb": "a"*64}
        main = dict(cases={"case": trial}, profile="test", series="old", packages=packages)
        other = dict(main, cases={"case": replay}, series="watch")
        applications = dict.fromkeys(("flowd", "flowctl", "sing-box", "xray"), "c"*64)
        current = {**applications, "flowd": "d"*64}
        tests = {"earlier-01-case": dict(original, earlier=True, id="earlier-01-case",
                                         source="supporting/earlier-01-linux-scenarios.json"),
                 "retry": dict(repeat, earlier=True, repeat_of="earlier-01-case",
                               source="supporting/earlier-01-linux-repeats.json")}
        end = network.stamp("2026-01-03T00:00:00Z")
        with tempfile.TemporaryDirectory() as work, \
                patch.dict(network.PROFILES, test=(1, network.digest({"case": trial["case"]}))), \
                patch.object(generate.collection, "applications", return_value=current):
            root = Path(work)
            supporting = root / "supporting"
            supporting.mkdir()
            earlier = dict(series="old", tests=list(old.values()), packages=packages,
                           binaries=dict(arm64=applications, amd64=applications), udp_sources={},
                           network=dict(primary=network.reconcile(main, old, "", end),
                                        watch=network.reconcile(other, old, "watch-", end)))
            for cpu, machine in (("arm64", "aarch64"), ("amd64", "x86_64")):
                for key in (cpu+"-udp-perf", "udp-tail-"+cpu, "udp-delivery-"+cpu, "fd-load-"+cpu):
                    path = supporting / ("earlier-01-" + key + ".json")
                    ident = "earlier-01-" + ("" if key.startswith("fd-load-") else "bench-") + key
                    result = "fail" if key == "fd-load-arm64" else "pass"
                    tests[ident] = dict(id=ident, source="supporting/"+path.name, result=result, platform="Linux",
                                        earlier=True, exit=int(result == "fail"), arch="arm64" if cpu=="arm64" else machine,
                                        emulated=cpu=="amd64")
                    path.write_text(generate.encode(dict(arch=machine if key.endswith("perf") else cpu,
                                                         emulated=cpu=="amd64", sha256=applications,
                                                         ok=result=="pass", exit=int(result=="fail"))))
                    earlier["udp_sources"][path.name] = generate.sha(path)
            for suffix, data in (("", earlier), ("-linux-scenarios", dict(primary=main, watch=other)),
                                 ("-linux-repeats", dict(series="old", attempts={"retry": replay}, packages=packages))):
                (supporting / f"earlier-01{suffix}.json").write_text(generate.encode(data))
            report = dict(input_sha256=generate.input_hashes(root), primary_linux_series="new")

            def verify(rows=tests, release=None):
                with patch.object(network, "archived_udp_result",
                                  side_effect=lambda *args: "pass" if args[-1]["ok"] else "fail"):
                    network.archived(root, report, "earlier-01", rows, release or {"x.deb": "b"*64}, end)

            verify()
            with self.assertRaisesRegex(ValueError, "dropped"):
                verify({"retry": tests["retry"]})
            with patch.dict(tests["retry"], repeat_of="case"), self.assertRaisesRegex(ValueError, "relabeled"):
                verify()
            with patch.dict(tests["earlier-01-fd-load-arm64"], result="pass", exit=0), \
                    self.assertRaisesRegex(ValueError, "UDP outcome"):
                verify()
            with patch.dict(tests["earlier-01-bench-udp-tail-amd64"], earlier=False), \
                    self.assertRaisesRegex(ValueError, "UDP outcome"):
                verify()
            with patch.dict(report["input_sha256"]):
                del report["input_sha256"]["supporting/earlier-01.json"]
                with self.assertRaisesRegex(ValueError, "missing archived evidence"):
                    verify()
            with self.assertRaisesRegex(ValueError, "reused"):
                verify(release=packages)
            with patch.dict(current, flowd=applications["flowd"]), self.assertRaisesRegex(ValueError, "UDP program"):
                verify()
            with patch.dict(report["input_sha256"], {"supporting/earlier-01-amd64-udp-perf.json": "0"*64}), \
                    self.assertRaisesRegex(ValueError, "UDP checksum"):
                verify()

    def test_inventory_requires_helpers_and_rejects_a_different_architecture(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            version = generate.versions()["linux"]
            values = {name: "a" * 64 for name in runner.FILES}
            values[f"/packages/flow_{version}_arm64.deb"] = "b" * 64
            values.update({s.removeprefix("linux/"): generate.sha(generate.ROOT / s) for s in runner.SOURCES})
            lines = [f"{value}  {name}\n" for name, value in values.items()]
            file = folder / "inputs.sha256"
            file.write_text("".join(lines))
            result = runner.image_inputs(folder, "arm64", version)
            self.assertEqual(len(result["script_sha256"]), 14)
            with self.assertRaisesRegex(ValueError, "image input"):
                runner.image_inputs(folder, "amd64", version)
            for wrong in (lines[:-1], lines + lines[:1], lines[:-1] + ["0" * 64 + lines[-1][64:]]):
                file.write_text("".join(wrong))
                with self.assertRaisesRegex(ValueError, "image|sources"):
                    runner.image_inputs(folder, "arm64", version)

    def test_runner_and_lab_share_counts_but_identify_the_generator_separately(self):
        obj = dict(version="0.1.0-2", ok=True, generator_arch="x86_64", script_sha256="b"*64,
                   ipc={"major": 1, "minor": 5}, reopened=True, completed=2048, pairs=2048, baseline_B=5,
                   expected=11264, first=[11264,11264], second=[11264,11264])
        def verify():
            runner.extra(None, "history_series", obj, "b"*64, "x86_64", "0.1.0-2")
        verify()
        for change in (dict(generator_arch="aarch64"), dict(reopened=False), dict(script_sha256="c"*64),
                       dict(ok=False), dict(completed=2047)):
            with patch.dict(obj, **change), self.assertRaises(ValueError):
                verify()

    def test_native_sqlite_and_tcp_require_latest_runtime_checks(self):
        version = "0.1.0-2"
        hashes = {p:"d"*64 for p in ("flowctl", "flowd", "sing-box", "xray")}
        base = dict(execution="native (operator supplied)", arch="aarch64", generator_arch="aarch64",
                    emulated=False, sha256=hashes, version=version)
        store = dict(**base, scenarios=[{},{}], settings=dict(repeats="101", arch="aarch64"),
                     test_sha256="a"*64)
        tools = {"database": {"sha256":"a"*64}}
        with self.assertRaisesRegex(ValueError, "SQLite API"):
            controls.native_job("arm64-database", store, "arm64", version, hashes, tools)
        store["settings"]["api"] = "compare_range"
        controls.native_job("arm64-database", store, "arm64", version, hashes, tools)
        tcp = dict(**base, stage="done", cases=[{}]*54, repeats=3,
                   ipc={"major": 1, "minor": 5}, package_version=version)
        with self.assertRaisesRegex(ValueError, "handshake"):
            controls.native_job("arm64-stream", tcp, "arm64", version, hashes, tools)
        tcp["receiver"] = dict(accepted=1314, handshake_ok=1314, handler_errors=0)
        controls.native_job("arm64-stream", tcp, "arm64", version, hashes, tools)

    def test_missing_gtk_duration_is_not_a_measured_selection(self):
        event = dict(pick_ns=321, apply_ns=456, refresh_ns=789)
        data = dict(arch="arm64", runs=[dict(profiles=n, samples=[event]*101, after={})
                                      for n in (100, 1000, 4096)])
        def verify():
            metrics.Dataset(generate.versions(), {}).read("arm64-gtk.json", data)
        verify()
        for v in (None, True, 0, -1):
            with patch.dict(event, refresh_ns=v), self.assertRaisesRegex(ValueError, "GTK timing"):
                verify()
