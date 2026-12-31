import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import ci
import collection
import comparisons
import controls
import generate
import guide
import history
import metrics
import record
import supplement


def fixture(directory):
    """Tiny synthetic artifacts, never executable. Exercise both supported layouts."""
    versions = generate.versions()
    linux = versions["linux"]
    for folder, product, cpu in (("flow-dmg", "mac", "arm64"), ("flow-dmg-intel", "mac", "x86_64"),
                                 ("flow-linux-arm64", "linux", "arm64"), ("flow-linux-amd64", "linux", "amd64")):
        base = directory / folder
        base.mkdir(parents=True)
        if product == "mac":
            name, version = f"Flow macOS {cpu}", versions["version"] + "+" + versions["build"]
            payload = ["FlowMeter", "FlowVPNHost", "FlowVPNService"]
            suffix = "" if cpu == "arm64" else "-x86_64"
            files = [f"Flow-{versions['version']}{suffix}.dmg"]
        else:
            triple = "aarch64" if cpu == "arm64" else "x86_64"
            name, version = f"flow Linux {triple}-unknown-linux-gnu", linux
            payload = ["flow", "flowctl", "flowd", "flow-netd"]
            files = []
            for package in ("flow", "flow-headless", "flow-ui", "flow-xray"):
                files.extend([f"{package}_{linux}_{cpu}.deb", f"{package}-{linux}.{triple}.rpm"])
        receipts = []
        for file in files:
            generate.write(base / file, "synthetic input " + file)
            receipts.append(generate.sha(base / file) + "  ./" + file)
        generate.write(base / f"hashes-{cpu}.sha256", "\n".join(receipts) + "\n")
        bom = dict(bomFormat="CycloneDX", specVersion="1.5", version=1, components=[],
                   metadata={"component": dict(type="application", name=name, version=version)})
        scan = []
        for program in payload + ["sing-box", "xray"]:
            digest = hashlib.sha256((program + cpu).encode()).hexdigest()
            bom["components"].append(dict(name=program, type="application", version=version.split("+")[0],
                                          hashes=[dict(alg="SHA-256", content=digest)],
                                          licenses=[{"license": {"id": "MIT"}}]))
            if program not in payload:
                scan.append(dict(executable=program, sha256=digest, symbol_matches=[], package_only=[], module_only=[],
                                 go="test", version="fixture", db_updated="2000-01-01"))
        generate.write(base / f"{product}-{cpu}.cdx.json", json.dumps(bom))
        generate.write(base / f"go-{cpu}.json", json.dumps(scan))


class ReportTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.packages = self.root / "artifacts"
        self.work = self.root / "work"
        inventory = {"fixture.py": dict(sha256=hashlib.sha256(b"example").hexdigest(), executable=True)}
        self.state = {"head": "a" * 40, "dirty": False, "source_sha256": generate.source_digest(inventory),
                      "files": 1, "inventory": inventory}
        jobs = {k: {"result": "success"} for k in
                ("macos", "macos-intel", "sequoia", "release-security", "release-linux", "release-codeql")}
        jobs["macos"]["outputs"] = {"version": generate.versions()["version"]}
        env = patch.dict(os.environ, GITHUB_ACTIONS="true", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1",
                         GITHUB_REPOSITORY="therealacaii/Flow", GITHUB_SHA=self.state["head"],
                         GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="workflow_dispatch",
                         GITHUB_WORKFLOW_REF="therealacaii/Flow/.github/workflows/check.yml@refs/heads/main",
                         FLOW_WORKFLOW_SHA=self.state["head"], FLOW_JOB_RESULTS=json.dumps(jobs))
        source = patch.object(generate, "source", return_value=self.state)
        subject = patch.object(ci.subprocess, "check_output", return_value="Synthetic change")
        registry = patch.object(ci, "REGISTRY", self.root / "registry")
        for mock in (source, subject, env, registry):
            mock.start()
            self.addCleanup(mock.stop)
        fixture(self.packages)

    def test_ci_archive_bound_to_each_byte_and_cannot_replace(self):
        dest = ci.prepare(self.packages, self.work, "123")
        verified = self.work / "verified"
        generate.verify(dest, verified)
        with ZipFile(next((self.work / "review").glob("*.zip"))) as archive:
            self.assertIsNone(archive.testzip())
            self.assertIn(f"{dest.name}/index.html", archive.namelist())
        self.assertEqual(len((dest / "checksums.sha256").read_text().splitlines()), 18)
        self.assertEqual(json.loads((dest / "performance.json").read_bytes())["series"], [])
        self.assertNotIn("internal audit", (dest / "security-audit.en.md").read_text())
        original = generate.manifest(dest)
        with self.assertRaisesRegex(ValueError, "already exists"):
            generate.build(self.work / "inputs", verified, dest.parent)
        self.assertEqual(original, generate.manifest(dest))
        next(verified.glob("*.deb")).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed release bytes"):
            generate.verify(dest, verified)
        (dest / "performance.csv").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed report"):
            generate.verify(dest)

    def test_mismatched_scanner_results_stop_collection(self):
        path = self.packages / "flow-linux-amd64/go-amd64.json"
        scan = json.loads(path.read_bytes())
        scan[0]["sha256"] = "0" * 64
        path.write_text(json.dumps(scan))
        with self.assertRaisesRegex(ValueError, "unverified Go scan"):
            ci.prepare(self.packages, self.work, "123")

    def test_ci_cannot_reuse_the_identity_of_an_archived_local_report(self):
        v = generate.versions()
        folder = ci.REGISTRY / f"{v['version']}-{v['build']}"
        folder.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "registered report"):
            ci.prepare(self.packages, self.work, "123")
        self.assertFalse(self.work.exists())

    def test_source_inventory_works_outside_git_and_checks_mode(self):
        dest = ci.prepare(self.packages, self.work, "123")
        example = self.root / "fixture.py"
        example.write_bytes(b"example")
        example.chmod(0o755)
        generate.verify(dest, sources=self.root)
        example.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "changed source"):
            generate.verify(dest, sources=self.root)
        entry = self.state["inventory"]["fixture.py"]
        for path in ("../outside", "./nested", "/outside", "a\\b", "foo\nbar"):
            with self.assertRaisesRegex(ValueError, "source name"):
                generate.source_digest({path: entry})

    def test_inventory_includes_public_guides_and_excludes_versioned_outputs(self):
        for path in (*guide.INPUTS, "Docs/quality/PERFORMANCE.md", "Docs/quality/PERFORMANCE.en.md",
                     "Docs/reports/README.md", "Docs/reports/README.en.md", "README.md", "README.en.md"):
            self.assertTrue(any(path == base or path.startswith(base + "/") for base in generate.SOURCE_SCOPE))
        for path in ("Docs/reports/2.7.2-58/report.json", "build/owner-only.md"):
            self.assertFalse(any(path == base or path.startswith(base + "/") for base in generate.SOURCE_SCOPE))

    def test_workflow_requires_matching_run_commit_and_complete_job_results(self):
        jobs = json.loads(os.environ["FLOW_JOB_RESULTS"])
        jobs["release-linux"]["result"] = "skipped"
        for change in (dict(GITHUB_ACTIONS="false"), dict(GITHUB_RUN_ID="2"), dict(GITHUB_SHA="b" * 40),
                       dict(GITHUB_EVENT_NAME="push"), dict(GITHUB_REF="refs/heads/feature"),
                       dict(FLOW_JOB_RESULTS=json.dumps(jobs)), dict(FLOW_WORKFLOW_SHA="c" * 40)):
            with patch.dict(os.environ, **change), self.assertRaises(ValueError):
                ci.collect(self.packages, self.work, "123")
            self.assertFalse(self.work.exists())

    def test_recomputed_manifest_does_not_bless_unrelated_html_or_sbom(self):
        dest = ci.prepare(self.packages, self.work, "123")
        for name, old, new, message in (
                ("index.html", '"metrics":[]', '"metrics":[0]', "HTML data"),
                ("index.html", "<main>", "<main hidden>", "HTML template"),
                ("sbom.cdx.json", '"type": "file"', '"type": "library"', "aggregate SBOM")):
            p = dest / name
            saved = p.read_text()
            self.assertIn(old, saved)
            p.write_text(saved.replace(old, new, 1))
            (dest / "report-files.sha256").write_text(generate.manifest(dest))
            with self.assertRaisesRegex(ValueError, message):
                generate.verify(dest)
            p.write_text(saved)
        name = dest / "security-audit.en.md"
        name.write_text("changed")
        (dest / "report-files.sha256").write_text(generate.manifest(dest))
        with self.assertRaisesRegex(ValueError, "changed audit document"):
            generate.verify(dest)

    def test_missing_manual_base_uses_the_previous_first_parent(self):
        with patch.object(generate, "git", return_value=b"2" * 40) as git, \
                patch.object(history, "tree", side_effect=[{b"1.0.0-1": {"a": "x"}}, {}]) as tree, \
                self.assertRaisesRegex(ValueError, "changed or removed"):
            history.verify(self.root, "", require_previous=True)
        git.assert_called_once_with("rev-parse", "--verify", "HEAD^1")
        self.assertEqual(tree.call_args_list[0].args, ("2" * 40,))

    def test_no_partial_matrix_or_disguised_files(self):
        rows = generate.packages(self.packages, generate.versions())
        with self.assertRaisesRegex(ValueError, "incomplete build matrix"):
            generate.complete(rows[:-1], generate.versions())
        (self.packages / "linked.dmg").symlink_to(next(self.packages.rglob("*.dmg")))
        with self.assertRaisesRegex(ValueError, "linked artifact"):
            generate.packages(self.packages, generate.versions())

    def test_no_silent_rebinding_of_sources_or_raw_files(self):
        inputs = self.work / "inputs"
        ci.collect(self.packages, inputs, "123")
        self.state["source_sha256"] = "8" * 64
        with self.assertRaisesRegex(ValueError, "source tree changed"):
            generate.build(inputs, self.packages, self.work / "reports")
        (inputs / "raw").mkdir()
        generate.write(inputs / "raw/arm64-profile.json", "{}")
        with self.assertRaisesRegex(ValueError, "reviewed inputs"):
            generate.build(inputs, self.packages, self.work / "reports")

    def test_finding_cites_a_reviewed_file_and_existing_symbol(self):
        source = self.root / "sample.rs"
        source.write_text("fn example() {} // --check")
        entries = {"sample.rs": dict(sha256=generate.sha(source), executable=False)}
        generate.source_digest(entries, self.root)
        row = dict(evidence=["sample.rs: example, --check"])
        generate.finding_sources([row], entries, self.root)
        for ref in ("other.rs: example", "../sample.rs", "sample.rs: example, --invalid", "sample.rs: "):
            with self.assertRaises(ValueError):
                generate.finding_sources([dict(evidence=[ref])], entries, self.root)

    def test_incomplete_or_contradictory_evidence_fails(self):
        ci.collect(self.packages, self.work, "123")
        obj = json.loads((self.work / "evidence.json").read_bytes())
        obj["compatibility"][1]["status"] = "Verified"
        with self.assertRaisesRegex(ValueError, "device verification"):
            generate.validate(obj, generate.versions())
        with patch.dict(obj["compatibility"][1], emulated=False, container=False), \
                self.assertRaisesRegex(ValueError, "physical test"):
            generate.validate(obj, generate.versions())
        obj["compatibility"][1]["status"] = "Emulated"
        with patch.dict(obj["tests"][0], source="raw/unknown.json"), self.assertRaisesRegex(ValueError, "raw test"):
            generate.validate(obj, generate.versions())
        with patch.dict(obj["tests"][0], expected={"ru": "Проверка"}), self.assertRaisesRegex(ValueError, "untranslated"):
            generate.validate(obj, generate.versions())
        obj["tests"][0]["exit"] = 1
        with self.assertRaisesRegex(ValueError, "missing proof"):
            generate.validate(obj, generate.versions())

    def test_verified_status_needs_a_successful_physical_observation(self):
        ci.collect(self.packages, self.work, "123")
        obj = json.loads((self.work / "evidence.json").read_bytes())
        obj.pop("workflow")
        obj["kind"] = "local"
        row = obj["tests"][0]
        row.update(physical=True, emulated=False, environment="Synthetic test host", platform="macOS", arch="arm64")
        badge = obj["compatibility"][0]
        badge.update(status="Verified", emulated=False, container=False, tests=[row["id"]], platform="macOS", arch="arm64")
        generate.validate(obj, generate.versions())
        for change in (dict(emulated=True), dict(physical=False), dict(environment=" "), dict(container=True),
                       dict(arch="x86_64"), dict(platform="Linux"),
                       dict(earlier=True), dict(instrumented=True), dict(prototype=True), dict(result="partial")):
            with patch.dict(row, **change), self.assertRaisesRegex(ValueError, "physical test"):
                generate.validate(obj, generate.versions())
        with patch.dict(badge, tests=[]), self.assertRaisesRegex(ValueError, "physical test"):
            generate.validate(obj, generate.versions())

    def test_no_unsafe_text_or_script_interpolation(self):
        for text in ("/Users/fixture/profile", "file:///private", "https://example.test/?token=demo",
                     "https://untrusted@example.test", "vless://fake.invalid"):
            with self.assertRaises(ValueError):
                generate.public(text)
        for cell in ("=test", " \t+demo", "-sum(1)", "@test"):
            with self.assertRaises(ValueError):
                metrics.csv_field(cell)
        for raw in (r'{"path":"\u002fUsers\u002ffixture\u002fprofile"}',
                    r'{"\u002fhome\u002ffixture\u002fdir":true}', '{"item":"%252FUsers%252Ftest%252F"}',
                     r'{"key":"file:\/\/\/private"}', '{"a":1,"a":2}',
                     '{"password":"synthetic-demo"}', '{"authorization":"Bearer synthetic-demo"}',
                     r'{"role":[{"p\u0061ssWord":"demo"}]}', '{"nested":{"%2570assword":"demo"}}',
                     '{"X-API-Key":"fake"}', '{"refresh_token":"fake"}', '{"clientSecret":"fake"}',
                     '{"text":"Proxy-Authorization: Basic synthetic"}', '{"link":"anytls://example.test"}'):
            with self.assertRaises(ValueError):
                generate.checked_json(raw)
        self.assertEqual(generate.checked_json('{"token_count":0,"secret_service":true}'),
                         {"token_count":0, "secret_service":True})
        rendered = generate.render(dict(versions=generate.versions(), data="</script><img src=x>"))
        self.assertNotIn("<img src=x>", rendered)
        script, = re.findall(r"<script>(.*?)</script>", rendered, re.S | re.I)
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}'", rendered)
        self.assertIn("default-src 'none'", rendered)
        self.assertNotRegex(rendered, r"<(?:img|script|link)\b[^>]*(?:src|href)=[\"']https?://")

    def test_offline_diagrams_and_policy_keep_the_reviewed_languages_in_sync(self):
        source = {key: (generate.ROOT / key).read_text() for key in guide.INPUTS}
        inventory = {key: {"sha256": hashlib.sha256(text.encode()).hexdigest()} for key, text in source.items()}
        result = guide.compile_guides(source, inventory)
        for language in ("ru", "en"):
            graphs = result[language]["paths"]
            self.assertEqual(len(graphs), 7)
            self.assertEqual([len(p["edges"]) for p in graphs], [10, 9, 10, 7, 9, 15, 8])
            self.assertTrue(all(any(edge["control"] for edge in p["edges"]) for p in graphs))
            sections = result[language]["privacy"]["sections"]
            self.assertEqual(len(sections), 7)
            self.assertEqual(sum(len(b.get("rows", [])) for s in sections for b in s["blocks"]), 25)
            self.assertNotIn("https://", generate.encode(sections))
        with patch.dict(source, {"PRIVACY.md": "changed"}), self.assertRaisesRegex(ValueError, "source changed"):
            guide.compile_guides(source, inventory)
        key = "Docs/security/SECURITY-ARCHITECTURE.en.md"
        source[key] = source[key].replace("C --> V", "C --> F", 1)
        inventory[key] = {"sha256": hashlib.sha256(source[key].encode()).hexdigest()}
        with self.assertRaisesRegex(ValueError, "different data flows"):
            guide.compile_guides(source, inventory)
        with self.assertRaisesRegex(ValueError, "arrow"):
            guide.graph("invalid", "flowchart LR\nA[Actor] -- line -- B[Receiver]")

    def test_raw_percentiles_gaps_and_pilots(self):
        self.assertEqual(metrics.summary([0, 7, None, 2, 1]),
                         dict(n=4, missing=1, min=0, p50=1.5, p95=7, p99=7, max=7))
        self.assertIsNone(metrics.summary([None])["p50"])
        self.assertIsNone(metrics.summary([1])["p95"])
        self.assertEqual(metrics.summary(list(range(101)))["p99"], 99)
        for flag in ({"mode": "smoke"}, {"quick": True}, {"smoke": True}, {"ok": False},
                     {"metadata": {"quick": True}}, {"debug_assertions": True}):
            with self.assertRaises(ValueError):
                metrics.Dataset(generate.versions(), {}).read("arm64-test.json", flag)
        for value in (float("inf"), float("nan"), True):
            with self.assertRaises(ValueError):
                metrics.summary([value])

    def test_numeric_claims_match_receiver_and_timing(self):
        size = 2 ** 20
        warm = {"rx_B_s": 2 * size, "rx_B": 10 * size, "elapsed_s": 5}
        sample = dict(target_B_s=size, direction="upload", window_s=60, tolerance_pct=5, expired=True,
                      warmup=warm, before=warm, after=warm, error_pct=0.0, within_tolerance=True,
                      measured={"rx_B_s": size, "rx_B": 60 * size, "elapsed_s": 60})
        self.assertEqual(metrics.rate_error(sample), 0)
        with patch.dict(sample, error_pct=1.5), self.assertRaisesRegex(ValueError, "deviation"):
            metrics.rate_error(sample)
        with patch.dict(sample["measured"], rx_B=0), self.assertRaisesRegex(ValueError, "counter"):
            metrics.rate_error(sample)
        udp = dict(sent=4, received=3, tx_B=4800, rx_B=3600, elapsed_s=1, Mbit_s=.0288,
                   lost=1, loss_pct=25, received_per_association=[1, 2], rtt_ns=[None, 42, 40, 23])
        metrics.udp_result(udp, 2)
        with patch.dict(udp, received_per_association=[2, 1]), self.assertRaisesRegex(ValueError, "UDP"):
            metrics.udp_result(udp, 2)

    def test_tcp_fixture_refuses_missing_handshakes_and_does_not_retry_connect(self):
        sys.path.insert(0, str(generate.ROOT / "linux/integration"))
        try:
            import stream
        finally:
            sys.path.pop(0)
        cases = [{"connections": n} for n in (1, 8, 64) for _ in range(18)]
        counts = dict(accepted=1314, handshake_ok=1314, handler_errors=0)
        stream.check_receiver(counts, cases)
        for change in (dict(handshake_ok=1313), dict(handler_errors=1), dict(accepted=1315)):
            with self.assertRaisesRegex(ValueError, "handshakes"):
                stream.check_receiver({**counts, **change}, cases)
        progress = {}
        receiver = unittest.mock.Mock()
        receiver.snapshot.return_value = counts
        refusal = AssertionError(bytes([5, 1]) + bytes(8))
        with patch.object(stream.proxy, "connect", side_effect=refusal) as connect:
            with self.assertRaises(AssertionError):
                stream.run_case(0, [], 1, "U", 1024, 0, False, 3, progress, receiver)
            connect.assert_called_once_with(0)
        self.assertEqual((progress["phase"], progress["connection_index"], progress["socks_rep"]), ("connect", 1, 1))
        self.assertEqual(progress["before"], progress["after"])
        self.assertNotIn("reply", progress)

    def test_control_cases_require_the_measured_daemon_and_exact_handshake_counts(self):
        names = ("flowd", "flowctl", "sing-box", "xray")
        primary = dict(version="0.1.0-2", ipc=dict(major=1, minor=5), image_sha256="b" * 64,
                       sha256={k: str(i)*64 for i, k in enumerate(names, 1)}, test_runtime_sha256={})
        source = {"linux/integration/" + key + ".py": "1" * 64
                  for key in ("peer_check", "stream", "proxy", "perf", "udp")}
        inventory = {key: dict(sha256=digest) for key, digest in source.items()}
        data = dict(**primary, arch="arm64", emulated=False, generator_arch="aarch64", connections=12288,
                    completed=12288, attempt=12288, payload_B=65536, ok=True, exit=0, stage="done",
                    script_sha256="1"*64, source_sha256=source,
                    receiver=dict(accepted=12288, handshake_ok=12288, handler_errors=0))
        controls.peer(data, "arm64", primary, inventory)
        for change in (dict(sha256={**primary["sha256"], "flowd": "f"*64}), dict(source_sha256={}),
                       dict(emulated=True), dict(socks_rep=1), dict(completed=12287), dict(exit=False),
                       dict(receiver={**data["receiver"], "handshake_ok": 12287})):
            with patch.dict(data, **change), self.assertRaisesRegex(ValueError, "Linux peer"):
                controls.peer(data, "arm64", primary, inventory)

    def test_shared_descriptors_require_all_combinations_and_explicit_churn(self):
        rows = [dict(shared=held, pending_reply=reply, limited=limited, confirmed_before=2, delivered_after=0,
                     charged_delta=4 if limited and reply else 0, closed=True, child_exits=96)
                for held in ("control", "datagram", "both") for reply in (False, True) for limited in (False, True)]
        data = dict(churn=True, ok=True, exit=0, stage="done", cases=rows)
        controls.association_cases(data, True)
        with self.assertRaises(ValueError):
            controls.association_cases(data, False)
        for change in (dict(child_exits=0), dict(charged_delta=0), dict(shared="control"), dict(delivered_after=1)):
            with patch.dict(rows[-1], **change), self.assertRaisesRegex(ValueError, "ownership result"):
                controls.association_cases(data, True)

    def test_descriptor_load_keeps_early_stop_and_requires_reconciled_result(self):
        primary = dict(version="0.1.0-2", ipc=dict(major=1, minor=5), image_sha256="b"*64,
                       sha256={"flowd": "a"*64}, test_runtime_sha256={})
        source = {"linux/integration/" + key + ".py": "1"*64
                  for key in ("association_load", "udp_perf", "proxy", "perf", "udp")}
        inventory = {key: dict(sha256=digest) for key, digest in source.items()}
        rows = [dict(added_fds=n, churn=churn, child_exits=96 if churn else 0, closed=[],
                     sent=96, received=96, elapsed_ns=100) for n in (0, 1024, 4096) for churn in (False, True)]
        data = dict(**primary, arch="arm64", emulated=False, generator_arch="aarch64",
                    stage="done", script_sha256="1"*64, source_sha256=source, cases=rows,
                    connections=8, rounds=12, nofile=8192, ok=True, exit=0)
        controls.association_load(data, "arm64", primary, inventory)
        for change in (dict(sent=95), dict(added_fds=4096), dict(received=95), dict(closed=[3]), dict(child_exits=0)):
            with patch.dict(rows[1], **change), self.assertRaisesRegex(ValueError, "descriptor load"):
                controls.association_load(data, "arm64", primary, inventory)
        rows[1].update(sent=8, received=4, closed=[3])
        data.update(ok=False, exit=1)
        controls.association_load(data, "arm64", primary, inventory)
        for change in (dict(cases=rows[:-1]), dict(cases=rows*2), dict(exit=0), dict(instrumented=True)):
            with patch.dict(data, **change), self.assertRaisesRegex(ValueError, "descriptor load"):
                controls.association_load(data, "arm64", primary, inventory)

    def test_group_datagrams_reject_reassigned_budget_even_when_total_matches(self):
        primary = dict(version="0.1.0-2", ipc=dict(major=1, minor=5), image_sha256="b"*64,
                       sha256={"flowd": "a"*64}, test_runtime_sha256={})
        source = {"linux/integration/" + key + ".py": "1"*64 for key in ("group_datagrams", "perf", "proxy", "udp")}
        inventory = {key: dict(sha256=digest) for key, digest in source.items()}
        rows = [dict(stage=s, global_B=a+b, used_B={"alpha": a, "beta": b}, packets={"alpha": n, "beta": m},
                     gateway_B={"alpha": a//2, "beta": b//2}) for s, a, b, n, m in
                (("warm", 12, 12, 2, 2), ("parallel", 32, 40, 4, 4),
                 ("alpha_denied", 32, 64, 4, 6), ("restart", 32, 64, 4, 6))]
        data = dict(**primary, arch="arm64", emulated=False, generator_arch="aarch64",
                    stage="done", script_sha256="1"*64, source_sha256=source, ok=True, exit=0, rows=rows,
                    quotas_B={"alpha": 32, "beta": 64}, tx_B=48, rx_B=48, rejected=2)
        controls.group_datagrams(data, "arm64", primary, inventory)
        for change in (dict(used_B={"alpha": 64, "beta": 32}), dict(packets={"alpha": 5, "beta": 5}),
                       dict(gateway_B={"alpha": 24, "beta": 24}), dict(stage="alpha_denied")):
            with patch.dict(rows[-1], **change), self.assertRaisesRegex(ValueError, "gateway counters"):
                controls.group_datagrams(data, "arm64", primary, inventory)

    def test_queue_results_require_repeated_executions_of_the_reviewed_sources(self):
        names = ["delayed_follower_cannot_replenish_the_entry_budget",
                 "delayed_follower_rescans_new_holder_with_the_original_budget",
                 "stop_wakes_a_thread_waiting_for_a_slot", "permission_denial_never_skips_an_unverified_process",
                 "a_second_process_invalidates_only_the_socket_it_shares", "fresh_arrivals_cannot_starve_rechecks"]
        names.extend("other_" + str(i) for i in range(9))
        sources = {"linux/flowd/src/" + path: "d"*64 for path in
                   ("identity.rs", "identity/association.rs", "identity/association/tests.rs",
                    "relay.rs", "relay/datagram.rs")}
        inventory = {key: dict(sha256=digest) for key, digest in sources.items()}
        rows = ["test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured;"] * 20
        data = dict(arch="amd64", emulated=True, sources=sources, repeats=20, tests=names, results=rows, exit=0)
        controls.queue_units(data, "amd64", inventory)
        for change in (dict(emulated=False), dict(sources={}), dict(results=rows[:-1]),
                       dict(tests=names[1:]+["other_2"]), dict(tests=names[1:]+["extra"]),
                       dict(results=rows[:-1]+["test result: ok. 14 passed; 0 failed; 1 ignored;"])):
            with patch.dict(data, **change), self.assertRaisesRegex(ValueError, "queue test"):
                controls.queue_units(data, "amd64", inventory)

    def test_quota_handoff_requires_separate_writer_and_exact_reopened_debits(self):
        primary = dict(version="0.1.0-2", ipc=dict(major=1, minor=5), image_sha256="b"*64,
                       sha256={"flowd": "a"*64, "flowctl": "4"*64}, test_runtime_sha256={})
        source = {"linux/integration/" + key + ".py": "1"*64
                  for key in ("association_quota", "association_check", "perf", "proxy", "udp")}
        inputs = {k: "3"*64 for k in ("linux/flowd/Cargo.toml", "crates/flow-history/src/budget.rs")}
        inventory = {key: dict(sha256=digest) for key, digest in {**source, **inputs}.items()}
        build = dict(inputs=inputs, changes={k: "9"*64 for k in inputs}, sha256="5"*64)
        data = dict(**primary, arch="arm64", emulated=False, generator_arch="aarch64",
                    stage="done", script_sha256="1"*64, source_sha256=source, cases=[], synthetic=True,
                    ok=True, exit=0, test_build=build, instrumented=True, prototype=True,
                    offline=True, uid=10001, journal="delete", payload_B=4, followup_payload_B=15)
        data["sha256"] = {**primary["sha256"], "flowd": build["sha256"]}
        for direction in ("upload", "download"):
            for kind in ("none", "control", "datagram"):
                control = kind == "none"
                base = 10 if direction == "upload" else 14
                arrived = int(control or direction == "download")
                data["cases"].append(dict(direction=direction, shared=kind, before_commit_us=10, writer_pending=True,
                    duplicate_ack=not control, admission_B=4, used_before_B=base, used_after_B=base+4,
                    gateway_held=arrived, client_held=int(control), gateway_followup=int(control),
                    gateway_packets=1+int(control)+arrived, reopened_B=48 if control else base+4,
                    followup_B=30 if control else 0))
        controls.quota_wait(data, "arm64", primary, inventory)
        for change in (dict(admission_B=0), dict(duplicate_ack=False), dict(gateway_held=1), dict(client_held=1),
                       dict(reopened_B=18), dict(writer_pending=False), dict(shared="none"), dict(followup_B=4)):
            with patch.dict(data["cases"][1], **change), self.assertRaisesRegex(ValueError, "quota handoff"):
                controls.quota_wait(data, "arm64", primary, inventory)
        for change in (dict(instrumented=False), dict(test_build={**build, "sha256": primary["sha256"]["flowd"]}),
                       dict(test_build={**build, "changes": {}}), dict(sha256=primary["sha256"])):
            with patch.dict(data, **change), self.assertRaises(ValueError):
                controls.quota_wait(data, "arm64", primary, inventory)

    def test_cancellation_control_rejects_skipped_runs_and_other_binaries(self):
        helpers = {k: "5"*64 for k in ("FlowVPNHost", "sing-box", "xray")}
        inventory = {key: {"sha256": "6"*64} for key in
                     ("Tests/FlowMeterTests/VPNModelTests.swift", "Scripts/qa/check-cancellation.py")}
        data = dict(arch="x86_64", host="arm64", repeats=100, ok=True, helpers=helpers, policy_sha256="7"*64,
                    cases=controls.MAC_CASES, tests=list(controls.MAC_CASES), test_sha256="9"*64,
                    script_sha256="6"*64, case_source_sha256="6"*64, start="2026-03-01T10:00:00Z",
                    finished="2026-03-01T10:02:00Z", attempts=[
                        dict(number=i, ok=True, exit=0, passed=list(controls.MAC_CASES), wall_s=1) for i in range(1, 101)])
        controls.cancellation(data, "x86_64", helpers, "7"*64, inventory)
        for change in (dict(number=99), dict(exit=1), dict(ok=False), dict(passed=data["tests"][1:]), dict(wall_s=50)):
            with patch.dict(data["attempts"][-1], **change), self.assertRaisesRegex(ValueError, "cancellation"):
                controls.cancellation(data, "x86_64", helpers, "7"*64, inventory)
        for change in (dict(repeats=1), dict(case_source_sha256="0"*64), dict(helpers={}), dict(cases={})):
            with patch.dict(data, **change), self.assertRaisesRegex(ValueError, "cancellation"):
                controls.cancellation(data, "x86_64", helpers, "7"*64, inventory)

    def test_history_rerun_checks_reopened_data_and_excludes_preconsent_bytes(self):
        primary = dict(version="0.1.0-2", ipc=dict(major=1, minor=5), image_sha256="a"*64,
                       sha256={"flowd": "f"*64}, test_runtime_sha256={})
        source = {"linux/integration/" + key + ".py": "1"*64
                  for key in ("history_series", "history", "proxy", "perf", "udp")}
        inventory = {key: dict(sha256=digest) for key, digest in source.items()}
        data = dict(**primary, arch="arm64", generator_arch="aarch64", emulated=False, completed=2048,
                    ok=True, exit=0, baseline_B=5, pairs=2048, first=[11264,11264], second=[11264,11264],
                    expected=11264, reopened=True, script_sha256="1"*64, source_sha256=source)
        controls.history(data, "arm64", primary, inventory)
        for change in (dict(reopened=False), dict(first=[11269, 11269]), dict(second=[11263, 11264]),
                       dict(baseline_B=0), dict(completed=2047), dict(expected=11269)):
            with patch.dict(data, **change), self.assertRaisesRegex(ValueError, "history exercise"):
                controls.history(data, "arm64", primary, inventory)

    def test_generator_delay_does_not_disappear_or_count_as_lost_udp(self):
        # A late final send does not imply the datagram was lost in transit.
        lags = [0] * 2047 + [2_201_534]
        timing = dict(send_lag_ns=lags, max_send_lag_us=2201.534, after_window=1,
                      send_overrun_ns=248409, last_send_ns=4_000_248_409, elapsed_s=4.001)
        metrics.send_timing(timing, 512, 4)
        for change in (dict(after_window=0), dict(send_overrun_ns=0), dict(elapsed_s=4)):
            with patch.dict(timing, **change), self.assertRaisesRegex(ValueError, "deadline"):
                metrics.send_timing(timing, 512, 4)

    def test_supplementary_cutoffs_are_measured_from_the_final_send(self):
        trial = dict(sent=4, send_lag_ns=[0, 0, 0, 1_100_000_000],
                     rtt_ns=[5_100_000_000, 6_000_000_000, None, 15_000_000_000],
                     by_1s=1, later=2, unanswered=1, after_window=1)
        supplement.tail_counts(trial, 1)
        with patch.dict(trial, later=3, unanswered=0), self.assertRaisesRegex(ValueError, "drain counts"):
            supplement.tail_counts(trial, 1)
        trial["rtt_ns"][-1] += 1
        with self.assertRaisesRegex(ValueError, "drain counts"):
            supplement.tail_counts(trial, 1)

    def test_supplementary_xhttp_keeps_processes_and_repeats_separate(self):
        data = {"rows": []}
        for mode in ("xray", "flow"):
            names = ["xray"] if mode == "xray" else ["flowd", "xray", "sing-box"]
            for n in (1, 8, 64):
                for repeat in range(1, 4):
                    data["rows"].append(dict(mode=mode, connections=n, repeat=repeat, bytes_each_way=2**21,
                                             rtt_ns=[1000] * max(128, 8*n), elapsed_s=1., rx_MiB_s=2.,
                                             proxy_cpu_s={key: .1 for key in names}, proxy_memory={
                                                 key: {"pss_KiB": 1024, "rss_KiB": 2048} for key in names}))
        dataset = metrics.Dataset(generate.versions(), {})
        dataset.key = "Linux", "arm64", generate.versions()["linux"]
        dataset.source = "supporting/xhttp-arm64.json"
        supplement.xhttp(dataset, data)
        self.assertEqual(len(dataset.data), 30)
        self.assertEqual(dataset.data[(*dataset.key, "xhttp", "flow/64", "pss", "MiB")][0], [3, 3, 3])
        del data["rows"][-1]["proxy_cpu_s"]["flowd"]
        with self.assertRaisesRegex(ValueError, "process set"):
            supplement.xhttp(dataset, data)

    def test_linux_history_keeps_only_retained_minutes_and_checks_the_previous_day(self):
        lines = []
        for label, width, buckets, previous in [("day", 1439, 1439, 1440), ("month", 43199, 720, 0)]:
            for scope, weight, coverage in [("union", 78, 60), ("one", 1, 30)]:
                lines.append(f"{label}/{scope} first_ns=207 shift_minutes=1 buckets={buckets} "
                             f"rx={weight*width*1000} tx={weight*width*37} samples={width*coverage} "
                             f"previous_buckets={previous} previous_samples={previous*coverage}")
            lines.append(label + " pinned_snapshots=101 api_overlap=100/101")
        lines.extend(["verified_full_rows=561600 rx=3369623634 tx=124722468",
                      "verified interfaces=12 committed_frames=303 db_bytes=27885568"])
        data = {"interfaces": "12", "observations": lines}
        self.assertEqual(len(metrics.history_observations(data)), 4)
        for before, after in (("shift_minutes=1", "shift_minutes=0"), ("previous_samples=86400", "previous_samples=0"),
                              ("buckets=720", "buckets=721"), ("overlap=100", "overlap=102"),
                              ("rx=3369623634", "rx=0")):
            with self.assertRaisesRegex(ValueError, "SQLite"):
                metrics.history_observations({**data, "observations": [v.replace(before, after) for v in lines]})

    def test_supplementary_debits_verify_reopened_usage_and_journal(self):
        data = {"size_B": 16384, "warmups": 16, "arch": "arm64", "rows": []}
        for case in ("previous", "previous-strict", "current"):
            for i in range(9):
                data["rows"].append(dict(case=case, repeat=i+1, elapsed_ns=[200000]*101, charged_B=117*16384,
                                         journal="wal" if case == "previous" else "delete",
                                         synchronous=2 if case == "previous" else 3))
        dataset = metrics.Dataset(generate.versions(), {})
        dataset.source = "supporting/debits-arm64.json"
        report = {"versions": generate.versions(), "baselines": {"macOS": "2.7.1"}}
        supplement.debits(dataset, data, report)
        self.assertEqual(len(dataset.data), 3)
        self.assertTrue(all(len(v) == 909 for v, _ in dataset.data.values()))
        for change in (dict(charged_B=0), dict(journal="wal"), dict(synchronous=2)):
            with patch.dict(data["rows"][-1], **change), self.assertRaisesRegex(ValueError, "quota storage"):
                supplement.debits(dataset, data, report)

    def test_toolkit_checks_source_identity_and_nonoverlapping_trials(self):
        support = self.work / "supporting"
        support.mkdir(parents=True)
        outputs = self.root / "tables"
        outputs.mkdir()
        hashes = {"linux/integration/toolkit/" + name: str(i)*64
                  for i, name in enumerate(("series.py", "probe.py", "window.cpp"), 1)}
        report = {"versions": generate.versions(), "kind": "local", "date": "2026-03-01T00:00:00Z",
                  "source": {"inventory": {k: {"sha256": v} for k, v in hashes.items()}}}
        base = dict(run_id="a"*32, arch="aarch64", source_sha256=hashes, build_started="2026-02-01T00:00:00Z",
                    built_at="2026-02-01T00:01:00Z", program_sha256={"gtk": "c"*64, "qt": "d"*64})
        for i, (backend, scale) in enumerate((("x11", 1), ("x11", 2), ("wayland", 1), ("wayland", 2))):
            receipt = dict(base, started=f"2026-02-02T0{i}:00:00Z", finished=f"2026-02-02T0{i}:10:00Z")
            data = dict(receipt=receipt, backend=backend, expected_scale=scale)
            path = support / f"toolkit30-{backend}-{scale}.json"
            generate.write(path, json.dumps(data))
        with patch.object(supplement, "toolkit"):
            self.assertEqual(supplement.build(self.work, outputs, report), [])
            for change in (dict(run_id="b"*32), dict(started="2026-02-02T02:05:00Z"), dict(source_sha256={})):
                with patch.dict(receipt, **change), self.assertRaisesRegex(ValueError, "prototype"):
                    path.write_text(json.dumps(data))
                    supplement.build(self.work, outputs, report)

    def test_local_reduction_must_reproduce_summary_and_samples(self):
        raw = self.root / "raw"
        raw.mkdir()
        data = {"arch": "arm64", "unit": "ms", **{
            p: {"fresh": list(range(101)), "repeated": [2] * 101} for p in ("30d", "30d_app", "7d", "24h", "15m")
        }}
        generate.write(raw / "mac-history-arm64.json", generate.encode(data))
        report = {"versions": generate.versions(), "baselines": {"macOS": "2.7.1", "Linux": "0.1.0-1"}}
        self.work.mkdir()
        perf = generate.calculate(raw.glob("*.json"), self.work, report)
        with patch.dict(perf["series"][0], p50=10000), self.assertRaisesRegex(ValueError, "measurement summary"):
            generate.verify_derived(self.work, report, perf)
        (self.work / "samples.csv").write_text("replaced")
        with self.assertRaisesRegex(ValueError, "derived CSV"):
            generate.verify_derived(self.work, report, perf)

    def test_collection_requires_a_complete_run_with_receipts(self):
        names = collection.expected()
        self.assertEqual(len(names), 54)
        obj = {"input_sha256": {f"raw/{name}.json": "f" * 64 for name in names}}
        with self.assertRaisesRegex(ValueError, "receipts"):
            collection.check(self.root, obj)
        obj["collection"] = {"profile": "mac-linux-v1", "steps": []}
        with self.assertRaisesRegex(ValueError, "step"):
            collection.check(self.root, obj)
        del obj["input_sha256"]["raw/arm64-gtk.json"]
        with self.assertRaisesRegex(ValueError, "matrix"):
            collection.check(self.root, obj)

    def test_existing_versions_cannot_be_edited_removed_or_extended(self):
        prefix = b"100644 blob " + b"b" * 40 + b"\tDocs/reports/"
        row = prefix + b"1.2.3-7/report-files.sha256\0"
        tree = history.versioned(row)
        history.unchanged(tree, history.versioned(row + prefix + b"1.2.3-8/index.html\0"))
        for changed in (b"", row.replace(b"b" * 40, b"7" * 40), row + prefix + b"1.2.3-7/extra.csv\0"):
            with self.assertRaisesRegex(ValueError, "changed or removed"):
                history.unchanged(tree, history.versioned(changed))
        folder = self.root / "reports"
        folder.mkdir()
        for version in ("1.2.3-7", "../reports", "1.2.3-7/.."):
            with self.assertRaisesRegex(ValueError, "missing required report"):
                history.verify(folder, "", require_version=version)
        (folder / "1.2.3-7").mkdir()
        with self.assertRaisesRegex(ValueError, "manifest"):
            history.verify(folder, "")

    def test_ci_never_inherits_prior_benchmarks_even_with_a_new_manifest(self):
        dest = ci.prepare(self.packages, self.work, "123")
        self.assertEqual(len(list((dest / "supporting").glob("go-*.json"))), 4)
        with self.assertRaisesRegex(ValueError, "cannot inherit"):
            collection.check(dest, {"kind": "ci", "collection": {}, "input_sha256": {}, "findings": []})
        path = dest / "performance.json"
        perf = json.loads(path.read_bytes())
        perf["series"] = [{"p50": 0.1}]
        path.write_text(json.dumps(perf))
        (dest / "report-files.sha256").write_text(generate.manifest(dest))
        with self.assertRaisesRegex(ValueError, "unexpected CI"):
            generate.verify(dest)

    def test_54_receipts_identify_actual_workloads_and_reject_swaps(self):
        # Minimal structural records for every filename. The reducer checks
        # the individual sample vectors separately.
        versions = generate.versions()
        hashes = {k: "3" * 64 for k in ("flow", "flowctl", "flowd", "sing-box", "xray")}
        files = {"Tests/FlowMeterTests/TrafficPerformanceTests.swift": "8" * 64,
                 "Cargo.lock": "1" * 64,
                 "Backend/relay.py": "7" * 64, "Sources/FlowMeter/HistoryStore.swift": "5" * 64}
        run = dict(created="2026-01-01T00:00:00Z", id="a" * 32, files=files, fixture_sha256=collection.digest(files))
        report = {"versions": versions, "date": "2026-01-02T00:00:00Z",
                  "baselines": {"macOS": "2.7.1", "Linux": "0.1.0-1"},
                  "input_sha256": {}, "collection": {
                      "profile": "mac-linux-v1", "run": run, "steps": [], "linux_baseline": {"arm64": hashes, "amd64": hashes},
                      "history_sha256": {"old": "4" * 64, "current": "5" * 64}, "mac_baseline_commit": collection.BASE,
                      "relay_sha256": {"current": "7" * 64}, "swift_fixture_sha256": "8" * 64}}
        (self.root / "raw").mkdir()
        (self.root / "inventories").mkdir()
        (self.root / "supporting").mkdir()
        build = self.root / "supporting/linux-benchmarks.json"
        tools = dict(schema=1, started="2025-12-31T23:58:00Z", finished="2025-12-31T23:59:00Z",
                     rust="fixture", cargo="fixture", builder_image_sha256="b" * 64,
                     sources=collection.tool_sources(files), fixture_sha256=run["fixture_sha256"],
                     programs={cpu: {"gtk": {"target": "flow", "sha256": "c" * 64},
                                     "database": {"target": "bench_history", "sha256": "a" * 64}}
                               for cpu in ("arm64", "amd64")})
        generate.write(build, json.dumps(tools))
        start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        for index, name in enumerate(sorted(collection.expected())):
            old = "-old-" in name
            emu = "amd64" in name or "x86_64" in name
            arch = "x86_64" if emu else "arm64"
            when = start + dt.timedelta(seconds=index * 100)
            step = dict(name=name, exit=0, start=when.isoformat(), wall_s=80, attempt=index + 1,
                        run_id=run["id"], fixture_sha256=run["fixture_sha256"])
            if name.startswith("mac-"):
                inv = self.root / "inventories" / f"mac-{arch}.cdx.json"
                if not inv.exists():
                    generate.write(inv, json.dumps({"components": [{"name": "flow-policy",
                                                                    "hashes": [{"content": "9"}]}]}))
                if "-history-" in name:
                    data = dict(arch=arch, emulated=emu, rows=518400, source_sha256=("4" if old else "5") * 64,
                                test_sha256="b" * 64)
                    data.update({p: {} for p in ("15m", "24h", "7d", "30d", "30d_app")})
                elif "-relay-" in name:
                    data = dict(arch=arch, translated=emu, schema=2, repeats=3, rows=[], standby=[],
                                baseline=collection.BASE, relay_sha256={"current": "7"*64}, sing_box_sha256=hashes["sing-box"])
                else:
                    modes = ["closed", "panel"] + ([] if old else ["history_live"])
                    data = dict(metadata=dict(choices=101, translated=emu, arch=arch), profiles=[],
                                traffic=[{"mode": m} for m in modes])
                    step["swift"] = dict(arch=arch, prior=old, fixture_sha256="8"*64, policy_sha256="9",
                                         test_sha256="e" * 64, version="2.7.1" if old else versions["version"])
            else:
                cpu = "x86_64" if emu else "aarch64"
                job = name.split("-", 1)[1].removeprefix("old-")
                binaries = {k: v for k, v in hashes.items() if k != "flow" or job in ("idle", "gtk")}
                data = dict(arch=cpu, emulated=emu, generator_arch=cpu if job in ("idle", "gtk") else "aarch64",
                            sha256=binaries, stage="done", image_sha256="e"*64,
                            test_runtime_sha256={"qemu-x86_64": collection.QEMU} if emu else {},
                            ipc=dict(major=1, minor=2 if old else 5), package_version=None if old else versions["linux"])
                if job == "database":
                    data.update(scenarios=[{}, {}], settings=dict(repeats="101", arch=cpu, api="compare_range"),
                                test_sha256="a" * 64)
                elif job == "gtk":
                    data.update(samples_per_size=101, runs=[], test_sha256="c" * 64)
                elif job == "idle":
                    data.update(repeats=20, startup={})
                elif job == "profile":
                    data.update(mode=job, flowd_sing_box_fixture={})
                elif job == "stream":
                    data.update(cases=[{}] * 54, repeats=3,
                                receiver=dict(accepted=1314, handshake_ok=1314, handler_errors=0))
                elif job == "udp-perf":
                    data.update(cases=[{}] * 9, target_pps=512, seconds=4, repeats=5)
                else:
                    mode = job.split("-")[0]
                    data.update(mode=mode, rate=dict(direction="upload" if mode == "upload" else "download",
                                                     expires_unix_s=when.timestamp() + 75, measured={"rx_B": index}))
            file = self.root / "raw" / (name + ".json")
            generate.write(file, json.dumps(data))
            step["sha256"] = generate.sha(file)
            if "swift" in step:
                step["swift"]["output_sha256"] = step["sha256"]
            report["collection"]["steps"].append(step)
            report["input_sha256"]["raw/" + file.name] = step["sha256"]
        with patch.object(collection, "applications", return_value=hashes):
            collection.check(self.root, report)
            for change in (dict(finished="2026-01-03T00:00:00Z"), dict(sources={"Cargo.lock": "b" * 64})):
                with patch.dict(tools, **change), self.assertRaisesRegex(ValueError, "benchmark buil"):
                    build.write_text(json.dumps(tools))
                    collection.check(self.root, report)
            with patch.dict(tools["programs"]["amd64"]["gtk"], sha256="d" * 64), \
                    self.assertRaisesRegex(ValueError, "wrong benchmark build product"):
                build.write_text(json.dumps(tools))
                collection.check(self.root, report)
            build.write_text(json.dumps(tools))
            steps = report["collection"]["steps"]
            path = self.root / "raw/arm64-stream.json"
            original = path.read_bytes()
            obj = json.loads(original)
            step = next(s for s in steps if s["name"] == path.stem)
            for change, message in [(dict(handshake_ok=1313), "handshake"),
                                    (dict(accepted=1315), "handshake"), (dict(handler_errors=1), "handshake")]:
                with patch.dict(obj["receiver"], **change), self.assertRaisesRegex(ValueError, message):
                    path.write_text(json.dumps(obj))
                    step["sha256"] = report["input_sha256"]["raw/" + path.name] = generate.sha(path)
                    collection.check(self.root, report)
            refusal = b'{"ok":false,"stage":"transfer","progress":{"phase":"connect","socks_rep":1},"exit":1}'
            with self.assertRaisesRegex(ValueError, "failed measurement"):
                path.write_bytes(refusal)
                step["sha256"] = report["input_sha256"]["raw/" + path.name] = generate.sha(path)
                collection.check(self.root, report)
            path.write_bytes(original)
            step["sha256"] = report["input_sha256"]["raw/" + path.name] = generate.sha(path)
            failed = dict(steps[-1], exit=1, attempt=55, start="2026-01-01T04:00:00Z",
                          name="arm64-stream", sha256=hashlib.sha256(refusal).hexdigest())
            error_path = f"supporting/attempt-55-{failed['name']}.json"
            with patch.dict(report["collection"], other_attempts=[failed]):
                with self.assertRaisesRegex(ValueError, "missing failed measurement"):
                    collection.check(self.root, report)
                generate.write(self.root / error_path, refusal.decode())
                with patch.dict(report["input_sha256"], {error_path: failed["sha256"]}):
                    collection.check(self.root, report)
                    (self.root / error_path).write_text('{"ok":true}')
                    with self.assertRaisesRegex(ValueError, "failed measurement"):
                        collection.check(self.root, report)
            for change in (dict(attempt=2), dict(run_id="e"*32), dict(fixture_sha256="0"*64),
                           dict(wall_s=200), dict(exit=False)):
                with patch.dict(steps[0], **change), self.assertRaises(ValueError):
                    collection.check(self.root, report)
            for dest, src in (("amd64-upload-1", "amd64-rate-1"), ("arm64-stream", "arm64-profile")):
                target = self.root / "raw" / (dest + ".json")
                saved = target.read_bytes()
                target.write_bytes((self.root / "raw" / (src + ".json")).read_bytes())
                step = next(s for s in report["collection"]["steps"] if s["name"] == dest)
                step["sha256"] = report["input_sha256"]["raw/" + target.name] = generate.sha(target)
                with self.assertRaisesRegex(ValueError, "incorrect workload"):
                    collection.check(self.root, report)
                target.write_bytes(saved)
                step["sha256"] = report["input_sha256"]["raw/" + target.name] = generate.sha(target)
            key = "arm64-rate-3"
            step = next(s for s in steps if s["name"] == key)
            target = self.root / "raw" / (key + ".json")
            orig = json.loads((self.root / "raw/arm64-rate-2.json").read_text())
            for kind in ("outside", "repeated"):
                if kind == "repeated":
                    orig["rate"]["expires_unix_s"] = collection.stamp(step["start"]) + 75
                target.write_text(json.dumps(orig))
                step["sha256"] = report["input_sha256"]["raw/" + target.name] = generate.sha(target)
                with self.assertRaisesRegex(ValueError, kind):
                    collection.check(self.root, report)

    def test_record_keeps_failed_attempt_and_refuses_reuse_or_fixture_drift(self):
        data = {"mode": "profile", "stage": "done", "flowd_sing_box_fixture": {}}
        command = [sys.executable, "-IB", "-c", f"print({json.dumps(data)!r})"]
        with patch.object(record, "snapshot", return_value={"example.py": "0"*64}) as snap:
            self.assertEqual(record.run(self.work, "arm64-profile",
                                        [sys.executable, "-IB", "-c", "raise SystemExit(17)"], True), 17)
            self.assertFalse((self.work / "raw/arm64-profile.json").exists())
            self.assertEqual(record.run(self.work, "arm64-profile", command, True), 0)
            with self.assertRaisesRegex(ValueError, "fresh result"):
                record.run(self.work, "arm64-profile", command, True)
            log = [json.loads(v) for v in (self.work / "receipts/steps.jsonl").read_text().splitlines()]
            self.assertEqual([r["exit"] for r in log], [17, 0])
            self.assertEqual([r["attempt"] for r in log], [1, 2])
            self.assertEqual(log[0]["run_id"], log[1]["run_id"])
            self.assertEqual(log[1]["sha256"], generate.sha(self.work / "raw/arm64-profile.json"))
            snap.return_value = {"example.py": "1"*64}
            with self.assertRaisesRegex(ValueError, "sources changed"):
                record.run(self.work, "amd64-profile", command, True)

    def test_comparison_uses_same_engine_and_excludes_paced_capacity(self):
        rows = []
        for version in ("0.1.0-1", "0.1.0-2"):
            for goal in ("0", "100"):
                for mode, value in (("sing-box", 100), ("flow", 85)):
                    rows.append(dict(id=len(rows)+1, platform="Linux", arch="arm64", version=version,
                                     group="tcp", case=f"{mode}/rx/1/{goal}", metric="throughput",
                                     unit="Mbit/s", n=3, p50=value))
        data = comparisons.calculate(rows, {"version": "2.7.2", "linux": "0.1.0-2"}, {"Linux": "0.1.0-1"})
        self.assertEqual(len(data["targets"]), 1)
        self.assertEqual(data["targets"][0]["reference"], 5)
        self.assertFalse(data["targets"][0]["met"])

    def test_linux_cpu_roundoff_preserves_the_raw_delta_without_a_false_direction(self):
        baseline = dict(id=1, platform="Linux", arch="arm64", version="0.1.0-1", group="tcp",
                        case="sing-box/tx/1/0", metric="cpu_per_gib", unit="s/GiB", n=3, p50=.08)
        current = dict(baseline, id=2, version="0.1.0-2", p50=.08000000000000002)
        def result():
            return comparisons.calculate([baseline, current], generate.versions(), {"Linux": "0.1.0-1"})["pairs"][0]
        with patch.object(generate, "versions", return_value={"version":"2.7.2","linux":"0.1.0-2"}):
            pair = result()
            self.assertTrue(pair["roundoff"])
            self.assertGreater(pair["delta"], 0)
            self.assertFalse(pair["regression"])
            current["p50"] = .080001
            self.assertTrue(result()["regression"])
            current["p50"] = .08000000000000002
            current["metric"] = baseline["metric"] = "rss"
            self.assertTrue(result()["regression"])


if __name__ == "__main__":
    unittest.main()
