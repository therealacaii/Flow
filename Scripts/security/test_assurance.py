import hashlib
import io
import importlib.util
import json
import runpy
from pathlib import Path
import tempfile
import unittest

import inventory
import validate


spec = importlib.util.spec_from_file_location("scan_go", Path(__file__).with_name("scan-go.py"))
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


class AssuranceTests(unittest.TestCase):
    def test_xray_exceptions_are_bound_to_approved_fields_and_values(self):
        checks = runpy.run_path(str(Path(__file__).with_name("check-scan-exceptions.py")))
        config = checks["CONFIG"].read_text()
        pairs = checks["reviewed"](config)
        self.assertEqual(len(pairs), 17)
        for other in (config.replace(pairs[0][1], "0"*64), config.replace("VPNXrayImport", "XraySomethingElse"),
                      config.replace("jfrog-identity-token", "another-rule"), ""):
            with self.assertRaisesRegex(ValueError, "checksum pairs"):
                checks["reviewed"](other)

    def test_swift_cancellation_requires_argument_cases_and_one_complete_suite(self):
        helper = runpy.run_path(str(Path(__file__).resolve().parents[1] / "qa/check-cancellation.py"))
        passed = ["Test interruptAutomaticProxyWinnerWrite(_:) with 5 test cases passed after 0.1 seconds.",
                  "Test interruptRunningProxyWinnerWrite(_:) with 5 test cases passed after 0.2 seconds.",
                  "Test automaticProxyUsesOnlyLatestRequest() passed after 0.1 seconds.",
                  "Test networkChangeStopsSelectionAndRejectsLateSuccess() passed after 0.1 seconds.",
                  "Test disconnectDuringTwoCoreProxyReplacement() passed after 0.1 seconds.",
                  "Test selectedServerWinsOverAConcurrentCoreExit(automatic:disconnect:) with 4 test cases passed.",
                  "Test run with 6 tests in 1 suite passed after 1.203 seconds."]
        output = "\n".join(passed)
        verify = helper["verified_tests"]
        self.assertEqual(verify(output), (list(helper["TESTS"]), True))
        for bad in (output.replace("5 test cases", "4 test cases"), output.replace(" passed", " skipped", 1),
                    output.replace("6 tests", "5 tests"), output + "\n" + passed[2], "\n".join(passed[:-1]), ""):
            self.assertFalse(verify(bad)[1])

    def test_symbol_report_is_deduplicated_and_never_uses_exit_status_alone(self):
        with tempfile.TemporaryDirectory() as path:
            binary = Path(path) / "fixture"
            binary.write_bytes(b"synthetic")
            events = [{"config": {"scan_mode": "binary", "scan_level": "symbol",
                                  "db_last_modified": "2026-01-01", "scanner_name": "fixture",
                                  "scanner_version": "test"}},
                      {"SBOM": {"go_version": "fixture", "modules": [{"path": "example.test"}]}}]
            for n, trace in [(1, {"module": "a"}), (2, {"module": "b", "package": "b"}),
                             (3, {"module": "c"}), (3, {"module": "c", "function": "F"}),
                             (3, {"module": "c", "function": "G"})]:
                events.append({"finding": {"osv": f"GO-2026-{n}", "trace": [trace]}})
            stream = "\n".join(json.dumps(e) for e in events)
            summary = scanner.summarize(stream, binary)
            self.assertEqual(summary["module_only"], ["GO-2026-1"])
            self.assertEqual(summary["package_only"], ["GO-2026-2"])
            self.assertEqual(summary["symbol_matches"], ["GO-2026-3"])
            self.assertEqual(summary["sha256"], hashlib.sha256(binary.read_bytes()).hexdigest())
            with self.assertRaises(ValueError):
                scanner.summarize(json.dumps(events[0]), binary)
            with self.assertRaises(ValueError):
                scanner.summarize(stream[:-1], binary)

    def test_missing_sha_or_privileged_pull_request_is_rejected(self):
        prefix = "permissions:\n  contents: read\n"
        for value in ("- uses: actions/checkout@v7", "on: pull_request_target", "permissions: write-all"):
            with self.assertRaises(ValueError):
                validate.workflow(prefix + value, "fixture.yml")
        validate.workflow(prefix + "- uses: actions/checkout@" + "7" * 40, "fixture.yml")

    def test_publishing_requires_a_second_dispatch_and_approved_manifest(self):
        body = (validate.ROOT / ".github/workflows/check.yml").read_text()
        build, promotion = body.split("\n  publish:\n")
        validate.workflow(body, "check.yml")
        for token in ("inputs.publish_digest != ''", "github.event_name == 'workflow_dispatch'",
                      "github.ref == 'refs/heads/main'", "gh attestation verify",
                      'echo "$APPROVED  manifest" | sha256sum --strict -c -',
                      "check_draft\n          gh api --method PATCH"):
            self.assertIn(token, promotion)
            with self.subTest(token=token), self.assertRaises(ValueError):
                validate.workflow(build + "\n  publish:\n" + promotion.replace(token, ""), "check.yml")

    def test_local_checkout_information_fails_closed(self):
        with tempfile.TemporaryDirectory() as path:
            file = Path(path) / "fake-binary"
            file.write_bytes(b"doc example C:/Users/Example/file")
            self.assertEqual(inventory.check_paths(Path(path)), 1)
            for prefix in (b"/Users/testuser/", b"/private/var/folders/a/", b"/home/testuser/.cargo/"):
                file.write_bytes(b"data\0" + prefix + b"source.c")
                with self.assertRaises(ValueError):
                    inventory.check_paths(Path(path))

    def test_release_input_needs_license_and_digest(self):
        component = {"type": "application", "name": "fixture", "version": "0"}
        bom = {"components": [component]}
        with self.assertRaises(ValueError):
            inventory.validate(bom)
        component["licenses"] = [{"license": {"id": "MIT"}}]
        with self.assertRaises(ValueError):
            inventory.validate(bom)
        component["hashes"] = [{"alg": "SHA-256", "content": "0" * 64}]
        self.assertIs(inventory.validate(bom), bom)

    def test_path_scan_handles_stream_boundaries_and_wide_strings(self):
        prefix = b"x" * (2**20 - 3)
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            sample = ("/" + "home/" + "sample.name/project/source").encode(encoding)
            with self.assertRaisesRegex(ValueError, "private build path"):
                inventory.check_stream(io.BytesIO(prefix + sample))
        clean = prefix + b"/usr/libexec/flow/flowd"
        self.assertEqual(inventory.check_stream(io.BytesIO(clean)), len(clean))

    def test_image_root_excludes_private_or_unexpected_siblings(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            app = root / "Flow.app"
            app.mkdir()
            (root / "Applications").symlink_to("/Applications")
            self.assertEqual(inventory.image_root(root), app)
            (root / ".extra").write_text("test data")
            with self.assertRaisesRegex(ValueError, "root entry"):
                inventory.image_root(root)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "Flow.app").mkdir()
            (root / "Applications").symlink_to("/other")
            with self.assertRaisesRegex(ValueError, "layout"):
                inventory.image_root(root)

    def test_rpm_metadata_checked_before_payload_tools(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "flow-1.rpm").write_bytes(b"fixture\0Description: /" + b"home/" + b"sample/project")
            with self.assertRaisesRegex(ValueError, "private build path"):
                inventory.package_paths(root)

    def test_bilingual_anchors_include_explicit_and_duplicate_headings(self):
        with tempfile.TemporaryDirectory() as path:
            page = Path(path) / "check.md"
            page.write_text('# Отчёт 2.7.2\n## Check\n## Check\n<a id="measure"></a>\n```sh\n# skip\n```\n')
            self.assertEqual(validate.anchors(page), {"отчёт-272", "check", "check-1", "measure"})

    def test_report_links_include_language_and_paginated_destinations(self):
        with tempfile.TemporaryDirectory() as path:
            page = Path(path) / "index.html"
            model = {"findings": [{"id": "FLOW-01"}], "tests": [{"id": "mac-arm64"}],
                     "compatibility": [{"id": "linux-amd"}]}
            page.write_text('<section id="overview"></section><section id="dataflow" hidden></section>'
                            '<script type="application/json" id="model">' + json.dumps(model) + '</script>')
            anchors = validate.report_anchors(page)
            self.assertTrue({"overview", "en-overview", "label-FLOW-01", "en-label-test-mac-arm64",
                             "label-platform-linux-amd"} <= anchors)
            self.assertFalse({"dataflow", "en-dataflow", "label-test-unknown"} & anchors)

    def test_translations_keep_the_same_test_commands(self):
        with tempfile.TemporaryDirectory() as path:
            page = Path(path) / "TESTING.md"
            en = page.with_suffix(".en.md")
            page.write_text("[English](TESTING.en.md)\n```sh\nflowctl status\n```\n")
            with self.assertRaisesRegex(ValueError, "missing English"):
                validate.translations([page])
            en.write_text("[Русский](TESTING.md)\n```sh\nflowctl watch\n```\n")
            with self.assertRaisesRegex(ValueError, "examples differ"):
                validate.translations([page, en])
            en.write_text("[Русский](TESTING.md)\n```sh\nflowctl status\n```\n")
            self.assertEqual(validate.translations([page, en]), 1)

    def test_numeric_tables_normalize_units_without_losing_sign_or_column(self):
        ru = "| Вариант | Размер | Задержка |\n|---|---:|---:|\n| ARM64 | 4 096 | −0,123 / 9,30 |"
        en = "| Variant | Size | Delay |\n|---|---:|---:|\n| ARM64 | 4,096 | -0.123 / 9.30 |"
        data = validate.performance_numbers(ru, "ru")
        self.assertEqual(data, validate.performance_numbers(en, "en"))
        self.assertEqual(validate.performance_numbers(ru.replace("ARM64", "X11 100%"), "ru")[0][0], ["100"])
        for wrong in (en.replace("-0.", "+0."), en.replace("9.30", "9.03"), en.replace(" / ", " | ")):
            self.assertNotEqual(data, validate.performance_numbers(wrong, "en"))

    def test_primary_network_and_severity_counts_match_the_register(self):
        levels = ("Critical", "High", "Medium", "Low", "Informational")
        audit = "\n".join(f"| {k} | description | {int(k=='High')} | 0 | 0 | {int(k=='High')} | 0 |" for k in levels)
        net = "| [suite](../reports/1.0.0-1/supporting/linux-scenarios.json) | 2/3 | 1/1 | 0/1 |"
        report = {"findings":[{"severity":"High", "status":"open"}],
                  "network":{"primary":dict(series="suite", zero_exit=2, count=3, restored=1, tunnel=1,
                                            strict=0, controls=1)}}
        validate.check_outcomes(audit, net, report)
        with self.assertRaisesRegex(ValueError, "severity"):
            validate.check_outcomes(audit.replace("High", "Low"), net, report)
        with self.assertRaisesRegex(ValueError, "network summary"):
            validate.check_outcomes(audit, net.replace("0/1", "1/1"), report)
