import AppKit
import CryptoKit
import Darwin
import Foundation
import SwiftUI
import Testing
@testable import FlowMeter

// Run alone, in a SwiftPM test process. See Scripts/qa/measure-mac.md.
struct TrafficPerformanceTests {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["FLOW_PERFORMANCE_OUTPUT"]?.hasPrefix("/") == true))
    @MainActor func syntheticTraffic() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let path = env["FLOW_PERFORMANCE_OUTPUT"], path.hasPrefix("/"), !path.hasSuffix("/"),
              getuid() != 0, geteuid() != 0, Bundle.main.bundleIdentifier != "io.github.therealacaii.Flow",
              Bundle.main.bundleURL.pathExtension != "app" else { throw BenchError.unsafeRunner }
        // Reserve before doing any work, including AppKit setup. Never truncate or follow a final symlink.
        let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else { throw BenchError.newOutputRequired }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
            defer { try? FileManager.default.removeItem(at: folder) }
            let bench = TrafficBench(folder: folder, quick: env["FLOW_PERFORMANCE_QUICK"] == "1")
            let report = try await bench.run()
            try file.write(contentsOf: JSONSerialization.data(withJSONObject: report, options: [.sortedKeys, .prettyPrinted]))
        } catch let error as BenchError {
            throw error
        } catch {
            // Foundation failures can include the user's paths.
            throw BenchError.fixtureOrIO
        }
    }
}

private enum BenchError: Error {
    case unsafeRunner, newOutputRequired, fixtureOrIO, unexpectedNetwork, invalidProfile, selection, traffic, clock
}

private func stamp() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

private func milliseconds(_ start: UInt64, _ end: UInt64 = stamp()) -> Double {
    Double(end - start) / 1_000_000
}

private struct ProcessSample {
    let time = stamp()
    let userUS: Int64
    let systemUS: Int64
    let resources: rusage_info_v2?

    init() throws {
        // getrusage gives timevals on both architectures, without Mach tick conversion.
        var cpu = rusage()
        guard getrusage(RUSAGE_SELF, &cpu) == 0 else { throw BenchError.clock }
        userUS = Int64(cpu.ru_utime.tv_sec) * 1_000_000 + Int64(cpu.ru_utime.tv_usec)
        systemUS = Int64(cpu.ru_stime.tv_sec) * 1_000_000 + Int64(cpu.ru_stime.tv_usec)
        var info = rusage_info_v2()
        let status = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
                proc_pid_rusage(getpid(), RUSAGE_INFO_V2, $0)
            }
        }
        resources = status == 0 ? info : nil
    }

    func elapsed() throws -> [String: Any] {
        let end = try ProcessSample()
        let wall = milliseconds(time, end.time)
        let user = end.userUS - userUS
        let system = end.systemUS - systemUS
        guard wall > 0, user >= 0, system >= 0 else { throw BenchError.clock }
        var values: [String: Any] = [
            "wall_ms": wall, "user_us": user, "system_us": system,
            "cpu_percent_one_core": Double(user + system) / (wall * 10)
        ]
        if let a = resources, let b = end.resources {
            values["rss_bytes"] = [a.ri_resident_size, b.ri_resident_size]
            values["footprint_bytes"] = [a.ri_phys_footprint, b.ri_phys_footprint]
            if b.ri_interrupt_wkups >= a.ri_interrupt_wkups {
                values["interrupt_wakeups"] = b.ri_interrupt_wkups - a.ri_interrupt_wkups
            }
        }
        return values
    }
}

@MainActor
private struct TrafficBench {
    let folder: URL
    let quick: Bool
    private var warmups: Int { quick ? 1 : 3 }
    private var parses: Int { quick ? 2 : 31 }
    private var choices: Int { quick ? 3 : 101 }
    private var windows: Int { quick ? 1 : 4 }
    private var seconds: Int { quick ? 2 : 5 }

    func run() async throws -> [String: Any] {
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "other"
        #endif
        #if DEBUG
        let debug = true
        #else
        let debug = false
        #endif
        #if FLOW_PERFORMANCE_271
        let modes = ["closed", "panel"]
        #else
        let modes = ["closed", "panel", "history_live"]
        #endif
        var translated: Int32 = 0
        var length = MemoryLayout<Int32>.size
        let status = sysctlbyname("sysctl.proc_translated", &translated, &length, nil, 0)
        let os = ProcessInfo.processInfo.operatingSystemVersion
        var metadata: [String: Any] = [
            "schema": 1, "arch": arch, "debug": debug, "quick": quick,
            "macOS": [os.majorVersion, os.minorVersion, os.patchVersion],
            "warmups": warmups, "parses": parses, "choices": choices, "modes": modes,
            "windows_per_mode": windows, "seconds_per_window": seconds
        ]
        if status == 0 { metadata["translated"] = translated == 1 }
        var profiles = [[String: Any]]()
        for count in [100, 1000, 4096] {
            profiles.append(try await profile(count))
        }
        var traffic = [[String: Any]]()
        for mode in modes {
            traffic.append(try await monitor(mode))
        }
        return [
            "metadata": metadata, "profiles": profiles, "traffic": traffic,
            "method": [
                "clock": "DispatchTime uptime; raw ms in execution order; warmups excluded",
                "profiles": "Local synthetic SOCKS5; one preview and commit; alternating endpoints while disconnected",
                "lookup": "Region-10...29; localized scan vs fixture-only folded ru_RU index; compare ordered IDs",
                "selection_process": "Includes 10 ms pacing between choices and pulse sampling, excludes lookup and warmups",
                "main_gap_ms": "Largest MainActor interval per selection including endpoints; requested sleep 2 ms",
                "traffic": "1 Hz; 100 synthetic processes, 12 nonzero, one adapter; warmup before first window",
                "panel": "FlowMonitor visibility flag only",
                "history_live": "Hidden 806x760 host, live Traffic tab, layout only",
                "process": "Test process only. getrusage CPU deltas; proc_pid_rusage memory [start,end] and interrupt delta when available"
            ]
        ]
    }

    private func profile(_ count: Int) async throws -> [String: Any] {
        let key = SymmetricKey(size: .bits256)
        let store = VPNStore(directory: folder.appending(path: "vault-\(count)"), key: { _ in key })
        let model = VPNModel(store: store, engine: VPNEngine(executable: nil),
                             download: { _, _ in throw BenchError.unexpectedNetwork },
                             probe: { _ in nil }, ownsHappPort: { _ in false }, happPorts: { [] })
        model.load()
        let text = (0..<count).map { "socks5://proxy-\($0).invalid:1080#Region-\($0 % 40)" }
            .joined(separator: "\n")
        var parse = [Double]()
        for i in -warmups..<parses {
            try Task.checkCancellation()
            let duration = try autoreleasepool {
                let start = stamp()
                let result = try VPNImport.parse(text)
                let elapsed = milliseconds(start)
                guard result.nodes.count == count else { throw BenchError.invalidProfile }
                return elapsed
            }
            if i >= 0 { parse.append(duration) }
            try await Task.sleep(for: .milliseconds(10))
        }
        let preview = stamp()
        await model.preview(text, name: "Fixture", subscription: false)
        let previewMS = milliseconds(preview)
        let commit = stamp()
        let saved = await model.commitPreview()
        let commitMS = milliseconds(commit)
        guard saved, let profile = model.selectedProfile, profile.nodes.count == count,
              model.engine.state == .off, model.tunnel.state == .off else { throw BenchError.invalidProfile }
        let lookup = try await measureLookup(profile, model: model)
        var selection = [Double]()
        var gaps = [Double]()
        var pulses = [Int]()
        var process: ProcessSample?
        for i in -warmups..<choices {
            try await Task.sleep(for: .milliseconds(10))
            let node = profile.nodes[model.selectedNodeID == profile.nodes[0].id ? count - 1 : 0]
            if i == 0 { process = try ProcessSample() }
            let start = stamp()
            let pulse = Task { @MainActor in
                var previous = start
                var longest: UInt64 = 0
                var ticks = 0
                while !Task.isCancelled {
                    do { try await Task.sleep(for: .milliseconds(2)) } catch { break }
                    guard !Task.isCancelled else { break }
                    let current = stamp()
                    longest = max(longest, current - previous)
                    previous = current
                    ticks += 1
                }
                return (previous, longest, ticks)
            }
            let ok = await model.chooseServer(.node(node.id))
            let end = stamp()
            pulse.cancel()
            let (last, longest, ticks) = await pulse.value
            guard ok, model.selectedNodeID == node.id, model.engine.state == .off,
                  model.tunnel.state == .off else { throw BenchError.selection }
            if i >= 0 {
                selection.append(milliseconds(start, end))
                gaps.append(Double(max(longest, end - last)) / 1_000_000)
                pulses.append(ticks)
            }
        }
        guard let process else { throw BenchError.clock }
        let usage = try process.elapsed()
        guard let bytes = try store.file.resourceValues(forKeys: [.fileSizeKey]).fileSize else {
            throw BenchError.fixtureOrIO
        }
        return ["n": count, "text_bytes": text.utf8.count, "sealed_bytes": bytes,
                "parse_ms": parse, "preview_ms": previewMS, "commit_ms": commitMS, "lookup": lookup,
                "selection_ms": selection, "main_gap_ms": gaps, "pulse_count": pulses, "selection_process": usage]
    }

    private func measureLookup(_ profile: VPNProfile, model: VPNModel) async throws -> [String: Any] {
        let locale = Locale(identifier: "ru_RU")
        let entries = profile.nodes.map { ($0, $0.name) }
        let start = stamp()
        let index = profile.nodes.map { node in
            let label = model.serverLabel(for: node, in: profile.id) + " " + node.protocolName
            return (node.id, label.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: locale))
        }
        let build = milliseconds(start)
        var names = [Double](), scan = [Double](), indexed = [Double]()
        for i in -warmups..<choices {
            try await Task.sleep(for: .milliseconds(10))
            try autoreleasepool {
                let t = stamp()
                let labels = vpnDistinctNodeLabels(entries)
                let naming = milliseconds(t)
                let term = "Region-\(10 + max(i, 0) % 20)"
                let q = stamp()
                let matches = profile.nodes.filter {
                    model.serverLabel(for: $0, in: profile.id).localizedStandardContains(term)
                        || $0.protocolName.localizedStandardContains(term)
                }
                let search = milliseconds(q)
                let p = stamp()
                let query = term.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: locale)
                let hits = index.filter { $0.1.contains(query) }
                let lookup = milliseconds(p)
                guard labels.count == entries.count, !hits.isEmpty, hits.map({ $0.0 }) == matches.map(\.id) else {
                    throw BenchError.invalidProfile
                }
                if i >= 0 {
                    names.append(naming)
                    scan.append(search)
                    indexed.append(lookup)
                }
            }
        }
        return ["names_ms": names, "search_ms": scan, "index_ms": build, "indexed_search_ms": indexed]
    }

    private func flush(_ archive: HistoryModel) throws {
        #if FLOW_PERFORMANCE_271
        archive.flush()
        guard archive.errorMessage == nil else { throw BenchError.traffic }
        #else
        guard archive.flush() else { throw BenchError.traffic }
        #endif
    }

    private func monitor(_ mode: String) async throws -> [String: Any] {
        let panel = FlowPanelModel()
        let archive = HistoryModel(url: folder.appending(path: "\(mode).sqlite"))
        let monitor = FlowMonitor(model: panel, archive: archive,
                                  applicationTrafficSource: { fatalError("Live sampling disabled") },
                                  sampleAdapters: { _ in nil })
        archive.setAdapterSampling(true)
        monitor.setPanelVisible(mode == "panel")
        var window: NSWindow?
        var liveCallback = false
        #if !FLOW_PERFORMANCE_271
        if mode == "history_live" {
            guard NSApplication.shared.delegate == nil else { throw BenchError.unsafeRunner }
            let root = HistoryView(model: archive, traffic: panel, isSelected: true, isWindowVisible: true,
                                   onLiveVisibilityChange: { visible in
                                       liveCallback = visible
                                       monitor.setLiveTrafficVisible(visible)
                                   }, onSettings: nil, onRule: { _ in })
            let controller = NSHostingController(rootView: root)
            controller.sizingOptions = []
            let hidden = NSWindow(contentViewController: controller)
            hidden.isRestorable = false
            hidden.setContentSize(NSSize(width: 806, height: 760))
            controller.view.layoutSubtreeIfNeeded()
            // Offscreen SwiftUI may defer onChange until presentation.
            monitor.setLiveTrafficVisible(true)
            window = hidden
        }
        #endif
        defer { window?.contentViewController = nil }
        let processes: [ProcessTraffic] = (0..<100).map { i in
            let rx: UInt64 = i < 12 ? UInt64(900 + i) : 0
            let tx: UInt64 = i < 12 ? UInt64(300 + i) : 0
            return ProcessTraffic(pid: -Int32(i + 1), name: "Fixture \(i)", received: rx, sent: tx)
        }
        let adapter = HistoryOwner(key: "interface:fixture", name: "Fixture", path: nil)
        let epoch = Date.now.addingTimeInterval(-Double(warmups))
        @MainActor func tick(_ index: Int) throws -> [String: Double] {
            guard window?.isVisible != true else { throw BenchError.unsafeRunner }
            let date = epoch.addingTimeInterval(Double(index + warmups))
            let start = stamp()
            monitor.receive(.sample(TrafficSample(date: date, interval: 1, processes: processes)))
            archive.recordAdapters(HistoryFrame(date: date, seconds: 1, values: [adapter: .init(received: 9000, sent: 1200)],
                                                measuresApplications: false))
            let published = stamp()
            window?.contentViewController?.view.layoutSubtreeIfNeeded()
            let end = stamp()
            guard panel.snapshot.rows.count == (mode == "closed" ? 0 : 12) else { throw BenchError.traffic }
            var sample = ["publish_ms": milliseconds(start, published), "update_ms": milliseconds(start, end)]
            if window != nil { sample["layout_ms"] = milliseconds(published, end) }
            return sample
        }
        for i in -warmups..<0 { _ = try tick(i) }
        try flush(archive)
        try await Task.sleep(for: .milliseconds(250))
        var results = [[String: Any]]()
        for w in 0..<windows {
            let start = try ProcessSample()
            var ticks = [[String: Double]]()
            // Place each tick in the middle of its second, leaving time for async writes and SwiftUI.
            for i in 0..<seconds {
                let target = start.time + UInt64(i) * 1_000_000_000 + 500_000_000
                try await sleepUntil(target)
                let actual = stamp()
                var sample = try tick(w * seconds + i)
                sample["late_ms"] = milliseconds(target, actual)
                ticks.append(sample)
            }
            try await sleepUntil(start.time + UInt64(seconds) * 1_000_000_000)
            let usage = try start.elapsed()
            guard window?.isVisible != true, archive.errorMessage == nil else { throw BenchError.traffic }
            #if FLOW_PERFORMANCE_271
            results.append(["process": usage, "ticks": ticks])
            #else
            results.append(["process": usage, "ticks": ticks, "write_pending": archive.hasPendingWrites])
            #endif
        }
        try flush(archive)
        var result: [String: Any] = ["mode": mode, "windows": results, "published_rows": panel.snapshot.rows.count]
        if window != nil { result["swiftui_live_callback"] = liveCallback }
        return result
    }

    private func sleepUntil(_ target: UInt64) async throws {
        try Task.checkCancellation()
        var now = stamp()
        while now < target {
            try await Task.sleep(nanoseconds: target - now)
            now = stamp()
        }
    }
}
