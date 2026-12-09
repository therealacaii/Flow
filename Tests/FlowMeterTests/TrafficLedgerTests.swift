import Foundation
import Testing
@testable import FlowMeter

struct TrafficLedgerTests {
    private func sample(_ time: Double, _ rows: [ProcessTraffic], seconds: Double = 2) -> TrafficSample {
        TrafficSample(date: Date(timeIntervalSinceReferenceDate: time), interval: seconds, processes: rows)
    }

    @Test func independentProcessesWithOneOwnerShareTotalsAndRates() throws {
        var ledger = TrafficLedger()
        let frame = sample(10, [
            ProcessTraffic(pid: -1, name: "test-helper", received: 18, sent: 4),
            ProcessTraffic(pid: -2, name: "test-helper", received: 12, sent: 8),
            ProcessTraffic(pid: -3, name: "idle", received: 0, sent: 0)
        ])
        let deltas = ledger.ingest(frame)
        #expect(ledger.ingest(frame).isEmpty)
        #expect(deltas.count == 1)
        #expect(ledger.entries.count == 1)
        let row = try #require(ledger.entries.first)
        #expect(deltas[HistoryOwner(row)]?.received == 30 && deltas[HistoryOwner(row)]?.sent == 12)
        #expect(row.received == 30 && row.sent == 12)
        #expect(row.receiveRate == 15 && row.sendRate == 6)
        #expect(ledger.received == row.received && ledger.sent == row.sent)
    }

    @Test func deltasRemainAvailableAfterSessionCountersSaturate() throws {
        var ledger = TrafficLedger()
        let first = ledger.ingest(sample(2, [ProcessTraffic(pid: -1, name: "test", received: .max, sent: 0)]))
        let owner = try #require(first.keys.first)
        #expect(first[owner]?.received == Int64.max)
        let next = ledger.ingest(sample(4, [ProcessTraffic(pid: -1, name: "test", received: 7, sent: 3)]))
        #expect(ledger.received == UInt64.max && ledger.sent == 3)
        #expect(next[owner]?.received == 7 && next[owner]?.sent == 3)
    }

    @Test func lastRowUsesTheOwnerSeenBeforeExitEvenWhenThePIDAndNameWereReused() {
        var attribution = ProcessAttribution()
        let idle = ProcessTraffic(pid: 100, name: "Helper", received: 0, sent: 0)
        let final = ProcessTraffic(pid: idle.pid, name: idle.name, received: 12, sent: 3)
        func metadata(at birth: UInt64) -> ProcessAttribution.Metadata {
            .init(birth: .init(seconds: birth, microseconds: 0), parent: Int32(birth))
        }
        func resolve(_ process: ProcessTraffic, _ parent: Int32?) -> TrafficEntry {
            TrafficEntry(id: parent.map(String.init) ?? process.name, name: process.name, bundleURL: nil)
        }
        attribution.update([idle], metadata: { _ in metadata(at: 1) }, resolve: resolve)
        attribution.update([final], metadata: { _ in nil }, resolve: resolve)
        #expect(attribution.owner(for: idle.pid)?.id == "1")
        attribution.update([idle], metadata: { _ in metadata(at: 2) }, resolve: resolve)
        attribution.update([final], metadata: { _ in nil }, resolve: resolve)
        #expect(attribution.owner(for: idle.pid)?.id == "2")
    }

    @Test func vanishedAndReusedPIDsRetainOnlyTheirOwnTotals() throws {
        var ledger = TrafficLedger()
        ledger.ingest(sample(2, [ProcessTraffic(pid: -1, name: "first", received: 24, sent: 0)]))
        ledger.ingest(sample(4, []))
        #expect(ledger.entries.first?.receiveRate == 0)
        ledger.ingest(sample(6, [ProcessTraffic(pid: -1, name: "second", received: 8, sent: 10)]))
        #expect(ledger.received == 32 && ledger.sent == 10)
        #expect(ledger.entries.first(where: { $0.name == "first" })?.received == 24)
        let current = try #require(ledger.entries.first(where: { $0.name == "second" }))
        #expect(current.receiveRate == 4 && current.sendRate == 5)
        ledger.clearRates()
        #expect(ledger.entries.allSatisfy { $0.receiveRate == 0 && $0.sendRate == 0 })
        #expect(ledger.receiveRate == 0 && ledger.sendRate == 0)
        #expect(ledger.received == 32 && ledger.sent == 10)
    }

    @Test func nestedHelpersResolveToTheirContainingApp() {
        let base = "/Applications/Sample.app"
        let nested = base + "/Contents/Frameworks/Network Helper.app/Contents/MacOS/Network Helper"
        #expect(ProcessAttribution.outerApplication(containing: URL(fileURLWithPath: nested))?.path == base)
        #expect(ProcessAttribution.outerApplication(containing: URL(fileURLWithPath: base))?.path == base)
        #expect(ProcessAttribution.outerApplication(containing: URL(fileURLWithPath: "/usr/bin/curl")) == nil)
        #expect(ProcessAttribution.outerApplication(containing: URL(fileURLWithPath: "/tmp/example.app/data/tool")) == nil)
    }

    @Test func differentCopiesOfAnApplicationHaveDifferentIdentities() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("FlowCopies-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        func app(in folder: String) throws -> URL {
            let app = root.appendingPathComponent(folder).appendingPathComponent("Fixture.app")
            let contents = app.appendingPathComponent("Contents")
            try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
            let info = ["CFBundleIdentifier": "io.github.therealacaii.Flow.test-fixture", "CFBundleName": "Fixture"]
            try PropertyListEncoder().encode(info).write(to: contents.appendingPathComponent("Info.plist"))
            return app
        }
        let first = try app(in: "One")
        let second = try app(in: "Two")
        let alias = root.appendingPathComponent("Alias.app")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: first)
        #expect(Bundle(url: first)?.bundleIdentifier == Bundle(url: second)?.bundleIdentifier)
        #expect(ProcessAttribution.applicationEntry(for: first).id != ProcessAttribution.applicationEntry(for: second).id)
        #expect(ProcessAttribution.applicationEntry(for: first).id == ProcessAttribution.applicationEntry(for: alias).id)
    }
}
