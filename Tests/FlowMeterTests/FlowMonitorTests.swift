import Foundation
import Synchronization
import Testing
@testable import FlowMeter

struct FlowMonitorTests {
    @Test @MainActor func closedPanelStillArchivesSamplesAndOpensWithCurrentData() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let model = FlowPanelModel()
        let archive = HistoryModel(url: directory.appending(path: "history.sqlite"))
        let monitor = FlowMonitor(model: model, archive: archive)
        let start = Date(timeIntervalSince1970: floor(Date.now.timeIntervalSince1970) - 10)

        monitor.receive(sample(at: start.addingTimeInterval(1), received: 10))
        monitor.receive(sample(at: start.addingTimeInterval(2), received: 20))
        #expect(model.snapshot.status == .starting)
        #expect(model.snapshot.rows.isEmpty && model.snapshot.history.isEmpty)

        monitor.setPanelVisible(true)
        #expect(model.snapshot.status == .live && model.snapshot.ratesKnown)
        #expect(model.snapshot.rows.first?.received == 30)
        #expect(model.snapshot.history.map(\.receiveRate) == [10, 20])
        #expect(model.snapshot.history.map(\.startsNewRun) == [true, false])

        monitor.setPanelVisible(false)
        monitor.receive(sample(at: start.addingTimeInterval(3), received: 30))
        #expect(model.snapshot.rows.first?.received == 30)
        #expect(model.snapshot.history.count == 2)
        monitor.setPanelVisible(true)
        #expect(model.snapshot.rows.first?.received == 60)
        #expect(model.snapshot.history.map(\.receiveRate) == [10, 20, 30])

        let report = try await archive.report(DateInterval(start: start, duration: 3))
        #expect(report.covered == 3)
        #expect(report.apps.first?.amount.received == 60)
    }

    @Test @MainActor func hiddenPanelPicksUpSourceFailureAndSleepResetsRates() {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let model = FlowPanelModel()
        let archive = HistoryModel(url: directory.appending(path: "history.sqlite"))
        let monitor = FlowMonitor(model: model, archive: archive)
        let start = Date.now.addingTimeInterval(-10)

        monitor.receive(sample(at: start, received: 10))
        monitor.receive(.unavailable("fixture"))
        monitor.setPanelVisible(true)
        #expect(model.snapshot.status == .unavailable("fixture"))
        #expect(!model.snapshot.ratesKnown && model.snapshot.history.isEmpty)
        #expect(model.snapshot.rows.first?.received == 10 && model.snapshot.rows.first?.receiveRate == 0)

        monitor.receive(sample(at: start.addingTimeInterval(2), received: 20))
        #expect(model.snapshot.history.map(\.startsNewRun) == [true])
        monitor.setPanelVisible(false)
        monitor.suspend()
        monitor.setPanelVisible(true)
        #expect(model.snapshot.status == .starting)
        #expect(!model.snapshot.ratesKnown && model.snapshot.history.isEmpty)

        monitor.receive(sample(at: start.addingTimeInterval(5), received: 30))
        #expect(model.snapshot.status == .live)
        #expect(model.snapshot.history.map(\.startsNewRun) == [true])
        #expect(model.snapshot.rows.first?.received == 60)
        archive.flush()
    }

    @Test @MainActor func pausingApplicationsKeepsAdapterSamplingAndRestartsWithFreshRates() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let model = FlowPanelModel()
        let archive = HistoryModel(url: directory.appending(path: "history.sqlite"))
        let start = Date(timeIntervalSince1970: floor(Date.now.timeIntervalSince1970) - 30)
        let range = DateInterval(start: start, duration: 12)
        let adapter = HistoryOwner(key: "interface:test", name: "Adapter fixture", path: nil)
        func adapterFrame(at offset: TimeInterval, received: Int64) -> HistoryFrame {
            HistoryFrame(date: start.addingTimeInterval(offset), seconds: 1,
                         values: [adapter: HistoryAmount(received: received)], measuresApplications: false)
        }
        let adapterFrames = Mutex([adapterFrame(at: 1, received: 100)])
        var applicationReaders: [AsyncStream<TrafficSourceEvent>.Continuation] = []
        let monitor = FlowMonitor(model: model, archive: archive, monitorsApplicationTraffic: false,
                                  applicationTrafficSource: {
            let (events, continuation) = AsyncStream<TrafficSourceEvent>.makeStream()
            applicationReaders.append(continuation)
            return TrafficSource(events: events, stop: { continuation.finish() })
        }, sampleAdapters: { _ in
            adapterFrames.withLock { frames in
                guard !Task.isCancelled, !frames.isEmpty else { return nil }
                return frames.removeFirst()
            }
        })
        defer {
            monitor.suspend()
            archive.flush()
        }
        monitor.setPanelVisible(true)
        monitor.start()
        try await requireEventually {
            try await archive.report(range).adapters.first?.amount.received == 100
        }
        #expect(applicationReaders.isEmpty && model.snapshot.status == .paused)
        #expect(!archive.monitorsApplicationTraffic)

        monitor.setApplicationTrafficMonitoring(true)
        try await requireEventually { applicationReaders.count == 1 }
        let first = try #require(applicationReaders.first)
        first.yield(sample(at: start.addingTimeInterval(2), received: 10))
        try await requireEventually { model.snapshot.rows.first?.received == 10 }

        // Even a sample already queued by nettop cannot enter the ledger after pausing.
        let stale = sample(at: start.addingTimeInterval(3), received: 9_999)
        first.yield(stale)
        monitor.setApplicationTrafficMonitoring(false)
        if case .terminated = first.yield(stale) {} else { Issue.record("Old source was not stopped") }
        monitor.receive(stale)
        #expect(model.snapshot.status == .paused && !model.snapshot.ratesKnown)
        #expect(model.snapshot.history.isEmpty && model.snapshot.rows.first?.received == 10)
        #expect(model.snapshot.rows.first?.receiveRate == 0)

        monitor.setApplicationTrafficMonitoring(true)
        monitor.setApplicationTrafficMonitoring(false)
        let pausedAdapterFrame = adapterFrame(at: 4, received: 200)
        adapterFrames.withLock { $0.append(pausedAdapterFrame) }
        try await requireEventually {
            try await archive.report(range).adapters.first?.amount.received == 300
        }
        #expect(applicationReaders.count == 1)

        monitor.setApplicationTrafficMonitoring(true)
        try await requireEventually { applicationReaders.count == 2 }
        let second = try #require(applicationReaders.last)
        second.yield(sample(at: start.addingTimeInterval(8), received: 20))
        try await requireEventually { model.snapshot.rows.first?.received == 30 }
        #expect(model.snapshot.status == .live && model.snapshot.ratesKnown)
        #expect(model.snapshot.history.map(\.receiveRate) == [20])
        #expect(model.snapshot.history.map(\.startsNewRun) == [true])

        monitor.suspend()
        if case .terminated = second.yield(stale) {} else { Issue.record("Sleep did not stop the source") }
        #expect(archive.monitorsApplicationTraffic)
        monitor.setApplicationTrafficMonitoring(false)
        let wakeAdapterFrame = adapterFrame(at: 10, received: 300)
        adapterFrames.withLock { $0.append(wakeAdapterFrame) }
        monitor.start()
        try await requireEventually {
            try await archive.report(range).adapters.first?.amount.received == 600
        }
        #expect(applicationReaders.count == 2 && model.snapshot.status == .paused)
        let report = try await archive.report(range)
        #expect(report.apps.first?.amount.received == 30)
        #expect(report.covered == 2)
    }

    @Test @MainActor func independentReadersDiscardInFlightAdapterSamplesAcrossRestarts() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let model = FlowPanelModel()
        let archive = HistoryModel(url: directory.appending(path: "history.sqlite"))
        let start = Date(timeIntervalSince1970: floor(Date.now.timeIntervalSince1970) - 30)
        let range = DateInterval(start: start, duration: 10)
        let adapter = HistoryOwner(key: "interface:test", name: "Adapter fixture", path: nil)
        let calls = Mutex(0)
        let releaseFirst = DispatchSemaphore(value: 0)
        var readers: [AsyncStream<TrafficSourceEvent>.Continuation] = []
        let monitor = FlowMonitor(model: model, archive: archive, monitorsApplicationTraffic: false,
                                  monitorsAdapterTraffic: false, applicationTrafficSource: {
            let (events, continuation) = AsyncStream<TrafficSourceEvent>.makeStream()
            readers.append(continuation)
            return TrafficSource(events: events, stop: { continuation.finish() })
        }, sampleAdapters: { _ in
            let index = calls.withLock { $0 += 1; return $0 }
            if index == 1 { _ = releaseFirst.wait(timeout: .now() + 5) }
            guard index <= 2 else { return nil }
            return HistoryFrame(date: start.addingTimeInterval(Double(index)), seconds: 1,
                                values: [adapter: .init(received: index == 1 ? 9999 : 100)],
                                measuresApplications: false)
        })
        defer {
            releaseFirst.signal()
            monitor.suspend()
            archive.flush()
        }
        monitor.setPanelVisible(true)
        monitor.start()
        monitor.start()
        try await Task.sleep(for: .milliseconds(50))
        #expect(readers.isEmpty && calls.withLock { $0 } == 0)
        #expect(!archive.monitorsAdapterTraffic && !archive.monitorsApplicationTraffic)

        monitor.setApplicationTrafficMonitoring(true)
        try await requireEventually { readers.count == 1 }
        let reader = try #require(readers.first)
        reader.yield(sample(at: start.addingTimeInterval(1), received: 10))
        try await requireEventually { model.snapshot.rows.first?.received == 10 }
        monitor.setAdapterTrafficMonitoring(true)
        try await requireEventually { calls.withLock { $0 } == 1 }
        monitor.setAdapterTrafficMonitoring(false)
        monitor.setAdapterTrafficMonitoring(true)
        releaseFirst.signal()
        try await requireEventually { try await archive.report(range).adapters.first?.amount.received == 100 }
        reader.yield(sample(at: start.addingTimeInterval(2), received: 20))
        try await requireEventually { model.snapshot.rows.first?.received == 30 }
        #expect(model.snapshot.history.map(\.startsNewRun) == [true, false])
        #expect(readers.count == 1)

        monitor.suspend()
        #expect(archive.monitorsAdapterTraffic && archive.monitorsApplicationTraffic)
        monitor.setAdapterTrafficMonitoring(false)
        monitor.setAdapterTrafficMonitoring(true)
        try await Task.sleep(for: .milliseconds(50))
        #expect(calls.withLock { $0 } == 2)
        monitor.setAdapterTrafficMonitoring(false)
        monitor.start()
        try await requireEventually { readers.count == 2 }
        #expect(!archive.monitorsAdapterTraffic && calls.withLock { $0 } == 2)
        let report = try await archive.report(range)
        #expect(report.adapters.first?.amount.received == 100)
        #expect(report.covered == 2 && report.apps.first?.amount.received == 30)
    }

    @MainActor
    private func requireEventually(_ condition: () async throws -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        repeat {
            if try await condition() { return }
            try await Task.sleep(for: .milliseconds(20))
        } while ContinuousClock.now < deadline
        let met = try await condition()
        try #require(met, "Timed out waiting for the monitor")
    }

    private func sample(at date: Date, received: UInt64) -> TrafficSourceEvent {
        .sample(TrafficSample(date: date, interval: 1, processes: [
            ProcessTraffic(pid: -1, name: "fixture", received: received, sent: 0)
        ]))
    }
}
