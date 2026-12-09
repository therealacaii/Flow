import Foundation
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

        let report = try await archive.report(DateInterval(start: start.addingTimeInterval(1), duration: 3))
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

    private func sample(at date: Date, received: UInt64) -> TrafficSourceEvent {
        .sample(TrafficSample(date: date, interval: 1, processes: [
            ProcessTraffic(pid: -1, name: "fixture", received: received, sent: 0)
        ]))
    }
}
