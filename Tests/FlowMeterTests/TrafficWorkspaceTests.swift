import AppKit
import SwiftUI
import Testing
@testable import FlowMeter

struct TrafficWorkspaceTests {
    @Test func oneTrafficPageRetainsShortIntervalsAndLocalMidnight() throws {
        #expect(WorkspacePage.allCases.map(\.rawValue) == ["Трафик", "Диагностика", "Ограничения", "VPN"])
        #expect(TrafficPeriod.allCases.map(\.rawValue) == ["Сейчас", "Сегодня", "7 дней", "30 дней", "Свой период"])
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = try #require(TimeZone(identifier: "America/Los_Angeles"))
        for (month, day, hours) in [(3, 8, 11), (11, 1, 13)] {
            let now = try #require(cal.date(from: DateComponents(year: 2026, month: month, day: day, hour: 12)))
            let today = HistoryPeriod.today.range(endingAt: now, calendar: cal)
            #expect(today.start == cal.startOfDay(for: now))
            #expect(today.end == now)
            #expect(today.duration == Double(hours * 3600))
            #expect(HistoryPeriod.day.range(endingAt: now, calendar: cal).duration == 86400)
            #expect(HistoryPeriod.week.range(endingAt: now, calendar: cal).duration == 7 * 86400)
            #expect(HistoryPeriod.month.range(endingAt: now, calendar: cal).duration == 30 * 86400)
            #expect(TrafficPeriod.selected(live: false, preset: .today, window: .paused(today), adjusting: false) == .today)
            #expect(TrafficPeriod.selected(live: false, preset: .today, window: .adjusted(today), adjusting: false) == .custom)
            #expect(TrafficPeriod.selected(live: false, preset: .week, window: .live, adjusting: true) == .custom)
            for preset in [HistoryPeriod.short, .hour, .day, .yesterday] {
                #expect(TrafficPeriod.selected(live: false, preset: preset, window: .live, adjusting: false) == .custom)
            }
        }
    }

    @Test @MainActor func liveAndPanelShareOneLedgerWithoutDiscardingUnmeasuredTime() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let panel = FlowPanelModel()
        let archive = HistoryModel(url: directory.appending(path: "history.sqlite"))
        let monitor = FlowMonitor(model: panel, archive: archive)
        let start = Date(timeIntervalSince1970: floor(Date.now.timeIntervalSince1970) - 12)
        func sample(_ offset: Double, _ incoming: UInt64, _ outgoing: UInt64) {
            monitor.receive(.sample(TrafficSample(date: start.addingTimeInterval(offset), interval: 1, processes: [
                ProcessTraffic(pid: -1, name: "fixture-rx", received: incoming, sent: 0),
                ProcessTraffic(pid: -2, name: "fixture-tx", received: 0, sent: outgoing)
            ])))
        }
        monitor.setLiveTrafficVisible(true)
        sample(1, 10, 20)
        #expect(panel.snapshot.trafficRows(mode: .speed, search: "").map(\.sendRate) == [20, 0])
        monitor.setPanelVisible(true)
        monitor.setLiveTrafficVisible(false)
        sample(2, 5, 0)
        #expect(panel.snapshot.trafficRows(mode: .speed, search: "").map(\.receiveRate) == [5])
        #expect(panel.snapshot.trafficRows(mode: .volume, search: "").count == 2)
        #expect(panel.snapshot.trafficRows(mode: .volume, search: "TX").first?.sent == 20)
        monitor.setPanelVisible(false)
        sample(3, 7, 0)
        #expect(panel.snapshot.history.count == 2)
        monitor.setLiveTrafficVisible(true)
        #expect(panel.snapshot.history.map(\.receiveRate) == [10, 5, 7])
        monitor.setApplicationTrafficMonitoring(false)
        #expect(panel.snapshot.status == .paused)
        #expect(panel.snapshot.trafficRows(mode: .speed, search: "").isEmpty)
        #expect(panel.snapshot.trafficRows(mode: .volume, search: "").first?.received == 22)
        let archived = try await archive.report(DateInterval(start: start, duration: 3))
        let amount = HistoryChartMetric.volume.total(in: archived.apps)
        #expect(archived.covered == 3)
        #expect(amount.received == 22 && amount.sent == 20)
    }

    @Test @MainActor func nativePeriodsRemainReachableInShortAndTallWindows() async throws {
        _ = NSApplication.shared
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = HistoryModel(url: directory.appending(path: "history.sqlite"))
        let panel = FlowPanelModel()
        let monitor = FlowMonitor(model: panel, archive: store)
        let root = HistoryView(model: store, traffic: panel, isSelected: true, isWindowVisible: true,
                               onLiveVisibilityChange: monitor.setLiveTrafficVisible,
                               onSettings: nil, onRule: { _ in Issue.record("Unexpected rule editor") })
        let controller = NSHostingController(rootView: root)
        controller.sizingOptions = []
        let window = NSWindow(contentViewController: controller)
        window.styleMask = [.titled, .resizable, .fullSizeContentView]
        @MainActor func picker(in parent: NSView) -> NSSegmentedControl? {
            if let control = parent as? NSSegmentedControl,
               control.identifier?.rawValue == "flow.traffic.period" { return control }
            for child in parent.subviews {
                if let found = picker(in: child) { return found }
            }
            return nil
        }
        // Model the available detail width with the 2.7.1 sidebar open.
        // Do not show the window or record its contents.
        for (width, height) in [(514.0, 460.0), (806.0, 950.0)] {
            window.setContentSize(NSSize(width: width, height: height))
            controller.view.layoutSubtreeIfNeeded()
            let control = try #require(picker(in: controller.view))
            #expect(control.segmentCount == 5)
            #expect((0..<5).compactMap { control.label(forSegment: $0) } == TrafficPeriod.allCases.map(\.title))
            let frame = control.convert(control.bounds, to: controller.view)
            #expect(frame.width > 0 && frame.minX >= 0 && frame.maxX <= width + 1)
            for index in [1, 2, 3, 0] {
                let picker = try #require(picker(in: controller.view))
                picker.selectedSegment = index
                #expect(picker.sendAction(picker.action, to: picker.target))
                controller.view.layoutSubtreeIfNeeded()
                #expect(picker.selectedSegment == index)
                await Task.yield()
            }
        }
        #expect(!window.isVisible)
    }
}
