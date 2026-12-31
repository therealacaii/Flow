import Foundation
import SQLite3
import Synchronization
import Testing
@testable import FlowMeter

struct HistoryTests {
    private let app = HistoryOwner(key: "app:test", name: "Fixture", path: "/Applications/Fixture.app")
    private let adapter = HistoryOwner(key: "interface:test", name: "Test channel", path: nil)
    private func archiveURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("PotokTests-" + UUID().uuidString).appendingPathComponent("archive.sqlite")
    }
    private func interval(_ start: Date, _ seconds: Double) -> DateInterval { DateInterval(start: start, duration: seconds) }
    private func atMinute(_ date: Date) -> Date { Date(timeIntervalSince1970: floor(date.timeIntervalSince1970 / 60) * 60) }

    @Test func yesterdayUsesLocalMidnightsDuringClockChanges() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "America/Los_Angeles"))
        for (month, day, hours) in [(3, 9, 23), (11, 2, 25)] {
            let today = try #require(calendar.date(from: DateComponents(year: 2026, month: month, day: day, hour: 12)))
            let yesterday = HistoryPeriod.yesterday.range(endingAt: today, calendar: calendar)
            #expect(yesterday.end == calendar.startOfDay(for: today))
            #expect(calendar.component(.hour, from: yesterday.start) == 0)
            #expect(yesterday.duration == Double(hours * 3600))
        }
    }

    @Test func physicalTotalsSpanAdaptersAndUntimedBytesOnlyContributeToVolume() {
        let second = HistoryOwner(key: "interface:test2", name: "Test channel 2", path: nil)
        let rows = [HistoryRow(owner: adapter, amount: .init(received: 40, sent: 15)),
                    HistoryRow(owner: second, amount: .init(received: 70, sent: 30),
                               measuredAmount: .init(received: 50, sent: 20))]
        let all = HistoryChartMetric.volume.total(in: rows)
        let measured = HistoryChartMetric.rate.total(in: rows)
        #expect(all.received == 110 && all.sent == 45)
        #expect(measured.received == 90 && measured.sent == 35)
        let untimed = HistoryRow(owner: app, amount: .init(received: 12), measuredAmount: .init())
        #expect(HistoryFormat.coverage(0, of: 60, rows: [untimed]) == tr("Байты учтены. Длительность измерения неизвестна."))
        #expect(HistoryFormat.coverage(0, of: 60, rows: []) == tr("Нет измерений"))
    }

    @Test func chartTimestampsUsePadded24HourTime() throws {
        for (hour, minute, expected) in [(0, 0, "00:00"), (9, 3, "09:03"), (14, 8, "14:08"), (23, 59, "23:59")] {
            let time = try #require(Calendar.current.date(from: DateComponents(year: 2026, month: 11, day: 26,
                                                                               hour: hour, minute: minute, second: 5)))
            #expect(HistoryFormat.timestamp(time) == expected)
            #expect(HistoryFormat.timestamp(time, seconds: true) == expected + ":05")
            #expect(HistoryFormat.timestamp(time, withDate: true, withYear: true).hasSuffix(", " + expected))
        }
    }

    @Test func chartZoomKeepsTheGestureAnchorAndBounds() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let limits = interval(start, 1200)
        let visible = interval(start.addingTimeInterval(240), 480)
        #expect(HistoryZoom.range(from: visible, scale: 2, anchor: 0.75, within: limits, resolution: 1)
                == interval(start.addingTimeInterval(420), 240))
        #expect(HistoryZoom.range(from: visible, scale: 0.1, anchor: 0.75, within: limits, resolution: 1) == limits)
        #expect(HistoryZoom.range(from: visible, scale: .nan, anchor: 0.5, within: limits, resolution: 1) == visible)
    }

    @Test func chartZoomRespectsArchiveMinuteGrid() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let limits = interval(start, 900)
        let visible = interval(start.addingTimeInterval(240), 120)
        #expect(HistoryZoom.range(from: visible, scale: 2, anchor: 0.5, within: limits, resolution: 60)
                == interval(start.addingTimeInterval(300), 60))
    }

    @Test func chartZoomPreviewTracksSmallPinchChangesWithoutRounding() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let limits = interval(start, 1200)
        let visible = interval(start.addingTimeInterval(240), 120)
        let anchor = 0.75
        let inward = HistoryZoom.range(from: visible, scale: 1.08, anchor: anchor,
                                       within: limits, resolution: 60, snap: false)
        let outward = HistoryZoom.range(from: visible, scale: 0.96, anchor: anchor,
                                        within: limits, resolution: 60, snap: false)
        #expect(inward.duration < visible.duration && outward.duration > visible.duration)
        #expect(abs(inward.start.addingTimeInterval(inward.duration * anchor)
            .timeIntervalSince(visible.start.addingTimeInterval(visible.duration * anchor))) < 0.000_001)
        #expect(HistoryZoom.range(from: visible, scale: 1.08, anchor: anchor, within: limits, resolution: 60) == visible)
    }

    @Test func trackpadZoomUsesTheSameGainInBothDirections() {
        #expect(HistoryZoom.trackpadScale(1.2) > 1.7)
        #expect(abs(HistoryZoom.trackpadScale(1.2) * HistoryZoom.trackpadScale(1.0 / 1.2) - 1) < 0.000_001)
    }

    @Test func horizontalPanKeepsTheZoomAndStopsAtArchiveEdges() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let limits = interval(start, 900)
        let visible = interval(start.addingTimeInterval(240), 120)
        #expect(HistoryZoom.shifted(visible, by: -15, within: limits, resolution: 60, snap: false)
                == interval(start.addingTimeInterval(225), 120))
        #expect(HistoryZoom.shifted(visible, by: -360, within: limits, resolution: 60)
                == interval(start, 120))
        #expect(HistoryZoom.shifted(visible, by: 900, within: limits, resolution: 60)
                == interval(start.addingTimeInterval(780), 120))
    }

    @Test func chartCursorFollowsTheVisibleTimeWithoutSnappingToData() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let visible = interval(start, 900)
        #expect(HistoryChartCoordinates.time(at: 0, width: 500, in: visible) == visible.start)
        #expect(HistoryChartCoordinates.time(at: 500, width: 500, in: visible) == visible.end)
        #expect(HistoryChartCoordinates.time(at: 62.5, width: 500, in: visible) == start.addingTimeInterval(112.5))

        let zoomed = HistoryZoom.range(from: visible, scale: 3, anchor: 0.5,
                                       within: visible, resolution: 1)
        #expect(HistoryChartCoordinates.time(at: 250, width: 500, in: zoomed) == start.addingTimeInterval(450))
        let panned = HistoryZoom.shifted(zoomed, by: 123, within: visible, resolution: 1)
        #expect(HistoryChartCoordinates.time(at: 250, width: 500, in: panned) == start.addingTimeInterval(573))
        #expect(HistoryChartCoordinates.time(at: -1, width: 500, in: panned) == nil)
        #expect(HistoryChartCoordinates.time(at: 0, width: 0, in: panned) == nil)
    }

    @Test func zoomAndPanClearPresetHighlightAndKeepTheSelectedRange() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let original = interval(start, 900)
        let zoomed = interval(start.addingTimeInterval(100), 400)
        let offscreen = interval(start.addingTimeInterval(600), 200)
        let picked = interval(start.addingTimeInterval(250), 300)
        #expect(HistoryWindow.live.showsPreset(duringAdjustment: false))
        #expect(HistoryWindow.paused(original).showsPreset(duringAdjustment: false))
        #expect(!HistoryWindow.live.showsPreset(duringAdjustment: true))
        #expect(!HistoryWindow.paused(original).showsPreset(duringAdjustment: true))
        #expect(!HistoryWindow.dates(original).showsPreset(duringAdjustment: false))
        #expect(!HistoryWindow.adjusted(zoomed).showsPreset(duringAdjustment: false))
        #expect(!HistoryWindow.adjusted(offscreen).showsPreset(duringAdjustment: false))
        #expect(HistoryChartCoordinates.visibleSelection(picked, in: zoomed) == interval(picked.start, 250))
        #expect(HistoryChartCoordinates.visibleSelection(picked, in: offscreen) == nil)
        #expect(HistoryChartCoordinates.visibleSelection(picked, in: original) == picked)
    }

    @Test func gapsAreDifferentFromIdleAndChannelBytesStaySeparate() throws {
        let start = atMinute(.now).addingTimeInterval(-60)
        let store = try HistoryStore(url: archiveURL())
        try store.write([
            HistoryFrame(date: start.addingTimeInterval(1), seconds: 1, values: [app: .init(received: 40, sent: 10), adapter: .init(received: 45, sent: 15)]),
            HistoryFrame(date: start.addingTimeInterval(2), seconds: 1, values: [:]),
            HistoryFrame(date: start.addingTimeInterval(5), seconds: 1, values: [app: .init(received: 90, sent: 5)])
        ], now: .now)
        let result = try store.report(interval(start, 5), now: .now)
        #expect(result.resolution == 1 && result.covered == 3)
        #expect(result.points.map { Int($0.time - start.timeIntervalSince1970) } == [0, 1, 4])
        #expect(result.gaps == [interval(start.addingTimeInterval(2), 2)])
        #expect(result.points.first?.amount.received == 40)
        #expect(result.apps.first?.amount.received == 130)
        #expect(result.adapters.first?.amount.received == 45)
        let selected = try store.report(interval(start.addingTimeInterval(2), 2), now: .now)
        #expect(selected.rows.isEmpty && selected.covered == 0)
    }

    @Test func durableArchiveRetainsMinutesWithoutCountingDetailedRowsTwice() throws {
        let file = archiveURL()
        let start = atMinute(.now).addingTimeInterval(-1800)
        do {
            let store = try HistoryStore(url: file)
            try store.write([
                HistoryFrame(date: start.addingTimeInterval(1), seconds: 1, values: [app: .init(received: 7, sent: 2)]),
                HistoryFrame(date: start.addingTimeInterval(5), seconds: 1, values: [app: .init(received: 11, sent: 3)]),
                HistoryFrame(date: start.addingTimeInterval(63), seconds: 1, values: [app: .init(received: 19, sent: 4)])
            ], now: .now)
        }
        let reopened = try HistoryStore(url: file)
        let first = try reopened.report(interval(start.addingTimeInterval(2), 4), now: .now)
        #expect(first.resolution == 60 && first.range.duration == 60)
        #expect(first.apps.first?.amount.received == 18 && first.covered == 2)
        let whole = try reopened.report(interval(start, 120), now: .now)
        #expect(whole.apps.first?.amount.received == 37)
        let expired = try reopened.report(interval(start, 120), now: start.addingTimeInterval(HistoryStore.archiveAge + 300))
        #expect(expired.rows.isEmpty && expired.points.isEmpty)
    }

    @Test func appHistoryUsesTheExactOwnerAndKeepsCoverageAtBothResolutions() throws {
        let start = atMinute(.now).addingTimeInterval(-60)
        let store = try HistoryStore(url: archiveURL())
        let sameName = HistoryOwner(key: "app:other", name: app.name, path: nil)
        try store.write([
            HistoryFrame(date: start.addingTimeInterval(1), seconds: 1, values: [app: .init(received: 12), sameName: .init(received: 100)]),
            HistoryFrame(date: start.addingTimeInterval(2), seconds: 1, values: [sameName: .init(sent: 23)]),
            HistoryFrame(date: start.addingTimeInterval(4), seconds: 1, values: [app: .init(sent: 7), adapter: .init(sent: 50)])
        ], now: start.addingTimeInterval(4))

        let range = interval(start, 4)
        let detailed = try store.report(range, now: start.addingTimeInterval(5), appID: app.key)
        #expect(detailed.covered == 3 && detailed.gaps == [interval(start.addingTimeInterval(2), 1)])
        #expect(detailed.points.map(\.amount.received) == [12, 0, 0])
        #expect(detailed.points.map(\.amount.sent) == [0, 0, 7])
        #expect(detailed.rows.map(\.id) == [app.key])

        let archived = try store.report(range, now: start.addingTimeInterval(1800), appID: app.key)
        #expect(archived.resolution == 60 && archived.covered == 3)
        #expect(archived.points.first?.amount.received == 12 && archived.points.first?.amount.sent == 7)
        #expect(archived.rows.first?.amount.received == 12 && archived.rows.first?.amount.sent == 7)

        let idle = try store.report(range, now: start.addingTimeInterval(1800), appID: "app:absent")
        #expect(idle.rows.isEmpty && idle.covered == archived.covered && idle.gaps == archived.gaps)
        #expect(idle.points.allSatisfy { $0.amount.received == 0 && $0.amount.sent == 0 })
    }

    @Test func comparisonUsesRoundedSelectionAndExactAppAcrossTheBoundary() throws {
        let file = archiveURL()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let now = start.addingTimeInterval(10)
        let other = HistoryOwner(key: "app:other", name: app.name, path: nil)
        let writer = try HistoryStore(url: file)
        try writer.write([
            HistoryFrame(date: start.addingTimeInterval(2), seconds: 1, values: [app: .init(received: 90)]),
            HistoryFrame(date: start.addingTimeInterval(4), seconds: 1,
                         values: [app: .init(received: 7), other: .init(received: 100)]),
            HistoryFrame(date: start.addingTimeInterval(5), seconds: 1,
                         values: [app: .init(received: 11), other: .init(received: 200)]),
            HistoryFrame(date: start.addingTimeInterval(7), seconds: 1, values: [app: .init(received: 80)])
        ], now: now)
        let reader = try HistoryStore(url: file, readOnly: true)
        let range = interval(start, 10)
        let selection = interval(start.addingTimeInterval(4.25), 1.5)
        let plain = try reader.dashboard(range, selection: selection, now: now, appID: app.key)
        #expect(plain.previous == nil)
        let result = try reader.dashboard(range, selection: selection, now: now, appID: app.key, comparePrevious: true)
        let previous = try #require(result.previous)
        #expect(previous.range == interval(start.addingTimeInterval(2), 2))
        #expect(result.detail.range == interval(start.addingTimeInterval(4), 2))
        #expect(previous.resolution == 1 && result.detail.resolution == 1)
        #expect(previous.covered == 1 && result.detail.covered == 1)
        #expect(previous.rows.map(\.amount.received) == [7])
        #expect(result.detail.rows.map(\.amount.received) == [11])
    }

    @Test func comparisonFallsBackToMinutesBeforeReadingEitherInterval() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let store = try HistoryStore(url: archiveURL())
        let boundary = now.addingTimeInterval(-840)
        try store.write([
            HistoryFrame(date: boundary.addingTimeInterval(-179), seconds: 1, values: [app: .init(sent: 17)]),
            HistoryFrame(date: boundary.addingTimeInterval(1), seconds: 1, values: [app: .init(sent: 23)])
        ], now: now)
        let range = interval(boundary.addingTimeInterval(1), 121)
        let plain = try store.dashboard(range, selection: nil, now: now)
        #expect(plain.chart.resolution == 1)
        let result = try store.dashboard(range, selection: nil, now: now, comparePrevious: true)
        let previous = try #require(result.previous)
        #expect(result.chart.resolution == 60 && result.detail.resolution == 60 && previous.resolution == 60)
        #expect(result.detail.range == interval(boundary, 180))
        #expect(previous.range.end == result.detail.range.start)
        #expect(previous.range.duration == result.detail.range.duration)
        #expect(previous.rows.first?.amount.sent == 17)
        #expect(result.detail.rows.first?.amount.sent == 23)
    }

    @Test func comparisonDistinguishesUnmeasuredFromExpiredMinutes() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let oldest = now.addingTimeInterval(-HistoryStore.archiveAge)
        let store = try HistoryStore(url: archiveURL())
        let range = interval(oldest.addingTimeInterval(60), 60)
        let available = try store.dashboard(range, selection: nil, now: now, comparePrevious: true)
        let previous = try #require(available.previous)
        #expect(previous.range == interval(oldest, 60))
        #expect(previous.covered == 0 && previous.gaps == [previous.range])
        #expect(previous.rows.isEmpty && previous.points.isEmpty)
        let expired = try store.dashboard(interval(range.start, 120), selection: nil, now: now, comparePrevious: true)
        #expect(expired.previous == nil)
    }

    @Test func partialIdleAndUnmeasuredMinutesRemainDistinct() throws {
        let start = atMinute(.now).addingTimeInterval(-1800)
        let now = start.addingTimeInterval(1800)
        let store = try HistoryStore(url: archiveURL())
        let active = (0..<6).map { second in
            HistoryFrame(date: start.addingTimeInterval(Double(second + 1)), seconds: 1,
                         values: [app: .init(received: 2_000_000)])
        }
        let idle = (60..<120).map { second in
            HistoryFrame(date: start.addingTimeInterval(Double(second + 1)), seconds: 1, values: [:])
        }
        try store.write(active + idle, now: now)
        let dashboard = try store.dashboard(interval(start, 180),
                                             selection: interval(start.addingTimeInterval(5), 1), now: now)
        #expect(dashboard.chart.binWidth == 60)
        #expect(dashboard.chart.points.map(\.covered) == [6, 60])
        #expect(dashboard.chart.points.map(\.amount.received) == [12_000_000, 0])
        #expect(dashboard.chart.covered == 66)
        #expect(dashboard.chart.gaps == [interval(start.addingTimeInterval(120), 60)])
        #expect(dashboard.detail.range == interval(start, 60))
        #expect(dashboard.detail.apps.first?.amount.received == 12_000_000)
        #expect(dashboard.detail.covered == 6)
    }

    @Test func selectionUsesChartsResolutionEvenWhenRecentSecondsAreAvailable() throws {
        let minute = atMinute(.now).addingTimeInterval(-60)
        let now = minute.addingTimeInterval(61)
        let store = try HistoryStore(url: archiveURL())
        try store.write([
            .init(date: minute.addingTimeInterval(9), seconds: 1, values: [app: .init(received: 7)]),
            .init(date: minute.addingTimeInterval(42), seconds: 1, values: [app: .init(received: 11)]),
            .init(date: minute.addingTimeInterval(61), seconds: 1, values: [app: .init(received: 100)])
        ], now: now)
        let selection = interval(minute.addingTimeInterval(8), 1)
        #expect(try store.report(selection, now: now).apps.first?.amount.received == 7)
        let dashboard = try store.dashboard(interval(minute.addingTimeInterval(-1740), 1800),
                                             selection: selection, now: now)
        #expect(dashboard.chart.resolution == 60 && dashboard.detail.resolution == dashboard.chart.resolution)
        #expect(dashboard.detail.range == interval(minute, 60))
        #expect(dashboard.detail.apps.first?.amount.received == 18)
        #expect(dashboard.detail.points.first?.amount.received == 18)
        #expect(dashboard.chart.range.end == dashboard.detail.range.end)
    }

    @Test func reportSelectionIsClippedToTheChartsHalfOpenBounds() throws {
        let start = atMinute(.now).addingTimeInterval(-60)
        let now = start.addingTimeInterval(61)
        let store = try HistoryStore(url: archiveURL())
        try store.write([
            .init(date: start.addingTimeInterval(0), seconds: 1, values: [app: .init(received: 99)]),
            .init(date: start.addingTimeInterval(1), seconds: 1, values: [app: .init(received: 4)]),
            .init(date: start.addingTimeInterval(3), seconds: 1, values: [app: .init(received: 12)]),
            .init(date: start.addingTimeInterval(5), seconds: 1, values: [app: .init(received: 100)])
        ], now: now)
        let requested = interval(start, 4)
        let left = try store.dashboard(requested, selection: interval(start.addingTimeInterval(-2), 3.5), now: now)
        let right = try store.dashboard(requested, selection: interval(start.addingTimeInterval(2.5), 4), now: now)
        let outside = try store.dashboard(requested, selection: interval(start.addingTimeInterval(4), 1), now: now)
        #expect(left.detail.range == interval(start, 2))
        #expect(left.detail.apps.first?.amount.received == 4)
        #expect(right.detail.range == interval(start.addingTimeInterval(2), 2))
        #expect(right.detail.apps.first?.amount.received == 12)
        #expect(left.chart.apps.first?.amount.received == 16)
        #expect(outside.detail.range == outside.chart.range)
        #expect(outside.detail.apps.first?.amount.received == 16)
    }

    @Test func fractionalRollingWindowKeepsFiveSecondBins() throws {
        let start = atMinute(.now).addingTimeInterval(-15 * 60 + 0.25)
        let now = start.addingTimeInterval(900)
        let store = try HistoryStore(url: archiveURL())
        let report = try store.report(interval(start, 900), now: now)
        #expect(report.resolution == 1 && report.range.duration == 901)
        #expect(report.binWidth == 5)
    }

    @Test func frozenChartKeepsItsResolutionUntilTheDetailedArchiveExpires() throws {
        let start = atMinute(.now).addingTimeInterval(-15 * 60)
        let now = start.addingTimeInterval(900.25)
        let store = try HistoryStore(url: archiveURL())
        try store.write([
            .init(date: start.addingTimeInterval(3), seconds: 1, values: [app: .init(received: 12)]),
            .init(date: start.addingTimeInterval(8), seconds: 1, values: [app: .init(received: 30)]),
            .init(date: start.addingTimeInterval(43), seconds: 1, values: [app: .init(received: 100)])
        ], now: now)
        let requested = interval(start.addingTimeInterval(0.25), 900)
        let first = try store.dashboard(requested, selection: interval(start.addingTimeInterval(5), 5), now: now)
        #expect(first.chart.resolution == 1 && first.chart.binWidth == 5)
        #expect(first.detail.apps.first?.amount.received == 30)

        let selection = interval(start.addingTimeInterval(40), 5)
        let later = now.addingTimeInterval(120)
        #expect(try store.report(requested, now: later).resolution == 60)
        let frozen = try store.dashboard(first.chart.range, selection: selection, now: later,
                                         preferredResolution: first.chart.resolution)
        #expect(frozen.chart.range == first.chart.range)
        #expect(frozen.chart.resolution == 1 && frozen.chart.binWidth == 5 && frozen.detail.resolution == 1)
        #expect(frozen.detail.range == selection && frozen.detail.apps.first?.amount.received == 100)

        let expired = try store.dashboard(first.chart.range, selection: selection, now: now.addingTimeInterval(303),
                                           preferredResolution: frozen.chart.resolution)
        #expect(expired.chart.resolution == 60 && expired.detail.resolution == 60)
        #expect(expired.detail.range == interval(start, 60))
        #expect(expired.chart.points.first?.amount.received == 142)
        #expect(expired.detail.apps.first?.amount.received == 142)
    }

    @Test func detailedChartUsesReadableBinsAndNeverClaimsCoverageBeyondABin() throws {
        let start = atMinute(.now).addingTimeInterval(-15 * 60)
        let now = start.addingTimeInterval(901.25)
        let store = try HistoryStore(url: archiveURL())
        try store.write([
            .init(date: start.addingTimeInterval(0.75), seconds: 0.75, values: [app: .init(received: 6)]),
            .init(date: start.addingTimeInterval(1), seconds: 0.75, values: [app: .init(received: 8)]),
            .init(date: start.addingTimeInterval(2), seconds: 1, values: [:]),
            .init(date: start.addingTimeInterval(3), seconds: 0, values: [app: .init(received: 99)])
        ], now: now)
        let report = try store.report(interval(start, 900), now: now)
        #expect(report.resolution == 1 && report.binWidth == 5)
        #expect(report.covered == 2 && report.points.first?.covered == 2)
        #expect(report.points.first?.amount.received == 14 && report.apps.first?.amount.received == 14)
        #expect(report.gaps == [interval(start.addingTimeInterval(2), 898)])
    }

    @Test @MainActor func longApplicationSampleKeepsRateAndVolumeAcrossMinuteBoundaries() async throws {
        let start = atMinute(.now).addingTimeInterval(-170)
        let modelTestArchiveURL = archiveURL()
        let model = HistoryModel(url: modelTestArchiveURL)
        model.record(.init(date: start.addingTimeInterval(60), interval: 60, processes: []),
                     deltas: [app: .init(received: 60_000_000, sent: 60_001)])
        let detail = try await model.report(interval(start, 60), appID: app.key)
        #expect(detail.covered == 60)
        #expect(detail.points.allSatisfy {
            HistoryChartMetric.rate.value($0.amount.received, covered: $0.covered) == 1_000_000
        })
        #expect(detail.apps.first?.amount.received == 60_000_000)
        #expect(detail.apps.first?.amount.sent == 60_001)

        let archive = try HistoryStore(url: modelTestArchiveURL)
        let report = try archive.dashboard(interval(atMinute(start), 120), selection: nil, now: .now,
                                           appID: app.key, preferredResolution: 60).chart
        #expect(report.points.map(\.covered) == [50, 10])
        #expect(report.points.map(\.amount.received) == [50_000_000, 10_000_000])
        #expect(report.apps.first?.amount.sent == 60_001)
    }

    @Test func fractionalIntervalsPreserveCoverageAndRateThroughTheLatestSample() throws {
        let minute = atMinute(.now).addingTimeInterval(-60)
        let start = minute.addingTimeInterval(-3)
        let now = start.addingTimeInterval(5.75)
        let store = try HistoryStore(url: archiveURL())
        let samples: [(end: Double, duration: Double)] = [
            (1.5, 1.5), (3, 1.5), (4.5, 1.5), (5, 0.5), (5.25, 0.25), (5.75, 0.5)
        ]
        try store.write(samples.map { sample in
            HistoryFrame(date: start.addingTimeInterval(sample.end), seconds: sample.duration,
                         values: [app: .init(received: Int64(sample.duration * 1000))])
        }, now: now)

        let range = DateInterval(start: start, end: now)
        let detail = try store.report(range, now: now, appID: app.key)
        let archive = try store.dashboard(range, selection: nil, now: now, appID: app.key,
                                          preferredResolution: 60).chart
        #expect(detail.points.map(\.covered) == [1, 1, 1, 1, 1, 0.75])
        #expect(archive.points.map(\.covered) == [3, 2.75])
        for report in [detail, archive] {
            #expect(report.covered == 5.75)
            #expect(report.apps.first?.amount.received == 5750)
            #expect(report.points.allSatisfy {
                HistoryChartMetric.rate.value($0.amount.received, covered: $0.covered) == 1000
            })
        }
    }

    @Test @MainActor func interruptionBytesDoNotInventMeasuredTime() async throws {
        let start = atMinute(.now).addingTimeInterval(-180)
        let model = HistoryModel(url: archiveURL())
        model.record(.init(date: start.addingTimeInterval(1), interval: 1, processes: []), deltas: [app: .init(received: 10)])
        model.gap()
        model.record(.init(date: start.addingTimeInterval(60), interval: 0, processes: []),
                     deltas: [app: .init(received: 20)])
        model.record(.init(date: start.addingTimeInterval(61), interval: 1, processes: []),
                     deltas: [app: .init(received: 30)])
        let report = try await model.report(interval(start, 61), appID: app.key)
        #expect(report.covered == 2)
        #expect(report.apps.first?.amount.received == 60)
        #expect(report.apps.first?.measuredAmount.received == 40)
        #expect(report.gaps == [interval(start.addingTimeInterval(1), 59)])
    }

    @Test @MainActor func ledgerDeltasPersistAcrossGapsAndMeasurementIncludesDelayedSamples() async throws {
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: archiveURL())
        var ledger = TrafficLedger()
        let owner = "process:history-fixture"
        func sample(_ offset: Double, _ incoming: UInt64) {
            let frame = TrafficSample(date: base.addingTimeInterval(offset), interval: 1,
                                      processes: [.init(pid: -1, name: "history-fixture", received: incoming, sent: 0)])
            model.record(frame, deltas: ledger.ingest(frame))
        }
        sample(0, 100)
        model.beginMeasurement(at: base.addingTimeInterval(0.5))
        sample(1, 20)
        model.gap()
        model.endMeasurement(at: base.addingTimeInterval(3.5))
        // nettop supplies the sample ending at t=3 after the user presses Stop.
        sample(3, 30)
        sample(3, 30)
        sample(4, 7)
        sample(5, 0)
        #expect(model.measurementStart == nil)
        #expect(model.measurement?.rows.first(where: { $0.id == owner })?.amount.received == 30)
        #expect(model.measurement?.covered == 1)
        #expect(model.measurement?.omittedBoundarySamples == true)
        model.flush()
        let result = try await model.report(interval(base.addingTimeInterval(-1), 6), appID: owner)
        #expect(result.resolution == 1 && result.covered == 5)
        #expect(result.points.map(\.amount.received) == [100, 20, 30, 7, 0])
        #expect(result.gaps == [interval(base.addingTimeInterval(1), 1)])
        #expect(result.apps.first?.amount.received == 157)
    }

    @Test @MainActor func measurementBetweenTwoSamplesDoesNotReportBoundaryTrafficAsIdle() async throws {
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: archiveURL())
        model.beginMeasurement(at: base.addingTimeInterval(0.7))
        model.endMeasurement(at: base.addingTimeInterval(0.9))
        model.record(.init(date: base.addingTimeInterval(1), interval: 1, processes: []),
                     deltas: [app: .init(received: 42)])
        let measurement = try #require(model.measurement)
        #expect(measurement.rows.isEmpty && measurement.covered == 0 && measurement.omittedBoundarySamples)
        let history = try await model.report(interval(base, 2))
        #expect(history.apps.first?.amount.received == 42)
    }

    @Test @MainActor func aFullyMeasuredIdleIntervalIsReportedAsIdle() throws {
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: archiveURL())
        model.beginMeasurement(at: base)
        model.endMeasurement(at: base.addingTimeInterval(1))
        model.record(.init(date: base.addingTimeInterval(1), interval: 1, processes: []), deltas: [:])
        let measurement = try #require(model.measurement)
        #expect(measurement.rows.isEmpty && measurement.covered == 1 && !measurement.omittedBoundarySamples)
    }

    @Test @MainActor func measurementRemembersTheSelectedApplicationWithoutFilteringSamples() throws {
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: archiveURL())
        model.beginMeasurement(at: base, target: app)
        model.beginMeasurement(at: base)
        #expect(model.measurementTarget == app)
        model.endMeasurement(at: base.addingTimeInterval(1))
        let other = HistoryOwner(key: "app:other", name: "Other", path: nil)
        model.record(.init(date: base.addingTimeInterval(1), interval: 1, processes: []),
                     deltas: [other: .init(received: 12)])
        #expect(model.measurementTarget == app)
        #expect(model.measurement?.rows.first?.owner.key == "app:other")
        model.beginMeasurement(at: base.addingTimeInterval(2))
        #expect(model.measurementTarget == nil)
    }

    @Test @MainActor func physicalInterfaceUsesItsOwnTimestampWithoutClaimingAppCoverage() async throws {
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: archiveURL())
        model.setAdapterSampling(true)
        model.beginMeasurement(at: base)
        model.endMeasurement(at: base.addingTimeInterval(4))
        for second in [1.0, 2, 3, 4] {
            model.record(.init(date: base.addingTimeInterval(second), interval: 1, processes: []), deltas: [:])
        }
        #expect(model.measurement == nil)
        model.recordAdapters(HistoryFrame(date: base.addingTimeInterval(4), seconds: 1,
                                          values: [adapter: .init(received: 300)], measuresApplications: false))
        model.recordAdapters(HistoryFrame(date: base.addingTimeInterval(5), seconds: 1,
                                          values: [adapter: .init(received: 200)], measuresApplications: false))
        #expect(model.measurement?.covered == 4 && model.measurement?.rows.first?.amount.received == 300)
        let early = try await model.report(interval(base, 4))
        #expect(early.adapters.first?.amount.received == 300 && early.covered == 4)
        let later = try await model.report(interval(base.addingTimeInterval(4), 2))
        #expect(later.adapters.first?.amount.received == 200 && later.covered == 0)
    }

    @Test(arguments: [true, false]) @MainActor
    func pausingApplicationsStillLetsAdaptersFinishTheMeasurement(disableBeforeEnding: Bool) throws {
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: archiveURL())
        let end = base.addingTimeInterval(3)
        model.setAdapterSampling(true)
        model.beginMeasurement(at: base)
        model.record(.init(date: base.addingTimeInterval(1), interval: 1, processes: []),
                     deltas: [app: .init(received: 40)])
        if disableBeforeEnding { model.setApplicationSamplingEnabled(false) }
        model.endMeasurement(at: end)
        model.setApplicationSamplingEnabled(false)
        model.record(.init(date: end, interval: 1, processes: []), deltas: [app: .init(received: 800)])
        #expect(model.measurementEnding == end && model.measurement == nil)
        #expect(!model.monitorsApplicationTraffic)

        model.setApplicationSamplingEnabled(true)
        model.recordAdapters(HistoryFrame(date: end, seconds: 1, values: [adapter: .init(received: 300)],
                                          measuresApplications: false))
        let result = try #require(model.measurement)
        #expect(result.covered == 1)
        #expect(result.rows.first { $0.owner == app }?.amount.received == 40)
        #expect(result.rows.first { $0.owner == adapter }?.amount.received == 300)
    }

    @Test(arguments: [true, false]) @MainActor
    func pausingAdaptersPreservesDelayedApplicationSamples(disableBeforeEnding: Bool) throws {
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: archiveURL())
        defer { model.flush() }
        let end = base.addingTimeInterval(3)
        model.setAdapterSampling(true)
        model.beginMeasurement(at: base)
        model.recordAdapters(HistoryFrame(date: base.addingTimeInterval(1), seconds: 1,
                                          values: [adapter: .init(received: 40)], measuresApplications: false))
        if disableBeforeEnding { model.setAdapterSamplingEnabled(false) }
        model.endMeasurement(at: end)
        model.setAdapterSamplingEnabled(false)
        model.recordAdapters(HistoryFrame(date: end, seconds: 1, values: [adapter: .init(received: 800)],
                                          measuresApplications: false))
        #expect(model.measurementEnding == end && model.measurement == nil)
        #expect(!model.monitorsAdapterTraffic)

        model.setAdapterSamplingEnabled(true)
        model.setAdapterSampling(true)
        model.record(.init(date: end, interval: 1, processes: []), deltas: [app: .init(received: 300)])
        let result = try #require(model.measurement)
        #expect(result.covered == 1)
        #expect(result.rows.first { $0.owner == adapter }?.amount.received == 40)
        #expect(result.rows.first { $0.owner == app }?.amount.received == 300)
    }

    @Test @MainActor func disablingLastSourceCompletesPendingMeasurement() throws {
        let model = HistoryModel(url: archiveURL())
        model.setApplicationSamplingEnabled(false)
        model.setAdapterSampling(true)
        model.beginMeasurement()
        model.endMeasurement()
        #expect(model.measurementEnding != nil)
        model.setAdapterSamplingEnabled(false)
        #expect(model.measurementEnding == nil && model.measurement?.covered == 0)
    }

    @Test @MainActor func unavailableApplicationSourceDoesNotChangeTheSettingOrBlockAdapters() throws {
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: archiveURL())
        let end = base.addingTimeInterval(2)
        model.setAdapterSampling(true)
        model.setApplicationSourceAvailable(false)
        model.beginMeasurement(at: base)
        model.endMeasurement(at: end)
        #expect(model.monitorsApplicationTraffic && model.measurementEnding == end)
        model.recordAdapters(HistoryFrame(date: end, seconds: 1, values: [adapter: .init(received: 300)],
                                          measuresApplications: false))
        let result = try #require(model.measurement)
        #expect(result.covered == 0 && result.rows.first?.amount.received == 300)
    }

    @Test func legacyApplicationRemainsInHistoryWithoutProvidingARuleTarget() throws {
        let start = atMinute(.now).addingTimeInterval(-60)
        let store = try HistoryStore(url: archiveURL())
        let current = HistoryOwner(key: "app-path:/Applications/Fixture.app", name: app.name, path: app.path)
        try store.write([
            HistoryFrame(date: start.addingTimeInterval(1), seconds: 1, values: [app: .init(received: 42)]),
            HistoryFrame(date: start.addingTimeInterval(2), seconds: 1, values: [current: .init(received: 10)])
        ], now: start.addingTimeInterval(3))
        let report = try store.report(interval(start, 3), now: start.addingTimeInterval(3))
        #expect(report.apps.map(\.amount.received) == [42, 10])
        #expect(report.apps.first?.owner.combinesApplicationCopies == true)
        #expect(report.apps.first?.owner.trafficEntry.bundleURL == nil)
        #expect(report.apps.last?.owner.trafficEntry.bundleURL?.path == current.path)
    }

    @Test func adapterSamplingRejectsBaselinesResetsAndDeviceChangesButKeepsIdle() throws {
        var counter = HistoryAdapterCounter()
        let names = ["en0": "First", "en1": "Second"]
        func read(_ t: Double, _ name: String, _ bytes: UInt64) -> HistoryFrame? {
            counter.sample([1: .init(name: name, received: bytes, sent: 0)], names: names,
                           uptime: t, date: Date(timeIntervalSince1970: t))
        }
        #expect(read(1, "en0", 10) == nil)
        let idle = try #require(read(2, "en0", 10))
        #expect(idle.values.count == 1 && idle.values.first?.value.isEmpty == true)
        #expect(read(3, "en0", 0) == nil)
        #expect(read(4, "en1", 10) == nil)
        #expect(read(5, "en1", 133)?.values.first?.value.received == 123)
        #expect(counter.sample([:], names: names, uptime: 6, date: .now) == nil)
        #expect(read(7, "en1", 134) == nil)
    }

    @Test(arguments: [1, 60]) @MainActor
    func idlePartialAndDisabledAdaptersHaveIndependentCoverage(step: Int) async throws {
        let base = atMinute(.now).addingTimeInterval(-240)
        let model = HistoryModel(url: archiveURL())
        model.setAdapterSampling(true)
        let second = HistoryOwner(key: "interface:test2", name: "Second", path: nil)
        for i in 1...60 {
            var values: [HistoryOwner: HistoryAmount] = [adapter: .init()]
            if i == 30 { values[second] = .init(received: 123) }
            model.recordAdapters(.init(date: base.addingTimeInterval(Double(i)), seconds: 1,
                                       values: values, measuresApplications: false))
        }
        model.recordAdapters(.init(date: base.addingTimeInterval(120), seconds: 60,
                                   values: [:], measuresApplications: false))
        model.setAdapterSamplingEnabled(false)
        model.recordAdapters(.init(date: base.addingTimeInterval(180), seconds: 60,
                                   values: [adapter: .init(received: 999)], measuresApplications: false))
        let result = try await model.dashboard(interval(base, 180), selection: interval(base, 60), preferredResolution: step)
        #expect(result.chart.covered == 0 && result.chart.adapterCovered == 120)
        #expect(result.detail.adapterCovered == 60)
        let idle = try #require(result.detail.adapters.first { $0.owner == adapter })
        let partial = try #require(result.detail.adapters.first { $0.owner == second })
        #expect(idle.adapterCovered == 60 && idle.amount.isEmpty)
        #expect(partial.adapterCovered == 1 && partial.amount.received == 123)
        let disabled = try await model.dashboard(interval(base.addingTimeInterval(120), 60), preferredResolution: step)
        #expect(disabled.chart.adapterCovered == 0 && disabled.chart.adapters.isEmpty)
    }

    @Test func oldAdapterBytesAndLateWritesSurviveCachedReports() throws {
        let file = archiveURL()
        let base = atMinute(.now).addingTimeInterval(-1800)
        _ = try HistoryStore(url: file)
        var db: OpaquePointer?
        try #require(sqlite3_open_v2(file.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
        defer { sqlite3_close(db) }
        let legacy = """
            DROP TABLE history_status;
            DROP TABLE detail_adapter_clock;
            DROP TABLE archive_adapter_clock;
            INSERT INTO owner(id,key,name) VALUES(1,'interface:test','Test channel');
            INSERT INTO archive(t,owner,rx,tx) VALUES(\(Int(base.timeIntervalSince1970)),1,77,0);
            """
        try #require(sqlite3_exec(db, legacy, nil, nil, nil) == SQLITE_OK)
        let reader = try HistoryStore(url: file, readOnly: true)
        let range = interval(base, 3600)
        let old = try #require(reader.report(range, now: .now).adapters.first)
        #expect(old.amount.received == 77 && old.measuredAmount.isEmpty && old.adapterCovered == 0)
        let store = try HistoryStore(url: file)
        try store.write([.init(date: base.addingTimeInterval(1), seconds: 1,
                               values: [adapter: .init(received: 23)], measuresApplications: false)], now: .now)
        let updated = try #require(reader.report(range, now: .now).adapters.first)
        #expect(updated.amount.received == 100 && updated.measuredAmount.received == 23 && updated.adapterCovered == 1)
    }

    // Reports hide expired buckets even before deletion. Inspect the physical rows directly.
    private func scalar(_ file: URL, _ sql: String) throws -> Int64 {
        var db: OpaquePointer?
        defer { sqlite3_close(db) }
        try #require(sqlite3_open_v2(file.path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK)
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        try #require(sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK)
        try #require(sqlite3_step(statement) == SQLITE_ROW)
        return sqlite3_column_int64(statement, 0)
    }

    @Test @MainActor func maintenanceDoesNotCreateAnArchiveOnLaunch() {
        let file = archiveURL()
        let model = HistoryModel(url: file)
        model.setApplicationSamplingEnabled(false)
        model.setAdapterSamplingEnabled(false)
        model.openHistory(.overview)
        #expect(model.flush())
        #expect(!FileManager.default.fileExists(atPath: file.deletingLastPathComponent().path))
    }

    @Test @MainActor func restartPrunesBothResolutionsWithoutSamplingOrChangingSavedTime() throws {
        let file = archiveURL()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let saved = now.addingTimeInterval(-120)
        let minute = now.addingTimeInterval(-HistoryStore.archiveAge)
        let second = now.addingTimeInterval(-HistoryStore.detailAge - 300 - 2)
        let expired = HistoryOwner(key: "app:expired", name: app.name, path: nil)
        do {
            let store = try HistoryStore(url: file)
            var frames = [HistoryFrame]()
            for t in [minute.addingTimeInterval(-60), minute, second.addingTimeInterval(-1), second,
                      now.addingTimeInterval(-180)] {
                let owner = t < minute ? expired : app
                frames.append(.init(date: t.addingTimeInterval(1), seconds: 1, values: [owner: .init(received: 7)]))
                frames.append(.init(date: t, seconds: 0, values: [owner: .init(sent: 3)], untimedApplicationSample: true))
                frames.append(.init(date: t.addingTimeInterval(1), seconds: 1, values: [adapter: .init(received: 9)],
                                    measuresApplications: false))
            }
            try store.write(frames, now: saved)
        }
        #expect(try scalar(file, "SELECT COUNT(*) FROM owner") == 3)
        #expect(try scalar(file, "SELECT COUNT(*) FROM detail_untimed") == 3)
        let model = HistoryModel(url: file, now: { now })
        model.setApplicationSamplingEnabled(false)
        model.setAdapterSamplingEnabled(false)
        // A queue barrier only: there are no frames for flush() to write.
        #expect(model.flush())
        for (table, cutoff) in [("detail", second), ("archive", minute)] {
            for suffix in ["", "_clock", "_untimed", "_adapter_clock"] {
                let source = table + suffix
                #expect(try scalar(file, "SELECT MIN(t) FROM \(source)") == Int64(cutoff.timeIntervalSince1970))
                #expect(try scalar(file, "SELECT MAX(t) FROM \(source)") == Int64(now.timeIntervalSince1970) - 180)
            }
        }
        #expect(try scalar(file, "SELECT COUNT(*) FROM owner WHERE key='app:expired'") == 0)
        #expect(try scalar(file, "SELECT COUNT(*) FROM owner") == 2)
        #expect(try scalar(file, "SELECT saved FROM history_status") == Int64(saved.timeIntervalSince1970))
    }

    @Test @MainActor func periodicMaintenanceExpiresPausedTrafficAndReleasesModel() async throws {
        let file = archiveURL()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Mutex(start)
        weak var released: HistoryModel?
        do {
            let model = HistoryModel(url: file, maintenanceInterval: .milliseconds(50), now: { clock.withLock { $0 } })
            released = model
            model.record(.init(date: start, interval: 1, processes: []), deltas: [app: .init(received: 7)])
            model.setApplicationSamplingEnabled(false)
            model.setAdapterSamplingEnabled(false)
            try #require(model.flush())
            try #require(try scalar(file, "SELECT COUNT(*) FROM archive") == 1)
            clock.withLock { $0 = start.addingTimeInterval(HistoryStore.archiveAge + 60) }
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while try scalar(file, "SELECT COUNT(*) FROM archive") > 0, ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(25))
            }
            #expect(try scalar(file, "SELECT COUNT(*) FROM archive") == 0)
            #expect(try scalar(file, "SELECT COUNT(*) FROM owner") == 0)
            withExtendedLifetime(model) {}
        }
        #expect(released == nil)
    }

    @Test @MainActor func historyOpeningPrunesBeforeTheNextHourlyPass() throws {
        let file = archiveURL()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Mutex(start)
        let model = HistoryModel(url: file, now: { clock.withLock { $0 } })
        model.record(.init(date: start, interval: 1, processes: []), deltas: [app: .init(received: 11)])
        try #require(model.flush())
        clock.withLock { $0 = start.addingTimeInterval(HistoryStore.archiveAge + 60) }
        model.openHistory(.overview)
        #expect(model.flush())
        #expect(try scalar(file, "SELECT COUNT(*) FROM archive") == 0)
    }

    @Test(arguments: [false, true])
    func returningOwnerDoesNotUseReassignedID(afterExternalSweep external: Bool) throws {
        let file = archiveURL()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let later = start.addingTimeInterval(HistoryStore.archiveAge + 180)
        let store = try HistoryStore(url: file)
        let renamed = HistoryOwner(key: app.key, name: "Renamed", path: app.path)
        let other = HistoryOwner(key: "app:other", name: app.name, path: nil)
        func frame(_ owner: HistoryOwner, _ date: Date, _ bytes: Int64) -> HistoryFrame {
            .init(date: date, seconds: 1, values: [owner: .init(received: bytes)])
        }
        try store.write([frame(app, start, 1)], now: start)
        try store.write([frame(app, start, 2), frame(renamed, start, 3)], now: start)
        #expect(try scalar(file, "SELECT COUNT(*) FROM owner") == 1)
        let cleaner = external ? try HistoryStore(url: file) : store
        try cleaner.maintain(now: later, scheduled: true)
        #expect(try scalar(file, "SELECT COUNT(*) FROM owner") == 0)
        try cleaner.write([frame(other, later, 17)], now: later)
        try store.write([frame(renamed, later, 23), frame(app, later, 5)], now: later)
        let report = try store.report(interval(later.addingTimeInterval(-1), 1), now: later)
        #expect(report.apps.count == 2)
        #expect(report.apps.first { $0.id == other.key }?.amount.received == 17)
        let returned = try #require(report.apps.first { $0.id == app.key })
        #expect(returned.amount.received == 28 && returned.owner.name == app.name)
    }

    @Test func failedMaintenanceRollsBackAndCanRetryAtTheSameTime() throws {
        let file = archiveURL()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let later = start.addingTimeInterval(HistoryStore.archiveAge + 180)
        let store = try HistoryStore(url: file)
        try store.write([.init(date: start, seconds: 1, values: [app: .init(received: 19)])], now: start)
        var db: OpaquePointer?
        defer { sqlite3_close(db) }
        try #require(sqlite3_open_v2(file.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
        let reject = """
            CREATE TRIGGER reject_cleanup BEFORE DELETE ON owner BEGIN
                SELECT RAISE(ABORT,'synthetic retention failure');
            END;
            """
        try #require(sqlite3_exec(db, reject, nil, nil, nil) == SQLITE_OK)
        #expect(throws: HistoryArchiveError.self) { try store.maintain(now: later) }
        for table in ["detail", "archive", "owner"] {
            #expect(try scalar(file, "SELECT COUNT(*) FROM \(table)") == 1)
        }
        try #require(sqlite3_exec(db, "DROP TRIGGER reject_cleanup", nil, nil, nil) == SQLITE_OK)
        try store.maintain(now: later)
        #expect(try scalar(file, "SELECT COUNT(*) FROM archive") == 0)
        #expect(try scalar(file, "SELECT saved FROM history_status") == Int64(start.timeIntervalSince1970))
    }

    @Test @MainActor func failedTransactionRollsBackBothClocksAndRetriesWithoutNewFrames() async throws {
        let file = archiveURL()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let base = now.addingTimeInterval(-120)
        let clock = Mutex(base)
        let model = HistoryModel(url: file, now: { clock.withLock { $0 } })
        let old = base.addingTimeInterval(-HistoryStore.archiveAge + 1)
        model.record(.init(date: old, interval: 1, processes: []), deltas: [app: .init(received: 7)])
        try #require(model.flush())
        let range = interval(base, 60)
        _ = try await model.dashboard(range)
        var db: OpaquePointer?
        try #require(sqlite3_open_v2(file.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
        defer { sqlite3_close(db) }
        let reject = """
            CREATE TRIGGER reject_status BEFORE INSERT ON history_status BEGIN
              SELECT RAISE(ABORT,'synthetic write failure');
            END;
            """
        try #require(sqlite3_exec(db, reject, nil, nil, nil) == SQLITE_OK)
        clock.withLock { $0 = now }
        model.setAdapterSampling(true)
        let date = base.addingTimeInterval(1)
        model.record(.init(date: date, interval: 1, processes: []), deltas: [app: .init(received: 123)])
        model.recordAdapters(.init(date: date, seconds: 1, values: [adapter: .init()], measuresApplications: false))
        let failed = try await model.report(range)
        #expect(failed.covered == 0 && failed.adapterCovered == 0 && failed.rows.isEmpty)
        #expect(model.errorMessage != nil)
        // The dashboard queued maintenance after the failed write. A subsequent read
        // waits for that pass, while the rejected batch remains pending for retry.
        let afterCleanup = try await model.dashboard(range)
        #expect(afterCleanup.saved == base)
        #expect(model.hasPendingWrites && model.errorMessage != nil)
        #expect(try scalar(file, "SELECT COUNT(*) FROM archive") == 0)
        try #require(sqlite3_exec(db, "DROP TRIGGER reject_status", nil, nil, nil) == SQLITE_OK)
        let reader = try HistoryStore(url: file, readOnly: true)
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        var recovered = try reader.report(range, now: now)
        while recovered.rows.isEmpty && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(50))
            recovered = try reader.report(range, now: now)
        }
        #expect(recovered.covered == 1 && recovered.adapterCovered == 1)
        #expect(recovered.apps.first?.amount.received == 123)
    }

    @Test @MainActor func lockedWriterShowsSnapshotAndBoundsBothSourcesBeforeDispatch() async throws {
        let file = archiveURL()
        let model = HistoryModel(url: file)
        let base = atMinute(.now).addingTimeInterval(-360)
        let range = interval(base, 360)
        model.record(.init(date: base.addingTimeInterval(1), interval: 1, processes: []), deltas: [app: .init(received: 7)])
        let saved = try await model.dashboard(range)
        var db: OpaquePointer?
        try #require(sqlite3_open_v2(file.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
        defer { sqlite3_close(db) }
        try #require(sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK)
        model.setAdapterSampling(true)
        for i in 2...301 {
            let date = base.addingTimeInterval(Double(i))
            model.record(.init(date: date, interval: 1, processes: []), deltas: [app: .init(received: 100)])
            model.recordAdapters(.init(date: date, seconds: 1, values: [adapter: .init()], measuresApplications: false))
        }
        model.gap()
        let started = ContinuousClock.now
        let locked = try await model.dashboard(range)
        #expect(started.duration(to: .now) < .milliseconds(500))
        #expect(locked.saved != nil && locked.saved == saved.saved)
        #expect(locked.chart.apps.first?.amount.received == 7)
        #expect(model.errorMessage?.contains("300") == true)
        try #require(sqlite3_exec(db, "ROLLBACK", nil, nil, nil) == SQLITE_OK)
        model.flush()
        let recovered = try await model.report(range)
        #expect(recovered.apps.first?.amount.received == 15_007)
        #expect(recovered.covered == 151 && recovered.adapterCovered == 150)
        #expect(model.errorMessage?.contains("300") == true)
    }

    @Test @MainActor func gapReturnsWhileSQLiteIsLockedAndKeepsPendingSamples() async throws {
        let file = archiveURL()
        let store = try HistoryStore(url: file)
        var database: OpaquePointer?
        try #require(sqlite3_open_v2(file.path, &database, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
        defer { sqlite3_close(database) }
        try #require(sqlite3_exec(database, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK)
        let base = atMinute(.now).addingTimeInterval(-30)
        let model = HistoryModel(url: file)
        model.record(.init(date: base.addingTimeInterval(1), interval: 1, processes: []),
                     deltas: [app: .init(received: 42)])

        let started = ContinuousClock.now
        model.gap()
        let elapsed = started.duration(to: .now)
        #expect(elapsed < .seconds(2))
        try #require(sqlite3_exec(database, "ROLLBACK", nil, nil, nil) == SQLITE_OK)

        let result = try await model.report(interval(base, 3))
        #expect(result.apps.first?.amount.received == 42)
        withExtendedLifetime(store) {}
    }
}
