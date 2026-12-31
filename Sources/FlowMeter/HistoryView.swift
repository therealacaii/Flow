import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum HistoryPeriod: String, CaseIterable {
    case short = "15 мин", hour = "Час", day = "24 часа", yesterday = "Вчера"
    case today = "Сегодня", week = "7 дней", month = "30 дней"

    func range(endingAt now: Date, calendar: Calendar = .current) -> DateInterval {
        let duration: TimeInterval
        switch self {
        case .short: duration = 900
        case .hour: duration = 3600
        case .day: duration = 86400
        case .today: return DateInterval(start: calendar.startOfDay(for: now), end: now)
        case .yesterday:
            let today = calendar.startOfDay(for: now)
            let yesterday = calendar.startOfDay(for: today.addingTimeInterval(-1))
            return DateInterval(start: yesterday, end: today)
        case .week: duration = 604800
        case .month: duration = 2592000
        }
        return DateInterval(start: now.addingTimeInterval(-duration), end: now)
    }
}

enum TrafficPeriod: String, CaseIterable {
    case now = "Сейчас", today = "Сегодня", week = "7 дней", month = "30 дней", custom = "Свой период"

    var title: String { tr(verbatim: rawValue) }
    var preset: HistoryPeriod? {
        switch self {
        case .now, .custom: nil
        case .today: .today
        case .week: .week
        case .month: .month
        }
    }

    static func selected(live: Bool, preset: HistoryPeriod?, window: HistoryWindow,
                         adjusting: Bool) -> Self {
        if live { return .now }
        guard window.showsPreset(duringAdjustment: adjusting), let preset else { return .custom }
        return allCases.first { $0.preset == preset } ?? .custom
    }
}

private struct TrafficPeriodPicker: NSViewRepresentable {
    let period: TrafficPeriod
    let fixedRange: DateInterval?
    let onSelect: (TrafficPeriod) -> Void

    @MainActor final class Coordinator: NSObject {
        var onSelect: (TrafficPeriod) -> Void
        var selection = 0

        init(onSelect: @escaping (TrafficPeriod) -> Void) { self.onSelect = onSelect }

        @objc func selectPeriod(_ control: NSSegmentedControl) {
            let periods = TrafficPeriod.allCases
            guard periods.indices.contains(control.selectedSegment) else { return }
            let picked = periods[control.selectedSegment]
            // A dismissed date editor leaves the original interval selected.
            if picked == .custom { control.selectedSegment = selection }
            onSelect(picked)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(onSelect: onSelect) }

    func makeNSView(context: Context) -> NSSegmentedControl {
        NSSegmentedControl(labels: labels, trackingMode: .selectOne, target: context.coordinator,
                           action: #selector(Coordinator.selectPeriod(_:)))
    }

    func updateNSView(_ control: NSSegmentedControl, context: Context) {
        context.coordinator.onSelect = onSelect
        for (index, label) in labels.enumerated() { control.setLabel(label, forSegment: index) }
        context.coordinator.selection = TrafficPeriod.allCases.firstIndex(of: period) ?? 0
        control.selectedSegment = context.coordinator.selection
        control.identifier = NSUserInterfaceItemIdentifier("flow.traffic.period")
        control.setAccessibilityLabel(tr("Период"))
        control.setAccessibilityHelp(fixedRange.map { HistoryFormat.interval($0.start, $0.end) })
    }

    private var labels: [String] { TrafficPeriod.allCases.map(\.title) }
}

enum HistoryWindow: Equatable {
    case live
    case paused(DateInterval)
    case dates(DateInterval)
    case adjusted(DateInterval)

    var range: DateInterval? {
        switch self {
        case .live: nil
        case .paused(let range), .dates(let range), .adjusted(let range): range
        }
    }

    func showsPreset(duringAdjustment: Bool) -> Bool {
        guard !duringAdjustment else { return false }
        switch self {
        case .live, .paused: return true
        case .dates, .adjusted: return false
        }
    }
}

extension HistoryChartMetric {
    func total(in rows: [HistoryRow]) -> HistoryAmount {
        let amount: KeyPath<HistoryRow, HistoryAmount> = perSecond ? \.measuredAmount : \.amount
        return rows.reduce(into: HistoryAmount()) { $0.add($1[keyPath: amount]) }
    }
}

enum HistoryFormat {
    static func bytes(_ value: Int64) -> String { bytes(Double(value)) }

    static func bytes(_ value: Double, perSecond: Bool = false) -> String {
        let units = [tr("Б"), tr("КБ"), tr("МБ"), tr("ГБ"), tr("ТБ"), tr("ПБ"), tr("ЭБ")]
        var amount = max(0, value)
        var index = 0
        while amount >= 1_000 && index < units.count - 1 {
            amount /= 1_000
            index += 1
        }
        let digits = index == 0 && !perSecond ? 0 : (amount > 0 && amount < 1 ? 2 : 1)
        let formatted = amount.formatted(.number.locale(FlowLocalization.shared.language.locale).precision(.fractionLength(0...digits)))
        return formatted + " " + units[index] + (perSecond ? tr("/с") : "")
    }

    static func interval(_ start: Date, _ end: Date) -> String {
        let sameDate = Calendar.current.isDate(start, inSameDayAs: end)
        let sameYear = Calendar.current.component(.year, from: start) == Calendar.current.component(.year, from: end)
        func display(_ date: Date, withDate: Bool) -> String {
            timestamp(date, seconds: true, withDate: withDate, withYear: !sameYear)
        }
        return display(start, withDate: true) + " – " + display(end, withDate: !sameDate)
    }

    static func timestamp(_ date: Date, seconds: Bool = false, withDate: Bool = false, withYear: Bool = false) -> String {
        let format: Date.FormatString = seconds
            ? "\(hour: .twoDigits(clock: .twentyFourHour, hourCycle: .zeroBased)):\(minute: .twoDigits):\(second: .twoDigits)"
            : "\(hour: .twoDigits(clock: .twentyFourHour, hourCycle: .zeroBased)):\(minute: .twoDigits)"
        let clock = date.formatted(.verbatim(format, timeZone: .current, calendar: .current))
        guard withDate else { return clock }
        var dateFormat = Date.FormatStyle().month(.abbreviated).day().locale(FlowLocalization.shared.language.locale)
        if withYear { dateFormat = dateFormat.year() }
        return date.formatted(dateFormat) + ", " + clock
    }

    static func elapsed(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds))
        if total >= 86400 { return tr("\(total / 86400) д \(total % 86400 / 3600) ч") }
        if total >= 3600 { return tr("\(total / 3600) ч \(total % 3600 / 60) мин") }
        if total >= 60 { return tr("\(total / 60) мин \(total % 60) с") }
        return tr("\(total) с")
    }

    static func coverageDuration(_ seconds: Double) -> String {
        if seconds >= 60 { return elapsed(seconds.rounded()) }
        let count = max(0, seconds).formatted(.number.locale(FlowLocalization.shared.language.locale).precision(.fractionLength(0...1)))
        return tr("\(count) с")
    }

    static func coverage(_ covered: Double, of duration: Double, rows: [HistoryRow]) -> String {
        let includesUntimed = rows.contains {
            $0.amount.received != $0.measuredAmount.received || $0.amount.sent != $0.measuredAmount.sent
        }
        guard covered > 0 else {
            return includesUntimed ? tr("Байты учтены. Длительность измерения неизвестна.") : tr("Нет измерений")
        }
        let measured = tr("Измерено \(coverageDuration(min(covered, duration))) из \(coverageDuration(duration))")
        return includesUntimed ? tr("\(measured). Для части байтов длительность неизвестна.") : measured
    }
}

struct HistoryView: View {
    @ObservedObject var model: HistoryModel
    let traffic: FlowPanelModel
    let isSelected: Bool
    let isWindowVisible: Bool
    let onLiveVisibilityChange: (Bool) -> Void
    let onSettings: (() -> Void)?
    let onRule: (TrafficEntry) -> Void

    @State private var showingNow = true
    @State private var liveMode = TrafficDisplayMode.speed
    @State private var liveSearch = ""
    @State private var period = HistoryPeriod.today
    @State private var window = HistoryWindow.live
    @State private var metric = HistoryChartMetric.volume
    @State private var preferredResolution: Int?
    @State private var selection: DateInterval?
    @State private var chart: HistoryReport?
    @State private var detail: HistoryReport?
    @State private var comparePrevious = false
    @State private var previous: HistoryReport?
    @State private var zoomViewport: DateInterval?
    @State private var zoomRevision = 0
    @State private var isAdjustingViewport = false
    @State private var request = UUID()
    @State private var dataError: String?
    @State private var showsDates = false
    @State private var customStart = Date.now.addingTimeInterval(-3600)
    @State private var customEnd = Date.now
    @State private var focusedApp: HistoryOwner?
    @State private var search = ""
    @State private var sort = HistoryAppSort.total
    @State private var networkExpanded = false
    @State private var selectedAdapter: String?
    @State private var choosingRuleApp = false
    @State private var configuringMeasurement = false
    @State private var measurementChoice: HistoryOwner?
    @State private var showingMeasurement = false
    @State private var measurementSearch = ""

    private var displaysMeasurement: Bool { showingMeasurement || model.measurementStart != nil }
    private var isVisible: Bool { isSelected && isWindowVisible }
    private var shouldLoad: Bool { isVisible && !showingNow && !displaysMeasurement }
    private var publishesLive: Bool { isVisible && showingNow && !displaysMeasurement }
    private var selectedRangeOnChart: DateInterval? {
        guard let chart else { return nil }
        return HistoryChartCoordinates.visibleSelection(selection, in: chart.range)
    }

    private struct Reload: Equatable {
        let request: UUID
        let active: Bool
        let monitoring: Bool
    }

    var body: some View {
        GeometryReader { viewport in
            let compact = viewport.size.height < 520
            // The summary, table controls and expanded network disclosure must remain reachable.
            let scrollsPage = viewport.size.height < 690 || (!showingNow && comparePrevious)
            if scrollsPage {
                ScrollView {
                    page(compact: compact, scrollsPage: true)
                        .frame(minHeight: viewport.size.height, alignment: .topLeading)
                }
                .flowScrollGutter(existingInset: 22)
            } else {
                page(compact: compact, scrollsPage: false)
            }
        }
        .onChange(of: model.focus, initial: true) { consumeFocus() }
        .onChange(of: publishesLive, initial: true) { onLiveVisibilityChange(publishesLive) }
        .onDisappear { onLiveVisibilityChange(false) }
        .onChange(of: comparePrevious) { reload(clearChart: true) }
        .onChange(of: isVisible) {
            if isVisible { consumeFocus() }
        }
        .onChange(of: isSelected) {
            if !isSelected {
                configuringMeasurement = false
                showsDates = false
            }
        }
        .task(id: Reload(request: request, active: shouldLoad,
                         monitoring: model.monitorsApplicationTraffic || model.monitorsAdapterTraffic)) {
            if shouldLoad { await loadHistory(request: request) }
        }
        .fileImporter(isPresented: $choosingRuleApp, allowedContentTypes: [.applicationBundle]) { result in
            if case .success(let app) = result { onRule(ProcessAttribution.applicationEntry(for: app)) }
        }
    }

    @ViewBuilder private func page(compact: Bool, scrollsPage: Bool) -> some View {
        if displaysMeasurement {
            measurementPage(compact: scrollsPage)
        } else {
            VStack(alignment: .leading, spacing: 12) {
                WorkspacePageHeader(title: tr("Трафик")) {
                    if model.measurement != nil {
                        Button(tr("Итог замера")) { showingMeasurement = true }
                            .buttonStyle(.borderless)
                    }
                    Button(tr("Замерить действие"), systemImage: "stopwatch") {
                        measurementChoice = focusedApp
                        configuringMeasurement = true
                    }
                    .buttonStyle(.bordered)
                    .disabled(!model.monitorsApplicationTraffic)
                    .popover(isPresented: $configuringMeasurement) { measurementSetup }
                }
                periodControl
                if showingNow {
                    if publishesLive {
                        LiveTrafficView(model: traffic, compact: compact, scrollsPage: scrollsPage,
                                        mode: $liveMode, search: $liveSearch, onSettings: onSettings,
                                        onFocus: openFocus, onRule: editRule)
                    }
                    if let message = model.errorMessage {
                        Label(message, systemImage: "exclamationmark.triangle")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                } else {
                    archiveContent(compact: compact, scrollsPage: scrollsPage)
                }
            }
            .padding(22)
        }
    }

    @ViewBuilder private func archiveContent(compact: Bool, scrollsPage: Bool) -> some View {
        if !model.monitorsApplicationTraffic { applicationMonitoringNote }
        if let focusedApp { appHeader(focusedApp) }
        chartControls
        if let chart {
            HistoryChartView(report: chart, metric: metric, selection: selection,
                             resolvedSelection: selectedRangeOnChart == nil ? nil : detail?.range, compact: compact,
                             isVisible: isVisible, currentSummary: accessibilitySummary, onSelect: select,
                             onClear: clearSelection, zoomViewport: zoomViewport,
                             zoomRevision: zoomRevision, onZoom: zoom,
                             onViewportPreview: { isAdjustingViewport = $0 })
        } else if dataError == nil {
            ProgressView().frame(maxWidth: .infinity, minHeight: compact ? 95 : 136)
        }
        if let error = dataError ?? model.errorMessage {
            HStack {
                Label(tr(verbatim: error), systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.secondary)
                Spacer(minLength: 4)
                Button(tr("Повторить")) { request = UUID() }.fixedSize()
            }
        }
        if let detail {
            reportSummary(range: detail.range, covered: detail.covered, rows: detail.apps, metric: metric,
                          allowsClear: selection != nil, selectionOutsideChart: selection != nil && selectedRangeOnChart == nil)
            if comparePrevious {
                if let previous {
                    Text(tr("Предыдущий период"))
                        .font(.callout.weight(.medium)).accessibilityAddTraits(.isHeader)
                    reportSummary(range: previous.range, covered: previous.covered, rows: previous.apps, metric: metric)
                } else {
                    Label(tr("Предыдущий период выходит за пределы 30 дней хранения."), systemImage: "calendar")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            Divider()
            HistoryAppTable(rows: detail.apps, covered: detail.covered, focusedApp: focusedApp,
                            compact: scrollsPage, search: $search, sort: $sort,
                            onApp: focusApp, onRule: editRule)
            if focusedApp == nil { network(detail.adapters, covered: detail.adapterCovered, range: detail.range) }
        } else if selection != nil && dataError == nil {
            ProgressView(tr("Загрузка выбранного интервала…"))
                .controlSize(.small).frame(maxWidth: .infinity, minHeight: 48)
        } else {
            Spacer(minLength: 0)
        }
    }

    private func appHeader(_ owner: HistoryOwner) -> some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Label {
                    Text(owner.name)
                } icon: {
                    HistoryAppIcon(owner: owner)
                }
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                HistoryAppLocation(owner: owner)
            }
            .lineLimit(1).truncationMode(.middle)
            .help(owner.applicationLocation ?? owner.name)
            Spacer(minLength: 6)
            Button(tr("Все приложения"), systemImage: "chevron.backward") { focusApp(nil) }
                .buttonStyle(.borderless)
                .fixedSize()
        }
    }

    private var chartControls: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) { chartOptions; Spacer(minLength: 0); comparisonControl }
            VStack(alignment: .leading, spacing: 7) { chartOptions; comparisonControl }
        }
    }

    private var periodControl: some View {
        let current = TrafficPeriod.selected(live: showingNow, preset: period, window: window, adjusting: isAdjustingViewport)
        return TrafficPeriodPicker(period: current, fixedRange: window.range) { picked in
            if let preset = picked.preset {
                choose(preset)
            } else if picked == .now {
                openFocus(.overview)
            } else {
                openDates()
            }
        }
        .fixedSize()
        .popover(isPresented: $showsDates) { dateControls }
    }

    private var comparisonControl: some View {
        Toggle(tr("Сравнить"), isOn: $comparePrevious)
            .toggleStyle(.checkbox)
            .fixedSize()
            .flowHoverHelp(tr("Показать такой же по длительности интервал перед выбранным."))
    }

    private var metricControl: some View {
        Picker(tr("Показатель графика"), selection: $metric) {
            Text(tr("Объём")).tag(HistoryChartMetric.volume)
            Text(tr("Средняя скорость")).tag(HistoryChartMetric.rate)
        }
        .pickerStyle(.segmented).labelsHidden()
        .fixedSize()
    }

    private var chartOptions: some View {
        HStack(spacing: 8) {
            metricControl
            HStack(spacing: 3) {
                Button(tr("Раньше"), systemImage: "chevron.left") { moveHistory(-0.5) }
                    .flowHoverHelp(tr("Показать более раннее время"))
                Button(tr("Позже"), systemImage: "chevron.right") { moveHistory(0.5) }
                    .flowHoverHelp(tr("Показать более позднее время"))
                Button(tr("Отдалить график"), systemImage: "minus.magnifyingglass") { zoom(1.0 / 3.0, 0.5) }
                    .flowHoverHelp(tr("Отдалить график"))
                Button(tr("Приблизить график"), systemImage: "plus.magnifyingglass") { zoom(3, 0.5) }
                    .flowHoverHelp(tr("Приблизить график"))
                    .disabled(chart.map { (zoomViewport ?? $0.range).duration <= Double($0.resolution) } ?? true)
                Button(tr("К текущему времени"), systemImage: "clock.arrow.circlepath") { openWindow(.live) }
                    .flowHoverHelp(tr("К текущему времени"))
                    .disabled(window == .live)
            }
            .buttonStyle(.bordered)
            .labelStyle(.iconOnly)
            .disabled(detail == nil)
        }
    }

    private func zoom(_ scale: Double, _ anchor: Double) {
        guard let chart else { return }
        let viewport = zoomViewport ?? chart.range
        zoom(HistoryZoom.range(from: viewport, scale: scale, anchor: anchor,
                               within: HistoryZoom.limits(for: viewport), resolution: chart.resolution))
    }

    private func moveHistory(_ fraction: Double) {
        guard let chart else { return }
        let viewport = zoomViewport ?? chart.range
        let step = max(Double(chart.resolution), viewport.duration * abs(fraction))
        zoom(HistoryZoom.shifted(viewport, by: fraction < 0 ? -step : step,
                                 within: HistoryZoom.limits(for: viewport), resolution: chart.resolution))
    }

    private func zoom(_ range: DateInterval) {
        guard let chart, range != (zoomViewport ?? chart.range) else { return }
        window = .adjusted(range)
        zoomViewport = range
        preferredResolution = chart.resolution == 1 ? 1 : nil
        dataError = nil
        request = UUID()
    }

    private func reportSummary(range: DateInterval, covered: Double, rows: [HistoryRow],
                               metric: HistoryChartMetric = .volume, allowsClear: Bool = false,
                               selectionOutsideChart: Bool = false) -> some View {
        let totals = metric.total(in: rows)
        let coverage = HistoryFormat.coverage(covered, of: range.duration, rows: rows)
        return VStack(alignment: .leading, spacing: 7) {
            HStack {
                Text(HistoryFormat.interval(range.start, range.end))
                    .font(.callout.weight(.semibold)).monospacedDigit()
                    .textSelection(.enabled)
                Spacer(minLength: 4)
                if allowsClear {
                    Button(selectionOutsideChart ? tr("Снять выделение") : tr("Весь график"), action: clearSelection)
                        .buttonStyle(.borderless).fixedSize()
                }
            }
            if selectionOutsideChart {
                Text(tr("Выбранный интервал вне видимого графика.")).font(.caption).foregroundStyle(.secondary)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 16) { summaryValues(totals, covered: covered, coverage: coverage, metric: metric) }
                VStack(alignment: .leading, spacing: 5) {
                    summaryValues(totals, covered: covered, coverage: coverage, metric: metric)
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.055), in: .rect(cornerRadius: 8))
    }

    @ViewBuilder private func summaryValues(_ totals: HistoryAmount, covered: Double, coverage: String,
                                             metric: HistoryChartMetric) -> some View {
        if covered > 0 || (!metric.perSecond && (totals.received > 0 || totals.sent > 0)) {
            let received = metric.description(totals.received, covered: covered)
            let sent = metric.description(totals.sent, covered: covered)
            Label {
                Text(metric.perSecond ? tr("Приём \(received)") : tr("Получено \(received)")).monospacedDigit()
            } icon: {
                Image(systemName: "arrow.down").foregroundStyle(.teal)
            }
            .font(.callout.weight(.medium)).fixedSize()
            Label {
                Text(metric.perSecond ? tr("Отдача \(sent)") : tr("Отправлено \(sent)")).monospacedDigit()
            } icon: {
                Image(systemName: "arrow.up").foregroundStyle(.indigo)
            }
            .font(.callout.weight(.medium)).fixedSize()
        }
        Text(coverage).font(.caption).foregroundStyle(.secondary)
    }

    private var accessibilitySummary: String {
        guard let detail else { return selection == nil ? "" : tr("Загрузка выбранного интервала…") }
        let range = HistoryFormat.interval(detail.range.start, detail.range.end)
        let coverage = HistoryFormat.coverage(detail.covered, of: detail.range.duration, rows: detail.apps)
        let totals = metric.total(in: detail.apps)
        guard detail.covered > 0 || (!metric.perSecond && (totals.received > 0 || totals.sent > 0)) else {
            return "\(range). \(coverage)"
        }
        let received = metric.description(totals.received, covered: detail.covered)
        let sent = metric.description(totals.sent, covered: detail.covered)
        let figures = metric.perSecond ? tr("Приём \(received), отдача \(sent)") : tr("Получено \(received), отправлено \(sent)")
        return range + ". " + figures + ". " + coverage
    }

    private var dateControls: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(tr("Свой период")).font(.headline)
            HStack(spacing: 6) {
                ForEach([HistoryPeriod.short, .hour, .day, .yesterday], id: \.self) { preset in
                    Button(tr(verbatim: preset.rawValue)) { choose(preset) }
                }
            }
            Divider()
            LabeledContent(tr("С")) { HistoryDateField(date: $customStart, label: tr("Начало интервала")) }
            LabeledContent(tr("По")) { HistoryDateField(date: $customEnd, label: tr("Конец интервала")) }
            if customStart >= customEnd {
                Text(tr("Конец периода должен быть позже начала.")).font(.callout)
            }
            HStack {
                Spacer()
                Button(tr("Отмена")) { showsDates = false }.keyboardShortcut(.cancelAction)
                Button(tr("Показать")) {
                    guard customStart < customEnd else { return }
                    openWindow(.dates(DateInterval(start: customStart, end: customEnd)))
                    showsDates = false
                }
                .keyboardShortcut(.defaultAction)
                .disabled(customStart >= customEnd)
            }
        }
        .padding()
        .frame(width: 350)
    }

    private func choose(_ preset: HistoryPeriod) {
        showsDates = false
        period = preset
        openWindow(preset == .yesterday ? .paused(preset.range(endingAt: .now)) : .live)
    }

    private func openDates() {
        let now = Date.now
        let range = window.range ?? chart?.range ?? period.range(endingAt: now)
        customStart = max(now.addingTimeInterval(-HistoryStore.archiveAge), min(range.start, now.addingTimeInterval(-1)))
        customEnd = min(range.end, now)
        showsDates = true
    }

    private func consumeFocus() {
        guard isVisible, let focus = model.consumeFocus() else { return }
        openFocus(focus.target)
    }

    private func openFocus(_ target: HistoryFocus.Target) {
        showingMeasurement = false
        showsDates = false
        search = ""
        switch target {
        case .overview:
            showingNow = true
            focusedApp = nil
            window = .live
            selection = nil
            isAdjustingViewport = false
            preferredResolution = nil
            reload(clearChart: true)
        case .time(let date):
            focusedApp = nil
            let end = max(date, min(.now, date.addingTimeInterval(30)))
            let range = DateInterval(start: end.addingTimeInterval(-60), end: end)
            openWindow(.dates(range))
            selection = DateInterval(start: Date(timeIntervalSince1970: floor(date.timeIntervalSince1970)), duration: 1)
        case .app(let owner):
            focusedApp = owner
            choose(.today)
        }
    }

    private func openWindow(_ newWindow: HistoryWindow) {
        showingNow = false
        if newWindow == .live && period == .yesterday { period = .day }
        window = newWindow
        isAdjustingViewport = false
        preferredResolution = nil
        selection = nil
        reload(clearChart: true)
    }

    private func select(_ newSelection: DateInterval) {
        guard zoomViewport == nil, let chart,
              let intersection = newSelection.intersection(with: chart.range), intersection.duration > 0,
              selection != intersection else { return }
        pauseIfLive(chart)
        selection = intersection
        reload(clearChart: false)
    }

    private func clearSelection() {
        guard zoomViewport == nil, selection != nil else { return }
        selection = nil
        detail = comparePrevious ? nil : chart
        previous = nil
        dataError = nil
        request = UUID()
    }

    private func focusApp(_ owner: HistoryOwner?) {
        guard focusedApp != owner else { return }
        if let chart { pauseIfLive(chart) }
        focusedApp = owner
        reload(clearChart: true)
    }

    private func pauseIfLive(_ chart: HistoryReport) {
        if window == .live { window = .paused(chart.range) }
        preferredResolution = chart.resolution
    }

    private func reload(clearChart: Bool) {
        if clearChart { chart = nil }
        zoomViewport = nil
        detail = nil
        previous = nil
        dataError = nil
        request = UUID()
    }

    private func loadHistory(request current: UUID) async {
        let fixedRange = window.range
        let selected = selection
        let appID = focusedApp?.key
        let resolution = preferredResolution
        let preset = period
        while !Task.isCancelled, current == request, shouldLoad {
            let now = Date.now
            let range = fixedRange ?? preset.range(endingAt: now)
            do {
                let dashboard = try await model.dashboard(range, selection: selected, appID: appID,
                                                          preferredResolution: resolution, comparePrevious: comparePrevious)
                guard !Task.isCancelled, current == request, shouldLoad else { return }
                chart = dashboard.chart
                detail = dashboard.detail
                previous = dashboard.previous
                if zoomViewport != nil {
                    zoomViewport = nil
                    zoomRevision += 1
                }
                if fixedRange != nil { preferredResolution = dashboard.chart.resolution }
                dataError = nil
            } catch {
                guard !Task.isCancelled, current == request, shouldLoad else { return }
                dataError = error.localizedDescription
            }
            if fixedRange != nil || !(model.monitorsApplicationTraffic || model.monitorsAdapterTraffic) { return }
            do { try await Task.sleep(for: .seconds(range.duration <= HistoryStore.detailAge ? 5 : 30)) }
            catch { return }
        }
    }

    private func editRule(_ owner: HistoryOwner) {
        if owner.combinesApplicationCopies { choosingRuleApp = true }
        else { onRule(owner.trafficEntry) }
    }

    @ViewBuilder private func network(_ adapters: [HistoryRow], covered: Double, range: DateInterval) -> some View {
        HistoryNetworkSection(adapters: adapters, covered: covered, range: range, monitoring: model.monitorsAdapterTraffic,
                              expanded: $networkExpanded, selectedID: $selectedAdapter)
    }

    private var measurementChoices: [HistoryOwner] {
        let visible = showingNow ? traffic.snapshot.rows.map(HistoryOwner.init) : (chart?.apps.map(\.owner) ?? [])
        let choices = visible + [focusedApp].compactMap { $0 }
        var keys = Set<String>()
        return choices.filter { keys.insert($0.key).inserted }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    private var measurementSetup: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(tr("Цель замера")).font(.headline).accessibilityAddTraits(.isHeader)
            Text(tr("Выберите приложение, трафик которого хотите увидеть в итоге."))
                .font(.callout).foregroundStyle(.secondary)
            Picker(tr("Цель замера"), selection: $measurementChoice) {
                Text(tr("Все приложения")).tag(nil as HistoryOwner?)
                ForEach(measurementChoices, id: \.key) { app in
                    Text(app.applicationLocation.map { "\(app.name) · \($0)" } ?? app.name).tag(Optional(app))
                }
            }
            .labelsHidden()
            Text(tr("Если приложения пока нет в списке, выберите «Все приложения»."))
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button(tr("Отмена")) { configuringMeasurement = false }.keyboardShortcut(.cancelAction)
                Button(tr("Начать замер")) {
                    model.beginMeasurement(target: measurementChoice)
                    configuringMeasurement = false
                    measurementSearch = ""
                    showingMeasurement = true
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!model.monitorsApplicationTraffic)
            }
        }
        .padding(16)
        .frame(width: 340)
    }

    private func measurementPage(compact: Bool) -> some View {
        let owner = model.measurementTarget
        return VStack(alignment: .leading, spacing: 12) {
            WorkspacePageHeader(title: model.measurementStart == nil ? tr("Итог замера") : tr("Идёт замер")) {
                if model.measurementStart != nil {
                    Button(action: {
                        showingMeasurement = true
                        model.endMeasurement()
                    }) {
                        if model.measurementEnding != nil {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small).accessibilityHidden(true)
                                Text(tr("Получаем итог…"))
                            }
                        } else {
                            Label(tr("Завершить замер"), systemImage: "stop.circle")
                        }
                    }
                    .buttonStyle(.borderedProminent).disabled(model.measurementEnding != nil)
                } else {
                    Button(tr("К трафику"), systemImage: "chevron.backward") { showingMeasurement = false }
                }
            }
            if !model.monitorsApplicationTraffic { applicationMonitoringNote }
            Label {
                Text(owner?.name ?? tr("Все приложения"))
            } icon: {
                if let owner { HistoryAppIcon(owner: owner) }
                else { Image(systemName: "square.stack") }
            }
                .font(.headline).accessibilityAddTraits(.isHeader)
            if let owner { HistoryAppLocation(owner: owner) }
            if let start = model.measurementStart {
                if isVisible && model.measurementEnding == nil {
                    TimelineView(.periodic(from: start, by: 1)) { context in
                        measurementTime(from: start, to: context.date)
                    }
                } else {
                    measurementTime(from: start, to: model.measurementEnding ?? .now)
                }
                if model.measurementEnding == nil && model.monitorsApplicationTraffic {
                    Text(owner.map { tr("Переключитесь в «\($0.name)» и выполните нужное действие. Затем вернитесь и завершите замер.") }
                         ?? tr("Выполните нужное действие и вернитесь в Flow, чтобы завершить замер."))
                    .font(.callout)
                }
                measurementNote(for: owner)
                Spacer(minLength: 0)
            } else if let result = model.measurement {
                let selectedRows = result.rows.filter { !$0.owner.isAdapter && (owner == nil || $0.owner.key == owner?.key) }
                let range = DateInterval(start: result.start, end: result.end)
                Text(HistoryFormat.coverageDuration(range.duration)).font(.title3.monospacedDigit().weight(.semibold))
                reportSummary(range: range, covered: result.covered, rows: selectedRows)
                if result.omittedBoundarySamples {
                    Text(tr("В итог вошли только полные отсчёты внутри замера."))
                        .font(.caption).foregroundStyle(.secondary)
                }
                measurementNote(for: owner)
                Divider()
                if result.covered > 0 {
                    HistoryAppTable(rows: selectedRows, covered: result.covered, focusedApp: owner,
                                    compact: compact, search: $measurementSearch, sort: $sort,
                                    onApp: nil, onRule: editRule)
                } else {
                    ContentUnavailableView(tr("Нет полных отсчётов"), systemImage: "waveform.path.ecg",
                        description: Text(model.monitorsApplicationTraffic
                            ? tr("Чтобы измерить короткое действие, начните замер заранее и завершите его через пару секунд после действия.")
                            : tr("Включите мониторинг приложений в настройках Flow, чтобы собрать новые данные.")))
                        .frame(maxWidth: .infinity)
                }
                if owner == nil {
                    network(result.rows.filter { $0.owner.isAdapter }, covered: result.adapterCovered, range: range)
                }
            }
        }
        .padding(22)
    }

    private var applicationMonitoringNote: some View {
        Label(tr("Мониторинг приложений выключен"), systemImage: "pause.circle")
            .font(.callout)
            .foregroundStyle(.secondary)
    }

    private func measurementTime(from start: Date, to end: Date) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(HistoryFormat.elapsed(end.timeIntervalSince(start)))
                .font(.title.monospacedDigit().weight(.semibold))
            Text(HistoryFormat.interval(start, max(start, end)))
                .font(.callout).foregroundStyle(.secondary)
        }
    }

    private func measurementNote(for owner: HistoryOwner?) -> some View {
        Label(owner == nil ? tr("В итог входит и фоновый трафик других приложений.")
              : tr("В итог входит и фоновый трафик выбранного приложения."),
              systemImage: "info.circle")
            .font(.caption).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

private enum HistoryAppSort: CaseIterable {
    case total, received, sent

    var title: String {
        switch self {
        case .total: tr("Всего")
        case .received: tr("Получено")
        case .sent: tr("Отправлено")
        }
    }

    func amount(_ row: HistoryRow) -> Double {
        switch self {
        case .total: row.order
        case .received: Double(row.amount.received)
        case .sent: Double(row.amount.sent)
        }
    }
}

private struct HistoryAppTable: View {
    let rows: [HistoryRow]
    let covered: Double
    let focusedApp: HistoryOwner?
    let compact: Bool
    @Binding var search: String
    @Binding var sort: HistoryAppSort
    let onApp: ((HistoryOwner) -> Void)?
    let onRule: (HistoryOwner) -> Void
    @State private var rowsWidth: CGFloat?

    private let totalWidth: CGFloat = 74
    private let directionWidth: CGFloat = 81
    private let actionWidth: CGFloat = 27

    var body: some View {
        let trimmed = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let query = focusedApp == nil ? trimmed : ""
        let filtered = rows.filter { row in
            query.isEmpty || row.owner.name.localizedStandardContains(query) ||
                row.owner.applicationLocation?.localizedStandardContains(query) == true
        }
        let matches = filtered.sorted {
            let left = sort.amount($0)
            let right = sort.amount($1)
            if left != right { return left > right }
            let comparison = $0.owner.name.localizedStandardCompare($1.owner.name)
            return comparison == .orderedSame ? $0.id < $1.id : comparison == .orderedAscending
        }
        let total = rows.reduce(0.0) { $0 + $1.order }
        return VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 8) {
                Text(focusedApp == nil ? tr("Приложения") : tr("Приложение"))
                    .font(.headline).accessibilityAddTraits(.isHeader)
                if !query.isEmpty {
                    Text(tr("Показано \(matches.count) из \(rows.count)")).font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 4)
                if focusedApp == nil && !rows.isEmpty { appSearch; sortMenu }
            }
            if matches.isEmpty {
                let title = if !query.isEmpty && !rows.isEmpty { tr("Приложения не найдены") }
                    else if covered <= 0 { tr("Нет измерений") }
                    else { focusedApp == nil ? tr("Трафика не было") : tr("За этот период у приложения не было трафика") }
                ContentUnavailableView(title, systemImage: query.isEmpty ? "waveform.path.ecg" : "magnifyingglass")
                    .frame(maxWidth: .infinity, maxHeight: compact ? nil : .infinity)
            } else {
                columnHeaders.frame(width: !compact && matches.count > 1 ? rowsWidth : nil, alignment: .leading)
                Divider()
                if compact || matches.count == 1 {
                    appRows(matches, total: total)
                } else {
                    ScrollView {
                        appRows(matches, total: total)
                            .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { rowsWidth = $0 }
                    }
                    .flowScrollGutter()
                    .frame(maxHeight: .infinity)
                }
            }
        }
    }

    private var appSearch: some View {
        HStack(spacing: 5) {
            TextField(tr("Поиск приложений"), text: $search)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel(tr("Поиск приложений"))
            if !search.isEmpty {
                Button(tr("Очистить поиск"), systemImage: "xmark.circle.fill") { search = "" }
                    .labelStyle(.iconOnly).buttonStyle(.borderless)
                    .flowHoverHelp(tr("Очистить поиск"))
            }
        }
        .frame(minWidth: 112, idealWidth: 155, maxWidth: 190)
    }

    private var sortMenu: some View {
        Picker(tr("Сортировка"), selection: $sort) {
            ForEach(HistoryAppSort.allCases, id: \.self) { item in Text(item.title).tag(item) }
        }
        .labelsHidden()
        .accessibilityLabel(tr("Сортировка"))
        .fixedSize()
    }

    private var columnHeaders: some View {
        HStack(spacing: 8) {
            Text(tr("Название"))
            Spacer(minLength: 4)
            Text(tr("Всего")).fontWeight(sort == .total ? .semibold : .regular)
                .frame(width: totalWidth, alignment: .trailing)
            Text(tr("Получено")).fontWeight(sort == .received ? .semibold : .regular)
                .frame(width: directionWidth, alignment: .trailing)
            Text(tr("Отправлено")).fontWeight(sort == .sent ? .semibold : .regular)
                .frame(width: directionWidth, alignment: .trailing)
            Color.clear.frame(width: actionWidth, height: 1)
        }
        .font(.caption).foregroundStyle(.secondary)
        .accessibilityHidden(true)
    }

    private func appRows(_ matches: [HistoryRow], total: Double) -> some View {
        LazyVStack(spacing: 0) {
            ForEach(matches) { row in
                HStack(spacing: 8) {
                    if let onApp, focusedApp == nil {
                        Button { onApp(row.owner) } label: { appRow(row, total: total) }
                            .buttonStyle(.plain)
                            .help(row.owner.applicationLocation ?? tr("История трафика «\(row.owner.name)»"))
                    } else {
                        appRow(row, total: total)
                    }
                    TrafficRuleButton(owner: row.owner, onRule: onRule)
                }
                .frame(minHeight: 34)
                Divider()
            }
        }
    }

    private func appRow(_ row: HistoryRow, total: Double) -> some View {
        let amount = HistoryFormat.bytes(row.order)
        let received = HistoryFormat.bytes(row.amount.received)
        let sent = HistoryFormat.bytes(row.amount.sent)
        return HStack(spacing: 8) {
            HistoryAppIcon(owner: row.owner)
            VStack(alignment: .leading, spacing: 2) {
                Text(row.owner.name)
                HistoryAppLocation(owner: row.owner)
            }
            .lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 4)
            VStack(alignment: .trailing, spacing: 2) {
                Text(amount).fontWeight(.medium)
                if total > 0 {
                    Capsule().fill(.primary.opacity(0.12)).frame(width: 33, height: 2)
                        .overlay(alignment: .leading) {
                            Capsule().fill(.secondary).frame(width: 33 * min(1, row.order / total), height: 2)
                        }
                }
            }
            .frame(width: totalWidth, alignment: .trailing)
            Text(received).frame(width: directionWidth, alignment: .trailing)
            Text(sent).frame(width: directionWidth, alignment: .trailing)
        }
        .font(.callout.monospacedDigit())
        .contentShape(.rect)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel([row.owner.name, row.owner.applicationLocation,
                             row.owner.combinesApplicationCopies ? tr("Копия приложения не определена") : nil]
            .compactMap { $0 }.joined(separator: ", "))
        .accessibilityValue(tr("Получено \(received), отправлено \(sent), всего \(amount)"))
    }

}

private struct HistoryAppIcon: View {
    let owner: HistoryOwner
    private static let icons: NSCache<NSURL, NSImage> = {
        let cache = NSCache<NSURL, NSImage>()
        cache.countLimit = 128
        return cache
    }()

    var body: some View {
        Group {
            if let icon {
                Image(nsImage: icon).resizable().scaledToFit()
            } else {
                Image(systemName: owner.path != nil || owner.combinesApplicationCopies ? "app" : "terminal")
                    .foregroundStyle(.secondary)
            }
        }
        .frame(width: 18, height: 18)
        .accessibilityHidden(true)
    }

    private var icon: NSImage? {
        let url: URL?
        if let path = owner.applicationLocation {
            url = URL(fileURLWithPath: path)
        } else if owner.combinesApplicationCopies || owner.name.contains(".") {
            let identifier = owner.combinesApplicationCopies ? String(owner.key.dropFirst(4)) : owner.name
            url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: identifier)
        } else {
            url = nil
        }
        guard let url, url.pathExtension.lowercased() == "app" else { return nil }
        if let image = Self.icons.object(forKey: url as NSURL) { return image }
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let image = NSWorkspace.shared.icon(forFile: url.path)
        Self.icons.setObject(image, forKey: url as NSURL)
        return image
    }
}

private struct HistoryAppLocation: View {
    let owner: HistoryOwner

    var body: some View {
        if let label = owner.applicationLocation ?? (owner.combinesApplicationCopies ? tr("Копия приложения не определена") : nil) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
        }
    }
}

private struct HistoryNetworkSection: View {
    let adapters: [HistoryRow]
    let covered: Double
    let range: DateInterval
    let monitoring: Bool
    @Binding var expanded: Bool
    @Binding var selectedID: String?

    var body: some View {
        DisclosureGroup(isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 7) {
                if !adapters.isEmpty || covered > 0 {
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 16) { adapterValues }
                        VStack(alignment: .leading, spacing: 6) { adapterValues }
                    }
                } else {
                    Text(tr("Нет измерений")).font(.callout).foregroundStyle(.secondary)
                }
                ShareLink(item: exportText).controlSize(.small)
                Text(tr("Счётчики Wi‑Fi и Ethernet включают VPN и служебный трафик."))
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(.top, 7)
        } label: {
            Label(monitoring ? tr("Сеть Mac") : tr("Сеть Mac · мониторинг выключен"), systemImage: "network")
                .font(.callout.weight(.medium))
        }
        .disclosureGroupStyle(FlowDisclosureStyle(inset: 9))
        .background(.primary.opacity(0.045), in: .rect(cornerRadius: 8))
    }

    private var selected: HistoryRow? { adapters.first { $0.id == selectedID } }

    private var summary: String {
        guard !adapters.isEmpty || covered > 0 else { return tr("Нет измерений") }
        let rows = selected.map { [$0] } ?? adapters
        let amount = HistoryChartMetric.volume.total(in: rows)
        let bytes = tr("Получено \(HistoryFormat.bytes(amount.received)), отправлено \(HistoryFormat.bytes(amount.sent))")
        let coverage = HistoryFormat.coverage(selected?.adapterCovered ?? covered, of: range.duration, rows: rows)
        return "\(bytes) · \(coverage)"
    }

    private var exportText: String {
        let name = selected?.owner.name ?? adapters.first.flatMap { adapters.count == 1 ? $0.owner.name : nil }
            ?? tr("Все интерфейсы")
        let start = range.start.formatted(date: .abbreviated, time: .standard)
        let end = range.end.formatted(date: .abbreviated, time: .standard)
        return "\(name) · \(start) — \(end)\n\(summary)"
    }

    @ViewBuilder private var adapterValues: some View {
        if adapters.count > 1 {
            Picker(tr("Физический сетевой интерфейс"), selection: Binding(get: { selected?.id }, set: { selectedID = $0 })) {
                Text(tr("Все интерфейсы")).tag(nil as String?)
                ForEach(adapters) { item in Text(item.owner.name).tag(Optional(item.id)) }
            }
            .labelsHidden().fixedSize()
        } else if let single = adapters.first {
            Text(single.owner.name).font(.callout.weight(.medium))
        }
        Text(summary).font(.callout.monospacedDigit()).fixedSize(horizontal: false, vertical: true)
    }
}

private struct HistoryDateField: NSViewRepresentable {
    @Binding var date: Date
    let label: String

    @MainActor final class Coordinator: NSObject {
        var date: Binding<Date>
        init(_ value: Binding<Date>) { date = value }
        @objc func changed(_ sender: NSDatePicker) { date.wrappedValue = sender.dateValue }
    }

    func makeCoordinator() -> Coordinator { Coordinator($date) }
    func makeNSView(context: Context) -> NSDatePicker {
        let picker = NSDatePicker()
        picker.datePickerStyle = .textFieldAndStepper
        picker.datePickerElements = [.yearMonthDay, .hourMinuteSecond]
        picker.target = context.coordinator
        picker.action = #selector(Coordinator.changed(_:))
        return picker
    }

    func updateNSView(_ picker: NSDatePicker, context: Context) {
        picker.locale = context.environment.locale
        picker.setAccessibilityLabel(label)
        picker.minDate = .now.addingTimeInterval(-HistoryStore.archiveAge)
        picker.maxDate = .now
        if abs(picker.dateValue.timeIntervalSince(date)) > 0.001 { picker.dateValue = date }
    }
}
