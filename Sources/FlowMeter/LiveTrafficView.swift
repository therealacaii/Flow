import SwiftUI

extension FlowPanelSnapshot {
    func trafficRows(mode: TrafficDisplayMode, search: String) -> [TrafficEntry] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        if mode == .speed && (status != .live || !ratesKnown) { return [] }
        return mode.ordered(rows.filter { row in
            (mode == .volume || row.receiveRate > 0 || row.sendRate > 0)
                && (query.isEmpty || row.name.localizedStandardContains(query)
                    || row.bundleURL?.path.localizedStandardContains(query) == true)
        })
    }
}

/// Keep second-by-second updates local to the visible live view. The window
/// and the menu bar share the same ledger, last minute and monitoring state.
struct LiveTrafficView: View {
    @ObservedObject var model: FlowPanelModel
    let compact: Bool
    let scrollsPage: Bool
    @Binding var mode: TrafficDisplayMode
    @Binding var search: String
    let onSettings: (() -> Void)?
    let onFocus: (HistoryFocus.Target) -> Void
    let onRule: (HistoryOwner) -> Void

    private var data: FlowPanelSnapshot { model.snapshot }
    private var paused: Bool { data.status == .paused }
    private var measured: Bool { data.status == .live && data.ratesKnown }

    var body: some View {
        let rows = data.trafficRows(mode: mode, search: search)
        VStack(alignment: .leading, spacing: 12) {
            TrafficSpeeds(data: data, isPaused: paused)
            if measured {
                TrafficPlot(points: data.history, isLive: true, height: compact ? 76 : 124) { date in
                    onFocus(.time(date))
                }
            } else {
                sourceStatus
            }
            Divider()
            ViewThatFits(in: .horizontal) {
                HStack { sectionTitle; Spacer(minLength: 4); tableControls }
                VStack(alignment: .leading, spacing: 8) { sectionTitle; tableControls }
            }
            if mode == .volume {
                Text(tr("С запуска Flow: \(HistoryFormat.timestamp(data.sessionStart, withDate: true))"))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if rows.isEmpty {
                if measured || mode == .volume {
                    ContentUnavailableView(emptyTitle, systemImage: search.isEmpty ? "waveform.path.ecg" : "magnifyingglass")
                        .frame(maxWidth: .infinity)
                }
            } else if scrollsPage {
                table(rows)
            } else {
                ScrollView { table(rows) }
                    .flowScrollGutter()
                    .frame(maxHeight: .infinity)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    @ViewBuilder private var sourceStatus: some View {
        switch data.status {
        case .paused:
            HStack {
                Label(tr("Мониторинг приложений выключен"), systemImage: "pause.circle")
                if let onSettings {
                    Button(tr("Настройки…"), action: onSettings).buttonStyle(.borderless)
                }
            }
        case .unavailable(let reason):
            Label(tr(verbatim: reason), systemImage: "exclamationmark.triangle")
                .fixedSize(horizontal: false, vertical: true)
        case .starting, .live:
            ProgressView(tr("Ожидание данных")).controlSize(.small)
        }
    }

    private var sectionTitle: some View {
        Text(mode == .speed ? tr("Активные приложения") : tr("Приложения"))
            .font(.headline).fixedSize().accessibilityAddTraits(.isHeader)
    }

    private var tableControls: some View {
        HStack(spacing: 8) {
            TextField(tr("Поиск приложений"), text: $search)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel(tr("Поиск приложений"))
                .frame(minWidth: 130, idealWidth: 160, maxWidth: 200)
            if !search.isEmpty {
                Button(tr("Очистить поиск"), systemImage: "xmark.circle.fill") { search = "" }
                    .labelStyle(.iconOnly).buttonStyle(.borderless).help(tr("Очистить поиск"))
            }
            Picker(tr("Приложения"), selection: $mode) {
                Text(tr("Скорость")).tag(TrafficDisplayMode.speed)
                Text(tr("Объём")).tag(TrafficDisplayMode.volume)
            }
            .labelsHidden().pickerStyle(.segmented).fixedSize()
            .flowHoverHelp(tr("Объём с начала сеанса или скорость в последнем замере."))
        }
    }

    private var emptyTitle: String {
        if !search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return tr("Приложения не найдены") }
        return mode == .speed ? tr("Сейчас нет активных передач") : tr("За сеанс пока нет трафика")
    }

    private func table(_ rows: [TrafficEntry]) -> some View {
        LazyVStack(spacing: 0) {
            HStack(spacing: 8) {
                Text(tr("Название"))
                Spacer(minLength: 0)
                Text(mode == .speed ? tr("Приём") : tr("Получено"))
                    .frame(width: TrafficListRow.columnWidth, alignment: .trailing)
                Text(mode == .speed ? tr("Отдача") : tr("Отправлено"))
                    .frame(width: TrafficListRow.columnWidth, alignment: .trailing)
                Color.clear.frame(width: 27, height: 1)
            }
            .font(.caption).foregroundStyle(.secondary).accessibilityHidden(true)
            .padding(.bottom, 6)
            Divider()
            ForEach(rows) { row in
                let owner = HistoryOwner(row)
                HStack(spacing: 8) {
                    Button { onFocus(.app(owner)) } label: {
                        TrafficListRow(row: row, mode: mode, ratesKnown: measured, isPaused: paused)
                            .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .flowHoverHelp(tr("История трафика «\(row.name)»"))
                    TrafficRuleButton(owner: owner, onRule: onRule)
                }
            }
        }
    }
}

struct TrafficRuleButton: View {
    let owner: HistoryOwner
    let onRule: (HistoryOwner) -> Void

    var body: some View {
        let title = owner.combinesApplicationCopies
            ? tr("Выбрать копию \(owner.name) для ограничения") : tr("Ограничения для ") + owner.name
        Button(title, systemImage: "slider.horizontal.3") { onRule(owner) }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .frame(width: 27)
            .accessibilityLabel(title)
            .help(title)
    }
}
