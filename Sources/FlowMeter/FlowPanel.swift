import AppKit
import SwiftUI

enum FlowPanelStatus: Equatable {
    case starting
    case live
    case paused
    case unavailable(String)
}

struct FlowPanelPoint {
    let time: Date
    let receiveRate: Double
    let sendRate: Double
    var startsNewRun = false
}

struct FlowPanelSnapshot {
    var sessionStart = Date()
    var status: FlowPanelStatus = .starting
    var rows: [TrafficEntry] = []
    var history: [FlowPanelPoint] = []
    var ratesKnown = true
}

@MainActor
final class FlowPanelModel: ObservableObject {
    @Published var snapshot = FlowPanelSnapshot()
    @Published var showsApplications = true
    @Published var showsVPN = false
    private var compactHeights: [CompactPanelLayout: CGFloat] = [:]

    private var hasExpandedApplicationList: Bool {
        showsApplications && !(snapshot.status == .paused && snapshot.rows.isEmpty)
    }

    func preferredHeight(sections: [FlowPanelSection], hasServerList: Bool) -> CGFloat {
        if let layout = compactLayout(sections: sections, hasServerList: hasServerList),
           let height = compactHeights[layout] {
            return height
        }
        return sections.reduce(60) { height, section in
            height + estimatedHeight(for: section, hasServerList: hasServerList)
        }
    }

    private func estimatedHeight(for section: FlowPanelSection, hasServerList: Bool) -> CGFloat {
        switch section {
        case .overview: snapshot.status == .paused && snapshot.history.isEmpty ? 76 : 135
        case .applications: hasExpandedApplicationList ? 247 : 38
        case .vpn: 35 + (showsVPN ? (hasServerList ? 175 : 50) : 0)
        case .session: 33
        case .shortcuts: 50
        }
    }

    func compactLayout(sections: [FlowPanelSection], hasServerList: Bool) -> CompactPanelLayout? {
        guard !hasExpandedApplicationList || !sections.contains(.applications) else { return nil }
        let expandsVPN = showsVPN && sections.contains(.vpn)
        let showsPausedTraffic = snapshot.status == .paused &&
            sections.contains { $0 == .overview || $0 == .applications }
        return CompactPanelLayout(sections: sections, expandsVPN: expandsVPN,
                                  hasServerList: expandsVPN && hasServerList,
                                  showsPausedTraffic: showsPausedTraffic)
    }

    func updateCompactHeight(_ measurement: CompactPanelHeight) -> Bool {
        guard let height = measurement.height, compactHeights[measurement.layout] != height else { return false }
        compactHeights[measurement.layout] = height
        return true
    }
}

struct CompactPanelLayout: Hashable {
    let sections: [FlowPanelSection]
    let expandsVPN: Bool
    let hasServerList: Bool
    let showsPausedTraffic: Bool
}

struct CompactPanelHeight: Equatable, PreferenceKey {
    let layout: CompactPanelLayout
    var header: CGFloat?
    var content: CGFloat?

    var height: CGFloat? {
        guard let header, header > 0, let content, (header + content).isFinite,
              layout.sections.isEmpty ? content == 0 : content > 0 else { return nil }
        return ceil(header + content)
    }

    static var defaultValue: Self? { nil }

    static func reduce(value: inout Self?, nextValue: () -> Self?) {
        guard let next = nextValue() else { return }
        if value?.layout == next.layout {
            if let header = next.header { value?.header = header }
            if let content = next.content { value?.content = content }
        } else {
            value = next
        }
    }
}

enum TrafficDisplayMode: String, CaseIterable {
    case volume = "Объём"
    case speed = "Скорость"
    var title: String { tr(verbatim: rawValue) }

    func amount(for row: TrafficEntry) -> Double {
        switch self {
        case .volume: Double(row.received) + Double(row.sent)
        case .speed: row.receiveRate + row.sendRate
        }
    }

    func ordered(_ rows: [TrafficEntry]) -> [TrafficEntry] {
        rows.sorted {
            let lhs = amount(for: $0)
            let rhs = amount(for: $1)
            if lhs != rhs { return lhs > rhs }
            let order = $0.name.localizedStandardCompare($1.name)
            return order == .orderedSame ? $0.id < $1.id : order == .orderedAscending
        }
    }
}

private struct ByteDisplay {
    let number: String
    let unit: String

    init(_ bytes: Double, perSecond: Bool = false) {
        let units = [tr("Б"), tr("КБ"), tr("МБ"), tr("ГБ"), tr("ТБ"), tr("ПБ"), tr("ЭБ")]
        var value = bytes.isFinite ? max(0, bytes) : 0
        var index = 0
        while value >= 1_000 && index < units.count - 1 {
            value /= 1_000
            index += 1
        }
        let digits = index > 0 && value < 100 ? 1 : 0
        number = value.formatted(.number.locale(FlowLocalization.shared.language.locale)
            .precision(.fractionLength(0...digits)))
        unit = units[index] + (perSecond ? tr("/с") : "")
    }

    var text: String { "\(number) \(unit)" }
}

private enum Direction {
    case receive, send

    var title: String { self == .receive ? tr("Приём") : tr("Отдача") }
    var symbol: String { self == .receive ? "arrow.down" : "arrow.up" }
    func color(in scheme: ColorScheme) -> Color {
        if self == .send { return Color(nsColor: .systemIndigo) }
        return scheme == .dark ? Color(nsColor: .systemTeal) : Color(red: 0, green: 0.41, blue: 0.46)
    }
}

struct FlowPanel: View {
    static let width: CGFloat = 416

    @ObservedObject var model: FlowPanelModel
    @ObservedObject private var vpn: VPNModel
    @ObservedObject private var tunnel: TunnelEngine
    @ObservedObject private var proxy: VPNEngine
    @ObservedObject private var appearance: AppearanceSettings
    private let updates: FlowUpdates
    private let rules: RulesModel
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    let onSettings: () -> Void
    let onQuit: () -> Void
    let onRoutes: () -> Void
    let onVPN: () -> Void
    let onHistory: (HistoryFocus.Target) -> Void
    let onRules: () -> Void
    let onResize: () -> Void
    @State private var mode: TrafficDisplayMode = .volume
    @State private var applicationListWidth: CGFloat?
    @State private var vpnServerSearch = ""

    init(model: FlowPanelModel, vpn: VPNModel, appearance: AppearanceSettings, updates: FlowUpdates, rules: RulesModel,
         onSettings: @escaping () -> Void, onQuit: @escaping () -> Void, onRoutes: @escaping () -> Void,
         onHistory: @escaping (HistoryFocus.Target) -> Void,
         onVPN: @escaping () -> Void, onRules: @escaping () -> Void,
         onResize: @escaping () -> Void) {
        self.model = model
        self.vpn = vpn
        self.tunnel = vpn.tunnel
        self.proxy = vpn.engine
        self.appearance = appearance
        self.updates = updates
        self.rules = rules
        self.onSettings = onSettings
        self.onQuit = onQuit
        self.onRoutes = onRoutes
        self.onHistory = onHistory
        self.onRules = onRules
        self.onVPN = onVPN
        self.onResize = onResize
    }

    private var data: FlowPanelSnapshot { model.snapshot }
    private var isPaused: Bool { !appearance.monitorsApplicationTraffic || data.status == .paused }
    private var isLive: Bool { !isPaused && data.status == .live }
    private var ratesKnown: Bool { isLive && data.ratesKnown }
    private var visibleSections: [FlowPanelSection] { appearance.panelLayout.visibleSections }
    private var effectiveTransparency: PanelTransparency {
        reduceTransparency ? .opaque : appearance.transparency
    }

    private var orderedRows: [TrafficEntry] {
        mode.ordered(data.rows)
    }

    var body: some View {
        panelContents
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .background { panelBackground.accessibilityHidden(true).allowsHitTesting(false) }
            .overlay {
                RoundedRectangle(cornerRadius: PanelBackdrop.radius, style: .circular)
                    .strokeBorder(.primary.opacity(0.17), lineWidth: 0.7)
                    .accessibilityHidden(true).allowsHitTesting(false)
            }
            .environment(\.locale, appearance.language.locale)
            .onChange(of: vpn.selectedProfile != nil) { onResize() }
            .onChange(of: vpn.selectedProfile?.id) { vpnServerSearch = "" }
            .onChange(of: model.showsVPN) { _, isExpanded in
                if !isExpanded { vpnServerSearch = "" }
            }
            .onChange(of: visibleSections) { onResize() }
            .onChange(of: data.status == .paused) { onResize() }
    }

    private var panelContents: some View {
        let sections = visibleSections
        let layout = model.compactLayout(sections: sections, hasServerList: vpn.selectedProfile != nil)
        return VStack(spacing: 0) {
            header
                .fixedSize(horizontal: false, vertical: true)
                .layoutPriority(1)
                .background {
                    if let layout {
                        GeometryReader { geometry in
                            Color.clear.preference(key: CompactPanelHeight.self, value:
                                CompactPanelHeight(layout: layout, header: geometry.size.height,
                                                   content: sections.isEmpty ? 0 : nil))
                        }
                    }
                }
            if !sections.isEmpty {
                if let layout {
                    scrollingSections(sections, measuring: layout)
                } else {
                    ViewThatFits(in: .vertical) {
                        panelSections(sections, scrollsLists: true)
                        scrollingSections(sections, measuring: nil)
                    }
                }
            }
        }
        .onPreferenceChange(CompactPanelHeight.self) { measurement in
            guard let measurement, measurement.layout == layout else { return }
            if model.updateCompactHeight(measurement) { onResize() }
        }
    }

    private func scrollingSections(_ sections: [FlowPanelSection], measuring layout: CompactPanelLayout?) -> some View {
        ScrollView {
            panelSections(sections, scrollsLists: false)
                .background {
                    // Measure the content, independent of the height available on this display.
                    if let layout {
                        GeometryReader { geometry in
                            Color.clear.preference(key: CompactPanelHeight.self, value:
                                CompactPanelHeight(layout: layout, content: geometry.size.height))
                        }
                    }
                }
        }
        .scrollBounceBehavior(.basedOnSize)
        .flowScrollGutter(existingInset: 21)
    }

    private func panelSections(_ sections: [FlowPanelSection], scrollsLists: Bool) -> some View {
        let pauseNoticeSection = isPaused ? sections.first { $0 == .overview || $0 == .applications } : nil
        return VStack(spacing: 0) {
            ForEach(sections, id: \.self) { section in
                let index = sections.firstIndex(of: section) ?? sections.startIndex
                let previous = index > sections.startIndex ? sections[index - 1] : nil
                let next = index + 1 < sections.endIndex ? sections[index + 1] : nil
                let isFooterSection = section == .session || section == .shortcuts
                let followsFooterSection = previous == .session || previous == .shortcuts
                VStack(spacing: 0) {
                    if previous != nil && !(isFooterSection && followsFooterSection) { Divider() }
                    switch section {
                    case .overview:
                        overview(showsPauseNotice: pauseNoticeSection == section)
                    case .applications:
                        applicationsSection(scrolls: scrollsLists, showsPauseNotice: pauseNoticeSection == section)
                    case .vpn:
                        vpnSection(scrolls: scrollsLists)
                            .fixedSize(horizontal: false, vertical: true)
                    case .session, .shortcuts:
                        Group {
                            if section == .session { sessionSection } else { shortcutsSection }
                        }
                        .padding(.top, 8)
                        .padding(.bottom, next == .session || next == .shortcuts ? 0 : 8)
                    }
                }
            }
        }
    }

    @ViewBuilder private var panelBackground: some View {
        let shape = RoundedRectangle(cornerRadius: PanelBackdrop.radius)
        let background = Color(nsColor: .windowBackgroundColor)
        if effectiveTransparency == .opaque {
            shape.fill(background)
        } else {
            PanelBackdrop()
                .overlay {
                    if effectiveTransparency == .reduced { shape.fill(background.opacity(0.65)) }
                }
        }
    }

    @ViewBuilder private func overview(showsPauseNotice: Bool) -> some View {
        TrafficSpeeds(data: data, isPaused: isPaused)
            .padding(.horizontal, 22)
        if showsPauseNotice {
            pauseNotice.padding(.top, 8)
                .padding(.bottom, data.history.isEmpty ? 8 : 0)
        }
        if !isPaused || !data.history.isEmpty {
            TrafficPlot(points: data.history, isLive: isLive) { onHistory(.time($0)) }
                .padding(.horizontal, 22)
                .padding(.top, 13)
                .padding(.bottom, 6)
        }
    }

    private var pauseNotice: some View {
        Label(tr("Мониторинг приложений выключен"), systemImage: "pause.circle")
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 22)
    }

    @ViewBuilder private func tableHeader(width: CGFloat?) -> some View {
        if !isPaused, case let .unavailable(message) = data.status {
            Label(tr(verbatim: message), systemImage: "exclamationmark.triangle")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 22)
                .padding(.bottom, 8)
        }
        if !data.rows.isEmpty {
            columnHeadings.frame(width: width).frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder private func applicationsSection(scrolls: Bool, showsPauseNotice: Bool) -> some View {
        listHeading
        if showsPauseNotice {
            pauseNotice.padding(.bottom, 8)
        }
        if model.showsApplications {
            tableHeader(width: scrolls ? applicationListWidth : nil)
            if scrolls && !data.rows.isEmpty {
                ScrollView {
                    listContent
                        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { applicationListWidth = $0 }
                }
                .flowScrollGutter(existingInset: 22)
                .frame(minHeight: 2 * TrafficListRow.height, idealHeight: 2 * TrafficListRow.height, maxHeight: .infinity)
            } else if !isPaused || !data.rows.isEmpty {
                listContent
            }
        }
    }

    @ViewBuilder private var listContent: some View {
        if data.rows.isEmpty {
            emptyList.padding(.vertical, 16)
        } else {
            LazyVStack(spacing: 0) {
                ForEach(orderedRows) { row in
                    Button { onHistory(.app(HistoryOwner(row))) } label: {
                        TrafficListRow(row: row, mode: mode, ratesKnown: ratesKnown, isPaused: isPaused)
                            .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .flowHoverHelp(tr("История трафика «\(row.name)»"))
                }
            }
            .padding(.horizontal, 22)
        }
    }

    private var header: some View {
        HStack(spacing: 9) {
            Image(systemName: "waveform.path.ecg")
                .font(.system(size: 15, weight: .semibold))
                .accessibilityHidden(true)
            Text("Flow")
                .font(.system(size: 19, weight: .semibold, design: .rounded))
                .accessibilityAddTraits(.isHeader)
            Spacer()
            if let update = updates.update {
                Link(destination: update.downloadURL) {
                    Label(tr("Обновление"), systemImage: "arrow.down.circle")
                        .fixedSize()
                        .frame(minHeight: 22)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .accessibilityLabel(tr("Доступен Flow \(update.version). Скачать DMG с GitHub."))
                .flowHoverHelp(tr("Доступен Flow \(update.version). Скачать DMG с GitHub."))
            }
            if !visibleSections.contains(.shortcuts) {
                Button { onHistory(.overview) } label: {
                    Image(systemName: "macwindow").frame(width: 20, height: 22)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.circle)
                .accessibilityLabel(tr("Открыть главное окно"))
                .flowHoverHelp(tr("Открыть главное окно"))
            }
            Button(action: onSettings) {
                Image(systemName: "gearshape").frame(width: 20, height: 22)
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.circle)
            .accessibilityLabel(tr("Настройки"))
            .flowHoverHelp(tr("Язык, оформление панели и справка Flow."))
            Menu {
                QuitMenuItem(vpnTitle: vpn.quitConfirmationTitle, rules: rules, action: onQuit)
            } label: {
                Label(tr("Ещё"), systemImage: "ellipsis.circle")
                    .labelStyle(.iconOnly)
            }
            .menuIndicator(.hidden)
            .fixedSize()
            .flowHoverHelp(tr("Ещё"))
        }
        .padding(.horizontal, 21)
        .padding(.top, 15)
        .padding(.bottom, 17)
    }

}

private struct QuitMenuItem: View {
    let vpnTitle: String?
    @ObservedObject var rules: RulesModel
    let action: () -> Void

    var body: some View {
        let prompt = FlowQuitPrompt(vpnTitle: vpnTitle, limits: rules.quitStopStatus)
        Button(prompt?.title ?? tr("Завершить Flow"), action: action)
    }
}

struct TrafficSpeeds: View {
    let data: FlowPanelSnapshot
    let isPaused: Bool
    @Environment(\.colorScheme) private var scheme
    private var ratesKnown: Bool { !isPaused && data.status == .live && data.ratesKnown }

    var body: some View {
        HStack(spacing: 16) {
            speed(.receive, value: data.rows.reduce(0) { $0 + $1.receiveRate })
            speed(.send, value: data.rows.reduce(0) { $0 + $1.sendRate })
        }
    }

    private func speed(_ direction: Direction, value: Double) -> some View {
        let display = ByteDisplay(value, perSecond: true)
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 4) {
                Image(systemName: direction.symbol)
                    .fontWeight(.bold).foregroundStyle(direction.color(in: scheme))
                Text(direction.title).foregroundStyle(.secondary)
                Path { path in
                    path.move(to: CGPoint(x: 0, y: 1))
                    path.addLine(to: CGPoint(x: 17, y: 1))
                }
                .stroke(direction.color(in: scheme), style: StrokeStyle(
                    lineWidth: 1.8, lineCap: .round, dash: direction == .send ? [3, 3] : []
                ))
                .frame(width: 17, height: 2)
            }
            .font(.callout.weight(.medium))
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text(ratesKnown ? display.number : "—")
                    .font(.system(size: 27, weight: .medium, design: .rounded))
                    .monospacedDigit()
                if ratesKnown {
                    Text(display.unit).font(.callout.weight(.medium))
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(direction.title)
        .accessibilityValue(ratesKnown ? display.text : unknownRateDescription)
        .flowHoverHelp(tr("Суммарная скорость приложений в последнем замере."))
    }

    private var unknownRateDescription: String {
        if isPaused { return tr("Мониторинг приложений выключен") }
        return data.status == .starting ? tr("Ожидание данных") : tr("Данные недоступны")
    }
}

extension FlowPanel {
    private var listHeading: some View {
        HStack {
            disclosure(tr("Приложения"), expanded: model.showsApplications) {
                model.showsApplications.toggle()
                onResize()
            } label: {
                Text(tr("Приложения"))
            }
            if model.showsApplications {
                GlassModePicker(selection: $mode, usesGlass: effectiveTransparency == .system,
                                animatesSelection: appearance.animatesPanel)
                    .flowHoverHelp(tr("Объём с начала сеанса или скорость в последнем замере."))
            }
        }
        .padding(.horizontal, 21)
        .padding(.top, model.showsApplications ? 14 : 8)
        .padding(.bottom, model.showsApplications ? 10 : 7)
    }

    private var columnHeadings: some View {
        HStack(spacing: 8) {
            Text(tr("Название"))
            Spacer(minLength: 0)
            Text(mode == .volume ? tr("Получено") : tr("Приём"))
                .frame(width: TrafficListRow.columnWidth, alignment: .trailing)
            Text(mode == .volume ? tr("Отправлено") : tr("Отдача"))
                .frame(width: TrafficListRow.columnWidth, alignment: .trailing)
        }
        .font(.caption)
        .foregroundStyle(.primary)
        .padding(.horizontal, 22)
        .padding(.bottom, 4)
    }

    private var emptyList: some View {
        VStack(spacing: 7) {
            if data.status == .starting {
                ProgressView().controlSize(.small)
                Text(tr("Первый замер…"))
            } else {
                Image(systemName: isLive ? "arrow.up.arrow.down" : "waveform.slash")
                    .font(.title2)
                Text(isLive ? tr("За сеанс пока нет трафика") : tr("Данные пока недоступны"))
            }
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func vpnSection(scrolls: Bool) -> some View {
        let controls = VPNTunnelControls(model: vpn, tunnel: tunnel, compact: true, onEditRouting: {
            vpn.requestedRoutingEditor = true
            onVPN()
        })
        let proxyStatus = tunnel.state == .off ? proxyStatusTitle : nil
        let statusTitle = proxyStatus ?? controls.statusTitle
        return VStack(spacing: 8) {
            HStack(spacing: 8) {
                disclosure("VPN", expanded: model.showsVPN, status: statusTitle) {
                    model.showsVPN.toggle()
                    onResize()
                } label: {
                    Text(statusTitle).lineLimit(2)
                }
                if tunnel.state == .off && vpn.proxyAction != nil {
                    Button(tr("Отменить запуск"), action: vpn.cancelTesting)
                } else if tunnel.state == .off && proxy.state == .starting && vpn.activeNode != nil {
                    Button(tr("Отменить запуск"), action: vpn.disconnect)
                } else if tunnel.state != .off || !vpn.selectedUsesLocalProxy && vpn.selectedNode != nil {
                    controls
                }
                if vpn.selectedProfile?.canRefresh == true {
                    Button {
                        Task {
                            await vpn.refreshSubscription()
                            if vpn.pending != nil { onVPN() }
                        }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(!vpn.canRefreshSubscription)
                    .accessibilityLabel(tr("Обновить подписку"))
                    .flowHoverHelp(tr("Загрузить актуальный список серверов"))
                }
            }
            if let activeServerDescription {
                Text(activeServerDescription)
                    .font(.callout)
                    .lineLimit(2).truncationMode(.middle)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .flowHoverHelp(activeServerDescription)
            }
            controls.savedRoutingNotice
            if let scope = controls.activeScope ?? plannedScope {
                Text(scope)
                    .font(.callout.weight(.medium))
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if let probe = controls.upstreamProbeStatus {
                Text(probe)
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .flowHoverHelp(tr("Проверяется контрольный HTTPS-адрес через основной выход VPN. Другие сайты и правила проверяются отдельно."))
            }
            if let guardDetail = controls.strictGuardDetail {
                Text(guardDetail)
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                controls.strictDisconnectButton
            }
            if let problem = panelProblem(controls) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(problem)
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .flowHoverHelp(problem)
                    Button(tr("Подробнее…")) {
                        vpn.requestedProblemDetails = true
                        onVPN()
                    }
                    .fixedSize()
                    .flowHoverHelp(tr("Открыть полное сообщение в разделе VPN"))
                }
            } else if vpn.savedRoutingFailure == nil, let status = vpnStatusDetail {
                Text(status).font(.caption).foregroundStyle(.secondary)
                    .lineLimit(2).frame(maxWidth: .infinity, alignment: .leading)
                    .flowHoverHelp(status)
            }
            if model.showsVPN {
                FlowPanelVPN(model: vpn, scrolls: scrolls, search: $vpnServerSearch, onVPN: onVPN)
            }
        }
        .controlSize(.small)
        .padding(.horizontal, 22)
        .padding(.vertical, model.showsVPN ? 8 : 5)
    }

    private func panelProblem(_ controls: VPNTunnelControls) -> String? {
        if !vpn.isSavedRoutingProblemPresentedSeparately, let problem = vpn.problem { return tr(verbatim: problem) }
        if let failure = controls.failureMessage, vpn.savedRoutingFailure?.message != failure { return failure }
        if proxy.state == .failed {
            return vpnDisplayName(tr(verbatim: proxy.message), fallback: tr("Проверьте выбранный сервер и доступность локального порта."))
        }
        return nil
    }

    private var vpnStatusDetail: String? {
        if tunnel.state == .authorizing { return tr(verbatim: tunnel.message) }
        if tunnel.state == .stopping { return nil }
        if tunnel.policyCommitUnconfirmed { return tr(verbatim: tunnel.message) }
        if tunnel.protectionActive && !vpn.switchingTunnelServer && !vpn.applyingTunnelConfiguration &&
            !vpn.canApplySavedProtectedServer && vpn.tunnelHasPendingConfiguration {
            return vpn.protectedConfigurationStatus
        }
        return vpn.subscriptionStatus
    }

    private var plannedScope: String? {
        guard tunnel.state == .off || tunnel.state == .failed else { return nil }
        if vpn.selectedUsesLocalProxy || (proxy.state == .connected && vpn.selectedNode == nil) {
            return tr("Прокси · только приложения, настроенные на этот порт")
        }
        guard vpn.loaded, vpn.selectedNode != nil else { return nil }
        return tr("При подключении · \(vpn.tunnelSettings.trafficTitle)")
    }

    private var activeServerDescription: String? {
        if let name = vpn.activeTunnelServerName {
            return tr("Основной сервер · \(name)")
        }
        if proxy.state == .connected, vpn.selectedUsesLocalProxy || vpn.selectedNode == nil,
           let name = vpn.activeProxyName {
            return tr("Сервер прокси · \(name)")
        }
        if let node = vpn.selectedNode, tunnel.state == .off || tunnel.state == .failed {
            let name = vpn.selectsServerAutomatically ? tr("Автовыбор") : vpn.serverLabel(for: node)
            return tr("Выбрано · \(name)")
        }
        return nil
    }

    private func disclosure<Title: View>(_ title: String, expanded: Bool, status: String? = nil,
                                          action: @escaping () -> Void, @ViewBuilder label: () -> Title) -> some View {
        let state = expanded ? tr("Развёрнуто") : tr("Свёрнуто")
        return Button(action: action) {
            HStack(spacing: 7) {
                Image(systemName: expanded ? "chevron.down" : "chevron.right")
                    .font(.caption.weight(.semibold))
                    .frame(width: 12)
                    .accessibilityHidden(true)
                label().font(.callout.weight(.semibold))
            }
            .frame(maxWidth: .infinity, minHeight: 24, alignment: .leading)
            .contentShape(.rect)
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(title)
        .accessibilityValue([status, state].compactMap { $0 }.joined(separator: ", "))
    }

    private var sessionSection: some View {
        let bytes = data.rows.reduce(0.0) { $0 + Double($1.received) + Double($1.sent) }
        let today = Calendar.current.isDateInToday(data.sessionStart)
        let style = Date.FormatStyle(date: today ? .omitted : .numeric, time: .shortened)
            .locale(appearance.language.locale)
        let start = data.sessionStart.formatted(style)
        return HStack(spacing: 8) {
            Text(tr("Приложения за сеанс · \(ByteDisplay(bytes).text)"))
                .font(.callout.weight(.medium)).monospacedDigit()
            Spacer(minLength: 0)
            Text(tr("С \(start)")).font(.caption).foregroundStyle(.secondary)
                .accessibilityLabel(tr("Начало сеанса в \(start)"))
        }
        .padding(.horizontal, 22)
    }

    private var shortcutsSection: some View {
        HStack(spacing: 0) {
            ForEach(WorkspacePage.allCases, id: \.self) { page in
                Button {
                    switch page {
                    case .history: onHistory(.overview)
                    case .routes: onRoutes()
                    case .rules: onRules()
                    case .vpn: onVPN()
                    }
                } label: {
                    VStack(spacing: 3) {
                        Image(systemName: page.symbol)
                            .font(.system(size: 17, weight: .medium))
                        Text(page.title)
                            .font(.caption2.weight(.medium))
                            .lineLimit(1)
                            .minimumScaleFactor(0.9)
                    }
                    .padding(.horizontal, 2)
                    .frame(maxWidth: .infinity, minHeight: 38)
                    .contentShape(.rect)
                }
                .accessibilityLabel(tr("Открыть раздел \(page.title)"))
                .flowHoverHelp(page.panelHelp)
            }
        }
        .buttonStyle(.borderless)
        .controlSize(.small)
        .padding(.horizontal, 22)
    }

    private var proxyStatusTitle: String? {
        if vpn.proxyAction != nil { return tr("Подготовка прокси…") }
        return switch proxy.state {
        case .off: nil
        case .starting: vpn.activeNode == nil ? tr("Прокси отключается") : tr("Прокси запускается")
        case .connected: [tr("VPN выключен"), tr("Локальный порт готов")].joined(separator: " · ")
        case .failed: tr("Ошибка прокси")
        }
    }

}

private struct PanelBackdrop: NSViewRepresentable {
    static let radius: CGFloat = 22

    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .popover
        view.blendingMode = .behindWindow
        view.state = .active
        // A resizable AppKit mask also clips the actual window-server backdrop blur.
        let side = 2 * Self.radius + 2
        let mask = NSImage(size: NSSize(width: side, height: side), flipped: false) { rect in
            NSColor.white.setFill()
            NSBezierPath(roundedRect: rect, xRadius: Self.radius, yRadius: Self.radius).fill()
            return true
        }
        mask.capInsets = NSEdgeInsets(top: Self.radius, left: Self.radius,
                                     bottom: Self.radius, right: Self.radius)
        mask.resizingMode = .stretch
        view.maskImage = mask
        return view
    }

    func updateNSView(_ view: NSVisualEffectView, context: Context) {}
}

private struct GlassModePicker: View {
    @Binding var selection: TrafficDisplayMode
    let usesGlass: Bool
    let animatesSelection: Bool
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @FocusState private var focused: TrafficDisplayMode?
    @Namespace private var animation

    var body: some View {
        Group {
            if #available(macOS 26.0, *), usesGlass {
                segments.glassEffect(.regular, in: .capsule)
            } else {
                segments.background(.primary.opacity(0.07), in: .capsule)
            }
        }
        .animation(reduceMotion || !animatesSelection ? nil : .snappy(duration: 0.18), value: selection)
        .accessibilityRepresentation {
            Picker(tr("Данные по приложениям"), selection: $selection) {
                ForEach(TrafficDisplayMode.allCases, id: \.self) { item in
                    Text(item.title).tag(item)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
        }
    }

    private var segments: some View {
        HStack(spacing: 0) {
            ForEach(TrafficDisplayMode.allCases, id: \.self) { item in
                Button {
                    selection = item
                } label: {
                    Text(item.title)
                        .font(.callout.weight(selection == item ? .semibold : .regular))
                        .foregroundStyle(selection == item ? .primary : .secondary)
                        .frame(width: 69, height: 24)
                        .background {
                            if selection == item {
                                Capsule()
                                    .fill(.white.opacity(colorScheme == .dark ? 0.19 : 0.7))
                                    .overlay {
                                        Capsule().strokeBorder(.primary.opacity(contrast == .increased ? 0.65 : 0.14))
                                    }
                                    .shadow(color: .black.opacity(0.13), radius: 1.5, y: 1)
                                    .matchedGeometryEffect(id: "selection", in: animation)
                            }
                        }
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .focused($focused, equals: item)
                .onKeyPress(keys: [.leftArrow, .rightArrow]) { key in
                    selection = key.key == .leftArrow ? .volume : .speed
                    focused = selection
                    return .handled
                }
            }
        }
        .padding(3)
    }
}

struct TrafficListRow: View {
    static let columnWidth: CGFloat = 77
    static let height: CGFloat = 34
    let row: TrafficEntry
    let mode: TrafficDisplayMode
    let ratesKnown: Bool
    let isPaused: Bool
    @State private var hovering = false

    private static let icons: NSCache<NSURL, NSImage> = {
        let cache = NSCache<NSURL, NSImage>()
        cache.countLimit = 256
        return cache
    }()

    private var icon: NSImage? {
        guard let url = row.bundleURL else { return nil }
        if let icon = Self.icons.object(forKey: url as NSURL) { return icon }
        let icon = NSWorkspace.shared.icon(forFile: url.path)
        Self.icons.setObject(icon, forKey: url as NSURL)
        return icon
    }

    private func amount(_ direction: Direction) -> String {
        switch mode {
        case .volume:
            ByteDisplay(Double(direction == .receive ? row.received : row.sent)).text
        case .speed:
            ratesKnown ? ByteDisplay(direction == .receive ? row.receiveRate : row.sendRate, perSecond: true).text : "—"
        }
    }

    private func accessibilityValue(received: String, sent: String) -> String {
        switch mode {
        case .volume: tr("Получено \(received), отправлено \(sent)")
        case .speed where isPaused: tr("Мониторинг приложений выключен")
        case .speed: tr("Приём \(received), отдача \(sent)")
        }
    }

    var body: some View {
        let received = amount(.receive)
        let sent = amount(.send)
        HStack(spacing: 8) {
            Group {
                if let icon {
                    Image(nsImage: icon).resizable().interpolation(.high)
                } else {
                    Image(systemName: "terminal").foregroundStyle(.secondary)
                }
            }
            .frame(width: 22, height: 22)
            .accessibilityHidden(true)
            Text(row.name).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 0)
            Text(received).frame(width: Self.columnWidth, alignment: .trailing)
            Text(sent).frame(width: Self.columnWidth, alignment: .trailing)
        }
        .font(.callout).monospacedDigit()
        .frame(height: Self.height)
        .background(hovering ? Color.primary.opacity(0.06) : .clear, in: .rect(cornerRadius: 5))
        .onHover { hovering = $0 }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(row.name)
        .accessibilityValue(accessibilityValue(received: received, sent: sent))
    }
}

struct TrafficPlot: View {
    let points: [FlowPanelPoint]
    let isLive: Bool
    var height: CGFloat = 54
    let onHistory: (Date) -> Void
    private let span: TimeInterval = 60
    @Environment(\.colorScheme) private var scheme
    @FocusState private var focused: Bool
    @State private var cursor: Date?

    var body: some View {
        let end = points.last?.time ?? .now
        let recent = points.filter { end.timeIntervalSince($0.time) <= span }
        let peak = recent.reduce(0.0) { max($0, $1.receiveRate, $1.sendRate) }
        let start = end.addingTimeInterval(-span)
        let selected = min(end, max(start, cursor ?? end))
        let time = selected.formatted(.dateTime.hour().minute().second())

        VStack(spacing: 3) {
            Canvas { context, size in
                guard size.width > 0, size.height > 4 else { return }
                let baseline = size.height - 2
                for factor in [0.0, 0.5, 1.0] {
                    var rule = Path()
                    let y = 2 + factor * (baseline - 2)
                    rule.move(to: CGPoint(x: 0, y: y))
                    rule.addLine(to: CGPoint(x: size.width, y: y))
                    context.stroke(rule, with: .color(.secondary.opacity(0.22)),
                                   style: StrokeStyle(lineWidth: 0.6, dash: factor == 1 ? [] : [2, 4]))
                }
                guard peak > 0 else { return }
                for direction in [Direction.receive, .send] {
                    let color = direction.color(in: scheme)
                    // Start a new path after a gap, e.g. after the Mac wakes from sleep.
                    var line = Path()
                    var fill = Path()
                    var previous: (time: Date, point: CGPoint)?
                    for sample in recent {
                        let rate = direction == .receive ? sample.receiveRate : sample.sendRate
                        let x = size.width * (1 - end.timeIntervalSince(sample.time) / span)
                        let y = baseline - (baseline - 2) * max(0, rate) / peak
                        let point = CGPoint(x: x, y: y)
                        if let previous, !sample.startsNewRun, sample.time.timeIntervalSince(previous.time) <= 5 {
                            line.addLine(to: point)
                            fill.addLine(to: point)
                        } else {
                            if let previous {
                                fill.addLine(to: CGPoint(x: previous.point.x, y: baseline))
                                fill.closeSubpath()
                            }
                            line.move(to: point)
                            fill.move(to: CGPoint(x: x, y: baseline))
                            fill.addLine(to: point)
                        }
                        previous = (sample.time, point)
                    }
                    if let previous {
                        fill.addLine(to: CGPoint(x: previous.point.x, y: baseline))
                        fill.closeSubpath()
                    }
                    if direction == .receive {
                        context.fill(fill, with: .linearGradient(
                            Gradient(colors: [color.opacity(0.25), color.opacity(0.03)]),
                            startPoint: .zero, endPoint: CGPoint(x: 0, y: baseline)
                        ))
                    }
                    context.stroke(line, with: .color(color),
                                   style: StrokeStyle(lineWidth: 1.8, lineCap: .round, lineJoin: .round,
                                                      dash: direction == .send ? [3, 3] : []))
                }
            }
            .frame(height: height)
            .overlay {
                GeometryReader { geo in
                    if cursor != nil && !recent.isEmpty {
                        Rectangle().fill(.primary).frame(width: 2)
                            .offset(x: max(0, geo.size.width - 2) * selected.timeIntervalSince(start) / span)
                            .allowsHitTesting(false)
                    }
                    Color.clear.contentShape(.rect).onTapGesture { location in
                        let fraction = min(1, max(0, location.x / max(1, geo.size.width)))
                        onHistory(end.addingTimeInterval((fraction - 1) * span))
                    }
                }
            }
            .flowHoverHelp(tr("Нажмите на график, чтобы увидеть расход приложений в этот момент"))
            HStack {
                Text(tr("−1 мин"))
                Spacer()
                if cursor != nil && !recent.isEmpty {
                    Text(time).monospacedDigit()
                } else if peak > 0 {
                    Text(tr("Пик \(ByteDisplay(peak, perSecond: true).text)")).monospacedDigit()
                }
                Spacer()
                Text(isLive ? tr("Сейчас") : tr("Последний замер"))
            }
            .font(.caption2).foregroundStyle(.primary)
        }
        .focusable(!recent.isEmpty)
        .focused($focused)
        .onChange(of: focused) { if !focused { cursor = nil } }
        .onKeyPress(keys: [.leftArrow, .rightArrow]) { key in
            let step: TimeInterval = key.modifiers.contains(.shift) ? 10 : 1
            cursor = min(end, max(start, selected.addingTimeInterval(key.key == .leftArrow ? -step : step)))
            return .handled
        }
        .onKeyPress(.return) {
            guard !recent.isEmpty else { return .ignored }
            onHistory(selected)
            return .handled
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(tr("Приём и отдача за последнюю минуту"))
        .accessibilityHint(tr("Стрелки выбирают время. Return открывает историю."))
        .accessibilityAction { if !recent.isEmpty { onHistory(selected) } }
        .accessibilityAdjustableAction { direction in
            guard !recent.isEmpty else { return }
            cursor = min(end, max(start, selected.addingTimeInterval(direction == .increment ? 1 : -1)))
        }
        .accessibilityValue(recent.isEmpty ? tr("Ожидание данных") :
            (cursor == nil ? tr("Пик скорости \(ByteDisplay(peak, perSecond: true).text)") : time))
    }
}
