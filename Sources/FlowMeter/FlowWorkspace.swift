import SwiftUI

enum WorkspacePage: String, CaseIterable {
    case history = "Трафик", routes = "Диагностика", rules = "Ограничения", vpn = "VPN"
    var title: String { tr(verbatim: rawValue) }
    var symbol: String {
        switch self {
        case .history: "waveform.path.ecg"
        case .routes: "point.3.connected.trianglepath.dotted"
        case .rules: "slider.horizontal.3"
        case .vpn: "network"
        }
    }
}

@MainActor
final class WorkspaceNavigation: ObservableObject {
    @Published var page: WorkspacePage? = .history
    @Published private(set) var isWindowVisible = false

    func setWindowVisible(_ visible: Bool) {
        if visible != isWindowVisible { isWindowVisible = visible }
    }
}

struct FlowWorkspace: View {
    @ObservedObject var navigation: WorkspaceNavigation
    let history: HistoryModel
    let routes: RouteModel
    let rules: RulesModel
    let vpn: VPNModel
    let traffic: FlowPanelModel
    let onLiveVisibilityChange: (Bool) -> Void
    var onSettings: (() -> Void)? = nil
    @State private var routeSelection: String?
    @State private var vpnRuleDraft: VPNRuleDraft?

    var body: some View {
        NavigationSplitView {
            List(WorkspacePage.allCases, id: \.self, selection: $navigation.page) { page in
                Label(page.title, systemImage: page.symbol)
                    .tag(page)
                    .flowHoverHelp(page.hoverHelp)
            }
            .listStyle(.sidebar)
            .flowScrollGutter()
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if let onSettings {
                    Button(tr("Настройки…"), systemImage: "gearshape", action: onSettings)
                        .buttonStyle(.borderless)
                        .flowHoverHelp(tr("Язык, оформление панели и справка Flow."))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                }
            }
            .navigationSplitViewColumnWidth(min: 155, ideal: 168, max: 215)
        } detail: {
            // A populated detail can report the height of every row as its ideal size.
            // Keep the native split view sized to the window and let each page scroll.
            GeometryReader { available in
                let page = navigation.page ?? .history
                ZStack(alignment: .topLeading) {
                    HistoryView(model: history, traffic: traffic, isSelected: page == .history,
                                isWindowVisible: navigation.isWindowVisible,
                                onLiveVisibilityChange: onLiveVisibilityChange, onSettings: onSettings) { entry in
                        navigation.page = .rules
                        rules.edit(entry)
                    }
                    .opacity(page == .history ? 1 : 0)
                    .disabled(page != .history)
                    .allowsHitTesting(page == .history)
                    .accessibilityHidden(page != .history)

                    detailPage(page)
                }
                .frame(width: available.size.width, height: available.size.height, alignment: .topLeading)
            }
        }
        .environment(\.locale, FlowLocalization.shared.language.locale)
    }

    @ViewBuilder private func detailPage(_ page: WorkspacePage) -> some View {
        switch page {
        case .history: EmptyView()
        case .routes: RoutesView(model: routes, selection: $routeSelection)
        case .rules: RulesView(model: rules, isWindowVisible: navigation.isWindowVisible)
        case .vpn:
            VPNView(model: vpn, ruleDraft: $vpnRuleDraft) { domain in
                if let id = routes.checkDomain(domain) {
                    routeSelection = id
                    navigation.page = .routes
                }
            }
        }
    }
}

extension WorkspacePage {
    var panelHelp: String {
        switch self {
        case .history: tr("Показать текущую скорость и активные приложения в окне Flow.")
        case .routes: tr("Открыть диагностику доступности сайтов в окне Flow.")
        case .rules: tr("Открыть лимиты и блокировки приложений в окне Flow.")
        case .vpn: tr("Открыть серверы и настройки VPN в окне Flow.")
        }
    }

    var hoverHelp: String {
        switch self {
        case .history: tr("Текущая скорость, расход за период и замер отдельного действия.")
        case .routes: tr("Проверка доступности сайтов и сетевого пути с этого Mac.")
        case .rules: tr("Скорость, квоты и блокировка новых соединений приложений.")
        case .vpn: tr("Подписки, подключение VPN и правила маршрутизации.")
        }
    }
}

struct WorkspacePageHeader<Actions: View>: View {
    let title: String
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        HStack(spacing: 12) {
            Text(title)
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 8)
            actions()
        }
        .frame(minHeight: 32)
    }
}
