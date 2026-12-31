import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum VPNViewSheet: String, Identifiable {
    case importing, editingProfile, rules, proxySettings, tunnelSettings, groups, service, preview
    var id: String { rawValue }
}

// Imported labels are user/provider supplied. An address or a credential must never
// become the visible name of a subscription, including in accessibility and tooltips.
func vpnDisplayName(_ raw: String, fallback: String) -> String {
    // A single extended grapheme cluster can contain arbitrarily many scalars.
    // Bound the bytes before trimming, counting or percent decoding.
    guard raw.utf8.count <= 1024 else { return fallback }
    let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !name.isEmpty, name.count <= 120 else { return fallback }
    // Inspect the decoded text, but keep the provider's original spelling for safe labels.
    // A literal percent in a label such as "50%" is not an escape.
    var inspected = raw
    var layers = 0
    while inspected.range(of: #"%[0-9A-Fa-f]{2}"#, options: .regularExpression) != nil {
        guard layers < 3, let decoded = inspected.removingPercentEncoding else { return fallback }
        layers += 1
        inspected = decoded
    }
    guard !inspected.unicodeScalars.contains(where: { scalar in
        switch scalar.properties.generalCategory {
        case .control, .lineSeparator, .paragraphSeparator: true
        case .format: scalar.value != 0x200D && !(0xE0020...0xE007F).contains(scalar.value)
        default: false
        }
    }) else { return fallback }
    // Ignore emoji joiners for matching so that they cannot split a credential.
    inspected = inspected.replacingOccurrences(of: "\u{200D}", with: "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    let sensitive = ["://", "@", "?", "token=", "password=", "secret=", "uuid=", "bearer "]
    guard !inspected.isEmpty,
          !sensitive.contains(where: { inspected.range(of: $0, options: .caseInsensitive) != nil }),
          inspected.range(of: #"(?:^|\s)(?:~?/|[A-Za-z0-9.-]+\.[A-Za-z]{2,}/)\S+"#,
                          options: .regularExpression) == nil,
          inspected.range(of: #"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[A-Za-z0-9_+/=-]{36,}"#,
                          options: .regularExpression) == nil else { return fallback }
    return name
}

struct VPNView: View {
    @ObservedObject var model: VPNModel
    @ObservedObject private var engine: VPNEngine
    @ObservedObject private var tunnel: TunnelEngine
    @Binding private var ruleDraft: VPNRuleDraft?
    private let onCheckDomain: (String) -> Void
    @State private var choosingServer = false
    @State private var serverListScrollRequest = false
    @State private var showsTrafficRules = false
    @State private var editingProfileID: String?
    @State private var sheet: VPNViewSheet?
    @State private var undoingProtectedEdit = false
    @State private var removalID: String?
    @State private var pendingTrafficSettings: VPNTunnelSettings?
    @StateObject private var websiteDiscovery = WebsiteDraftLookups()

    init(model: VPNModel, ruleDraft: Binding<VPNRuleDraft?>,
         onCheckDomain: @escaping (String) -> Void) {
        self.model = model
        self.engine = model.engine
        self.tunnel = model.tunnel
        self._ruleDraft = ruleDraft
        self.onCheckDomain = onCheckDomain
    }

    private var profileName: String {
        model.selectedProfile?.displayName ?? tr("Список серверов")
    }

    var body: some View {
        let trailingInset = max(22, FlowScrollLayout.gutter)
        return VStack(alignment: .leading, spacing: 13) {
            WorkspacePageHeader(title: "VPN") {
                if model.selectedProfile != nil {
                    ViewThatFits(in: .horizontal) {
                        workspaceActions(compact: false).labelStyle(.titleAndIcon).fixedSize()
                        workspaceActions(compact: true).labelStyle(.titleOnly).fixedSize()
                        workspaceActions(compact: true).labelStyle(.iconOnly)
                    }
                }
            }
            .padding(.trailing, trailingInset)
            ScrollViewReader { reader in
                ScrollView {
                    VStack(alignment: .leading, spacing: 13) {
                        if showsTunnel { tunnelControls.id("vpn-connection-status") }
                        if showsScopeBeforeConnection {
                            LabeledContent(tr("При подключении")) { trafficMenu }
                                .font(.callout.weight(.medium))
                        }
                        if model.selectedUsesLocalProxy || engine.state != .off { proxySummary }
                        connectionContent.id("vpn-details")
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .contentMargins(.trailing, trailingInset, for: .scrollContent)
                .onChange(of: model.savedRoutingFailure) { _, failure in
                    if failure != nil { reader.scrollTo("vpn-connection-status", anchor: .top) }
                }
                .onChange(of: serverListScrollRequest) {
                    reader.scrollTo("vpn-server-list", anchor: .top)
                }
                .onChange(of: model.requestedProblemDetails, initial: true) { _, requested in
                    if requested {
                        reader.scrollTo("vpn-details", anchor: .top)
                        model.requestedProblemDetails = false
                    }
                }
            }
            if websiteDiscovery.isBusy {
                WebsiteLookupProgress(skip: websiteDiscovery.skip).padding(.trailing, trailingInset)
            }
            if ruleDraft != nil {
                Divider().padding(.trailing, trailingInset)
                draftActions.padding(.trailing, trailingInset)
            }
        }
        .padding([.leading, .top, .bottom], 22)
        .task {
            model.loadInBackground()
            tunnel.refreshRetainedGuard()
        }
        .onDisappear(perform: websiteDiscovery.reset)
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { notice in
            if (notice.object as? NSWindow)?.frameAutosaveName == "PotokWorkspace" { websiteDiscovery.reset() }
        }
        .onChange(of: ruleDraft == nil) { _, cleared in
            if cleared { websiteDiscovery.reset() }
        }
        .onChange(of: canPresentRoutingEditor, initial: true) { _, available in
            if available {
                if sheet == nil { sheet = .rules }
                model.requestedRoutingEditor = false
            }
        }
        .onChange(of: model.requestedImport, initial: true) { _, requested in
            if requested { model.requestedImport = false; open(.importing) }
        }
        .onChange(of: model.pending != nil, initial: true) { _, isPending in
            if isPending && sheet == nil { sheet = .importing }
        }
        .onChange(of: sheet) { previous, current in
            if current == nil && previous != .importing && model.pending != nil { sheet = .importing }
        }
        .sheet(item: $sheet) { page in
            switch page {
            case .importing: VPNImportForm(model: model)
            case .editingProfile:
                if let profile = model.profiles.first(where: { $0.id == editingProfileID }) {
                    VPNProfileForm(model: model, profile: profile)
                }
            case .service: ServiceCheckView(model: model)
            case .groups: VPNGroupView(model: model)
            case .preview: RoutingRulesPreviewForm(model: model, draft: ruleDraft?.rules ?? model.routes)
            case .rules: VPNSettingsForm(model: model, draft: ruleDraft) { ruleDraft = nil }
            case .proxySettings: VPNSettingsForm(model: model, showsProxyPort: true, draft: ruleDraft) { ruleDraft = nil }
            case .tunnelSettings: VPNTunnelSettingsView(model: model)
            }
        }
        .alert(tr("Вернуть прежние правила?"), isPresented: $undoingProtectedEdit) {
            Button(tr("Вернуть правила")) { Task { await model.undoLastRoutingChange() } }
            Button(tr("Отмена"), role: .cancel) {}
        } message: { Text(protectedRuleSaveNote) }
        .alert(tr("Удалить список серверов?"), isPresented: Binding(
            get: { removalID != nil },
            set: { if !$0 { removalID = nil } }
        ), presenting: removalID) { id in
            Button(tr("Удалить"), role: .destructive) {
                Task {
                    if model.selectedProfileID == id { _ = await model.removeSelectedProfile() }
                }
            }
            Button(tr("Отмена"), role: .cancel) {}
        } message: { _ in
            Text(tr("«\(profileName)» и сохранённые в нём настройки подключения будут удалены из Flow."))
        }
        .alert(tr("Изменить трафик VPN?"), isPresented: Binding(
            get: { pendingTrafficSettings != nil },
            set: { if !$0 { pendingTrafficSettings = nil } }
        ), presenting: pendingTrafficSettings) { settings in
            Button(tunnel.protectionActive ? tr("Сохранить") : tr("Изменить и переподключить")) { applyTrafficSettings(settings) }
            Button(tr("Отмена"), role: .cancel) {}
        } message: { _ in
            Text(tunnel.protectionActive ? protectedTunnelChangesNote
                 : tr("Flow переподключит VPN. macOS может снова запросить права администратора."))
        }
    }

    private var tunnelControls: VPNTunnelControls {
        let choose: (() -> Void)? = model.selectedProfile == nil ? nil : { showServerChooser() }
        return VPNTunnelControls(model: model, tunnel: tunnel, onChooseServer: choose, onEditRouting: requestRoutingEditor)
    }

    private var canPresentRoutingEditor: Bool {
        guard model.requestedRoutingEditor else { return false }
        if sheet == .rules || sheet == .proxySettings { return true }
        return sheet == nil && model.pending == nil && !model.requestedImport &&
            !model.busy && !model.savingVault && !websiteDiscovery.isBusy
    }

    private func requestRoutingEditor() {
        model.requestedRoutingEditor = true
    }

    private func showServerChooser() {
        choosingServer = true
        serverListScrollRequest.toggle()
    }

    private func workspaceActions(compact: Bool) -> some View {
        HStack(spacing: 8) {
            Button(tr("Записать соединения…"), systemImage: "waveform") { open(.service) }
                .help(tr("Записать соединения сайта или приложения…"))
            Button(compact ? tr("Добавить…") : tr("Добавить сервер или подписку…"), systemImage: "plus") { open(.importing) }
                .accessibilityLabel(tr("Добавить сервер или подписку…"))
                .help(tr("Добавить сервер или подписку…"))
                .disabled(!model.loaded || !model.canChooseServer)
        }
    }

    private var showsTunnel: Bool {
        tunnel.state != .off || model.selectedProfile != nil && !model.selectedUsesLocalProxy
    }

    private var connectionContent: some View {
        VStack(alignment: .leading, spacing: 12) {
            if sheet == nil && !(showsTunnel && model.isSavedRoutingProblemPresentedSeparately) {
                VPNProblemLine(model: model)
            }
            if showsTunnel {
                if let message = VPNTunnelControls(model: model, tunnel: tunnel).failureMessage,
                   message != model.savedRoutingFailure?.message {
                    Text(message).font(.callout).fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
                if model.activeTunnelServerRemoved {
                    Text(tr("Активного сервера больше нет в подписке. Туннель пока использует прежний сервер."))
                        .font(.callout).foregroundStyle(.secondary)
                }
                if model.savedRoutingFailure == nil {
                    if model.canReconnectSelectedTunnelServer {
                        Button(tr("Переподключить VPN с сохранёнными настройками"), action: model.reconnectSelectedTunnelServer)
                    } else if model.canRetryProtectedConfiguration {
                        Button(tr("Переподключить VPN с сохранёнными настройками"), action: model.retryProtectedConfiguration)
                    } else if model.canApplySavedProtectedServer {
                        Button(tr("Переключиться на сохранённый сервер"), action: model.applySavedProtectedServer)
                    }
                } else if model.canApplySavedProtectedServer {
                    Button(tr("Переключиться на сохранённый сервер"), action: model.applySavedProtectedServer)
                }
            }
            if model.selectedUsesLocalProxy || engine.state != .off {
                statusSection
            }

            if !model.loaded {
                if let names = model.readOnlyProfileNames {
                    if !names.isEmpty {
                        DisclosureGroup(tr("Читаемые названия профилей")) {
                            LazyVStack(alignment: .leading, spacing: 4) {
                                ForEach(names.indices, id: \.self) { index in
                                    Text(names[index])
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    Text(tr("В Finder можно сохранить локальную копию зашифрованного файла profiles.sealed. После восстановления исправной копии повторите загрузку."))
                        .font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button(tr("Показать хранилище в Finder")) {
                        NSWorkspace.shared.activateFileViewerSelecting([model.profileVaultFile])
                    }
                }
                if model.problem != nil {
                    Button(tr("Повторить загрузку")) { model.loadInBackground() }
                        .disabled(model.loadingVault)
                        .disabled(model.busy)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ProgressView(tr("Загрузка списков…"))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            } else if let profile = model.selectedProfile {
                Divider()
                Text(tr("Списки и серверы")).font(.headline).accessibilityAddTraits(.isHeader)
                profileControls(profile)
                if let status = model.subscriptionStatus {
                    Text(status).font(.caption).foregroundStyle(.secondary)
                }
                if let summary = profile.importSummary, !summary.details.isEmpty {
                    Text(tr("Получено \(summary.received) · \(summary.details)"))
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                VPNListDisclosure(isExpanded: $choosingServer, title: selectedServerTitle, icon: "server.rack") {
                    serverList(profile).padding(.top, 7)
                }
                .id("vpn-server-list")
                if !choosingServer {
                    if model.testing {
                        HStack {
                            ProgressView(tr("Проверено \(model.tests.count) из \(model.testNodeCount)")).controlSize(.small)
                            Button(tr("Отменить проверку"), action: model.cancelTesting)
                        }
                    } else if let summary = model.testSummary {
                        Text(summary).font(.callout).foregroundStyle(.secondary)
                    }
                }
                Divider()
                trafficControls
                if !showsTrafficRules || (model.tunnelSettings.mode != .full && !model.previewsLocalProxy) {
                    VPNRemovedRoutingNotes(notes: model.pendingRemovedRouteNotes)
                }
                if model.tunnelSettings.mode == .full || model.previewsLocalProxy {
                    VPNListDisclosure(isExpanded: $showsTrafficRules, title: tr("Правила для VPN"), icon: "list.bullet") {
                        VPNSelectedTrafficRules(model: model, draft: $ruleDraft, websiteDiscovery: websiteDiscovery,
                                                onCheckDomain: onCheckDomain)
                            .disabled(model.savingVault)
                            .padding(.top, 9)
                    }
                }
            }

            if model.loaded && model.selectedProfile == nil {
                ContentUnavailableView {
                    Label(tr("Нет серверов"), systemImage: "server.rack")
                } description: {
                    Text(tr("Добавьте подписку, ссылку сервера или файл со списком."))
                } actions: {
                    Button(tr("Добавить сервер или подписку…"), systemImage: "plus") { open(.importing) }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy || model.testing)
                }
                .frame(maxWidth: .infinity, minHeight: 185)
            }
        }
    }

    private var draftActions: some View {
        let rulesChanged = ruleDraft.map { $0.original != model.routes } ?? false
        let count = ruleDraft?.changeCount ?? 0
        return VStack(alignment: .leading, spacing: 7) {
            if rulesChanged {
                Text(tr("Сохранённые правила изменились. Отмените черновик и внесите правки заново."))
            } else {
                Text(tr("Черновик правил · изменения ещё не сохранены."))
                VPNRuleReconnectHint(tunnel: tunnel)
            }
            HStack {
                if ruleDraft != nil { Button(tr("Проверить правило")) { open(.preview) } }
                Spacer()
                if model.savingVault { ProgressView().controlSize(.small) }
                Button(tr("Отменить"), action: discardDrafts)
                Button(tr("Сохранить (\(count))")) {
                    guard let proposed = ruleDraft else { return }
                    Task {
                        guard proposed == ruleDraft, proposed.original == model.routes else { return }
                        if await model.updateSettings(port: model.port, routes: proposed.rules), proposed == ruleDraft {
                            discardDrafts()
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(websiteDiscovery.isBusy || rulesChanged || model.busy ||
                          model.applyingTunnelConfiguration || model.switchingTunnelServer || model.selectingTunnelServer ||
                          tunnel.state == .preparing || tunnel.state == .authorizing || tunnel.state == .stopping)
            }
        }
        .font(.callout)
        .disabled(model.savingVault)
    }

    private func discardDrafts() {
        websiteDiscovery.reset()
        ruleDraft = nil
    }

    private var selectedServerTitle: String {
        let name = model.selectsServerAutomatically ? tr("Автовыбор") : model.selectedNode.map { model.serverLabel(for: $0) }
        guard let name else { return tr("Выбрать сервер") }
        if model.selectedServerWaitsForConnection {
            return tr("При следующем подключении · \(name)")
        }
        if !model.selectsServerAutomatically && (model.tunnelUsesSelectedServer || model.proxyUsesSelectedServer) {
            return tr("Серверы")
        }
        return tr("Выбрано · \(name)")
    }

    private var trafficControls: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(tr("Что пойдёт через VPN")).font(.headline).accessibilityAddTraits(.isHeader)
            if model.connectedTrafficScope != nil && model.tunnelHasPendingConfiguration {
                Text(tr("Ниже сохранённые настройки."))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if model.previewsLocalProxy {
                Text(tr("Для соединений через локальный прокси по умолчанию используется основной сервер."))
            } else if model.tunnelSettings.mode == .full {
                Text(model.tunnelSettings.defaultDirect ? tr("Остальной трафик → Напрямую") : tr("Остальной трафик → Основной сервер"))
            } else {
                Text(tr("Правила применяются внутри выбранных IP-сетей."))
            }
            ViewThatFits(in: .horizontal) {
                HStack { routingActions }.fixedSize()
                VStack(alignment: .leading) { routingActions }
            }.controlSize(.small)
            if !showsScopeBeforeConnection { trafficMenu }
        }
    }

    private var showsScopeBeforeConnection: Bool {
        model.loaded && !model.selectedUsesLocalProxy && (tunnel.state == .off || tunnel.state == .failed)
    }

    private var trafficMenu: some View {
        Menu {
            Button(tr("Весь интернет")) { selectTraffic(defaultDirect: false) }
            Button(tr("Отдельные сайты и приложения")) { selectTraffic(defaultDirect: true) }
            Button(tr("IP-сети и исключения…")) { open(.tunnelSettings) }
            if model.selectedProfile != nil {
                Divider()
                Button(tr("Правила маршрутизации…")) { open(.rules) }.disabled(websiteDiscovery.isBusy)
            }
        } label: {
            Label(model.tunnelSettings.trafficTitle, systemImage: "point.3.connected.trianglepath.dotted")
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityLabel(tr("Что пойдёт через VPN"))
        .accessibilityValue(model.tunnelSettings.trafficTitle)
        .disabled(!model.canChooseServer)
    }

    @ViewBuilder private var routingActions: some View {
        Button(tr("Группы серверов")) { open(.groups) }
        Button(tr("Проверить правило")) { open(.preview) }
        Button(tr("Порядок и условия…")) { open(.rules) }.disabled(websiteDiscovery.isBusy)
        if model.previousRoutingRules != nil && ruleDraft == nil {
            Button(tr("Вернуть прежние правила")) {
                if tunnel.state == .connected && tunnel.protectionActive { undoingProtectedEdit = true }
                else { Task { await model.undoLastRoutingChange() } }
            }.disabled(model.savingVault)
        }
    }

    private func selectTraffic(defaultDirect: Bool) {
        var settings = model.tunnelSettings
        settings.mode = .full
        settings.defaultDirect = defaultDirect
        if settings == model.tunnelSettings {
            if defaultDirect { showsTrafficRules = true }
        } else if tunnel.state == .connected {
            pendingTrafficSettings = settings
        } else {
            applyTrafficSettings(settings)
        }
    }

    private func applyTrafficSettings(_ settings: VPNTunnelSettings) {
        Task {
            if await model.updateTunnelSettings(settings), settings.defaultDirect {
                showsTrafficRules = true
            }
        }
    }

    private func open(_ page: VPNViewSheet) {
        if websiteDiscovery.isBusy && (page == .rules || page == .proxySettings) { return }
        model.problem = nil
        sheet = page
    }

    private var statusText: String {
        if model.proxyAction != nil { return tr("Подготовка прокси…") }
        return switch engine.state {
        case .off: tr("Выключен")
        case .starting: model.activeNode == nil ? tr("Остановка…") : tr("Запуск…")
        case .connected: tr("Локальный порт готов")
        case .failed: tr("Ошибка запуска")
        }
    }

    private var proxySummary: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Image(systemName: "network")
                Text(tr("Локальный прокси")).font(.title3.weight(.semibold))
                Spacer()
                if engine.state == .starting || model.proxyAction != nil {
                    ProgressView().controlSize(.small)
                }
                if engine.state == .connected {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(Color(nsColor: .systemGreen))
                        .accessibilityHidden(true)
                }
                Text(statusText).font(.callout.weight(.medium))
            }
            HStack(spacing: 10) {
                if model.proxyAction != nil {
                    Button(tr("Отменить запуск"), action: model.cancelTesting)
                } else if engine.state == .connected {
                    let disconnect = Button(tr("Отключить"), action: model.disconnect)
                    if #available(macOS 26.0, *) {
                        disconnect.buttonStyle(.glass)
                    } else {
                        disconnect.buttonStyle(.bordered)
                    }
                    if model.selectedUsesLocalProxy && (model.activeSettingsChanged || !model.proxyUsesSelectedServer) {
                        Button(tr("Переподключить"), action: model.connect)
                            .disabled(!model.canChooseServer || model.selectedNode == nil)
                    }
                } else if engine.state == .starting {
                    if model.activeNode != nil {
                        Button(tr("Отменить запуск"), action: model.disconnect)
                    }
                } else {
                    let connect = Button(tr("Запустить прокси"), systemImage: "power", action: model.connect)
                    Group {
                        if #available(macOS 26.0, *) {
                            connect.buttonStyle(.glassProminent)
                        } else {
                            connect.buttonStyle(.borderedProminent)
                        }
                    }
                    .disabled(!model.selectedUsesLocalProxy || model.selectedNode == nil || !model.canChooseServer || !model.loaded)
                    if let chosen = model.selectedNode {
                        Text(model.serverLabel(for: chosen))
                            .font(.callout).lineLimit(2).truncationMode(.middle)
                    }
                }
            }
            .padding(.top, 2)
            Text(tr("Прокси · только приложения, настроенные на этот порт"))
                .font(.callout.weight(.medium))
            if engine.state == .connected, let name = model.activeProxyName {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(tr("Сейчас · \(name)"))
                        .font(.callout).lineLimit(2).truncationMode(.middle).help(name)
                    if model.selectedProfile != nil {
                        Button(tr("Сменить…"), action: showServerChooser)
                            .buttonStyle(.borderless)
                            .fixedSize()
                            .accessibilityLabel(tr("Сменить сервер прокси"))
                            .disabled(!model.canChooseServer)
                    }
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.05), in: .rect(cornerRadius: 10))
    }

    private var statusSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button(tr("Правила и порт…")) { open(.proxySettings) }
                .disabled(model.busy)
            HStack(spacing: 8) {
                Text(tr("HTTP и SOCKS5")).font(.callout).foregroundStyle(.secondary)
                Text("127.0.0.1:\((engine.state == .connected ? engine.port : nil) ?? model.port, format: .number.grouping(.never))")
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
            }
            Text(tr("Укажите этот адрес в настройках нужных приложений. Остальные используют текущий маршрут macOS."))
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if model.activeProxyServerRemoved {
                Text(tr("Активного сервера больше нет в подписке. Прокси пока использует прежний сервер."))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if engine.state == .failed {
                Text(tr(verbatim: engine.message))
                    .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }

        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(13)
        .background(.primary.opacity(0.05), in: .rect(cornerRadius: 10))
    }

    private func profileControls(_ selected: VPNProfile) -> some View {
        HStack(spacing: 8) {
            if model.profiles.count > 1 {
                Picker(tr("Списки и серверы"), selection: Binding(get: { model.selectedProfileID }, set: {
                    if let id = $0 { Task { await model.selectProfile(id) } }
                })) {
                    ForEach(model.profiles) { profile in
                        Text(profile.displayName)
                            .lineLimit(1).truncationMode(.middle)
                            .tag(Optional(profile.id))
                    }
                }
                .labelsHidden()
                .frame(maxWidth: 230, alignment: .leading)
                .fixedSize(horizontal: true, vertical: false)
                .help(profileName)
                .disabled(!model.canChooseServer)
            } else {
                Label(profileName, systemImage: selected.canRefresh ? "link" : "server.rack")
                    .lineLimit(1).truncationMode(.middle)
                    .help(profileName)
            }
            let editTitle = selected.canRefresh ? tr("Редактировать подписку") : tr("Редактировать список")
            Button {
                editingProfileID = selected.id
                open(.editingProfile)
            } label: { Image(systemName: "pencil") }
            .disabled(!model.canChooseServer)
            .accessibilityLabel(editTitle)
            .help(editTitle)
            Button(tr("Обновить подписку"), systemImage: "arrow.clockwise") {
                Task { await model.refreshSubscription() }
            }
            .fixedSize()
            .disabled(!model.canRefreshSubscription)
            .help(selected.canRefresh ? tr("Загрузить актуальный список серверов") : tr("Этот список добавлен без ссылки подписки"))
            Button {
                removalID = selected.id
            } label: { Image(systemName: "trash") }
            .disabled(!model.canChooseServer || model.selectedProfileInUse)
            .accessibilityLabel(tr("Удалить список"))
            .help(model.selectedProfileInUse ? tr("Список используется. Сначала отключите его в Flow.") : tr("Удалить выбранный список"))
            Spacer(minLength: 0)
            if model.busy { ProgressView().controlSize(.small) }
        }
    }

    private func serverList(_ profile: VPNProfile) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 8) {
                Text(tr("Серверов: \(profile.nodes.count)")).font(.headline).accessibilityAddTraits(.isHeader)
                Spacer()
                if model.testing {
                    ProgressView(value: Double(model.tests.count), total: Double(max(model.testNodeCount, 1)))
                        .frame(width: 68)
                        .accessibilityLabel(tr("Проверено \(model.tests.count) из \(model.testNodeCount)"))
                    Button(tr("Остановить тест"), action: model.cancelTesting)
                } else {
                    let ping = Button(tr("Проверить задержку"), systemImage: "timer") {
                        Task { await model.checkServerLatencyOnly() }
                    }
                    .accessibilityLabel(tr("Проверить задержку"))
                    .help(tr("HTTPS до Apple через все серверы списка (\(profile.nodes.count))."))
                    ViewThatFits(in: .horizontal) {
                        ping.labelStyle(.titleAndIcon).fixedSize()
                        ping.labelStyle(.iconOnly)
                    }
                    .disabled(profile.nodes.isEmpty || !model.canChooseServer)
                }
            }
            if let summary = model.testSummary, !summary.isEmpty {
                Text(vpnDisplayName(summary, fallback: tr("Результаты проверки показаны в списке.")))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if profile.nodes.isEmpty {
                Button(tr("Добавить сервер или подписку…"), systemImage: "plus") { open(.importing) }
            }
            VPNServerRows(model: model, profile: profile,
                          maxListHeight: profile.nodes.count > 6 ? 240 : nil) { choice in
                Task { await model.chooseServer(choice) }
            }
        }
    }
}

private struct VPNListDisclosure<Content: View>: View {
    @Binding var isExpanded: Bool
    let title: String
    let icon: String
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                isExpanded.toggle()
            } label: {
                VPNListLabel(title: title, icon: icon, expanded: isExpanded)
            }
            .buttonStyle(.plain)
            .help(title)
            .accessibilityValue(isExpanded ? tr("Развёрнуто") : tr("Свёрнуто"))
            if isExpanded { content() }
        }
    }
}

private struct VPNListLabel: View {
    let title: String
    let icon: String
    let expanded: Bool?

    var body: some View {
        HStack(spacing: 9) {
            if let expanded {
                Image(systemName: expanded ? "chevron.down" : "chevron.right")
                    .font(.caption.weight(.semibold))
                    .frame(width: 10)
                    .accessibilityHidden(true)
            }
            Image(systemName: icon)
                .frame(width: 18)
                .accessibilityHidden(true)
            Text(title)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer(minLength: 0)
            if expanded == nil {
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption.weight(.medium))
                    .accessibilityHidden(true)
            }
        }
        .padding(.horizontal, 9)
        .frame(maxWidth: .infinity, minHeight: 34, alignment: .leading)
        .background(.primary.opacity(0.055), in: .rect(cornerRadius: 7))
        .contentShape(.rect)
    }
}

struct VPNRuleDraft: Equatable {
    let original: [VPNRouteRule]
    let rules: [VPNRouteRule]

    var changeCount: Int {
        let before = Set(original)
        let after = Set(rules)
        let modifiedIDs = Set(before.symmetricDifference(after).map(\.id))
        return modifiedIDs.isEmpty && original != rules ? 1 : modifiedIDs.count
    }
}

struct VPNRuleApplicationStatus: View {
    @ObservedObject var model: VPNModel
    @ObservedObject private var tunnel: TunnelEngine
    @ObservedObject private var engine: VPNEngine
    let rule: VPNRouteRule

    init(model: VPNModel, rule: VPNRouteRule) {
        self.model = model
        self.tunnel = model.tunnel
        self.engine = model.engine
        self.rule = rule
    }

    var body: some View {
        let saved = model.routes.first { $0.id == rule.id }
        if saved != rule {
            Text(tr("Черновик · не сохранён"))
                .font(.caption.weight(.medium))
            if let saved, let note = model.routingApplicationNote(for: saved) {
                Text(note).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else if let note = model.routingApplicationNote(for: rule) {
            Text(note).font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        } else if rule.isEnabled, model.observedTunnelSettings != nil,
                  model.observedRoutingRules.contains(where: { $0.id == rule.id && $0.isEnabled }) {
            Text(tr("В действующей конфигурации VPN"))
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct VPNRemovedRoutingNotes: View {
    let notes: [String]
    @State private var expandsRemaining = false

    var body: some View {
        if let first = notes.first {
            VStack(alignment: .leading, spacing: 4) {
                Text(first)
                if notes.count > 1 {
                    DisclosureGroup(tr("Другие удалённые правила · \(notes.count - 1)"), isExpanded: $expandsRemaining) {
                        ForEach(Array(notes.dropFirst().enumerated()), id: \.offset) { _, note in Text(note) }
                    }
                    .disclosureGroupStyle(FlowDisclosureStyle())
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct VPNSelectedTrafficRules: View {
    @ObservedObject var model: VPNModel
    @Binding var draft: VPNRuleDraft?
    @ObservedObject var websiteDiscovery: WebsiteDraftLookups
    let onCheckDomain: (String) -> Void
    @State private var site = ""
    @State private var siteServerID: String?
    @State private var siteApp: String?
    private struct SitePreview: Identifiable {
        let id = UUID()
        let rule: VPNRouteRule
        let rules: [VPNRouteRule]
    }
    @State private var sitePreview: SitePreview?
    @State private var detail: VPNRouteRule?
    @State private var serviceRule: VPNRouteRule?
    @State private var choosingApp = false
    @State private var insertingDomains = false
    @State private var issue: String?
    @State private var search = ""
    @State private var expandedSites = Set<UUID>()
    @State private var bulkLookupSites = Set<UUID>()

    private var rules: [VPNRouteRule] { draft?.rules ?? model.routes }
    private var searchableSites: [VPNRouteRule] { rules.filter(\.supportsWebsiteLookup) }

    var body: some View {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let matches = rules.filter { $0.matchesSearch(query) }
        let apps = matches.filter { $0.field == .processPath }
        let sites = siteGroups(matching: query)
        VStack(alignment: .leading, spacing: 12) {
            VPNRulesSearch(text: $search)
            VPNRemovedRoutingNotes(notes: model.pendingRemovedRouteNotes)
            if !query.isEmpty && matches.isEmpty {
                Text(tr("Правила не найдены")).font(.callout).foregroundStyle(.secondary)
            }
            siteControls
            ForEach(sites) { group in siteRow(group) }
            if !sites.isEmpty {
                Text(tr("Новые сайты сверху. Приоритет меняется в «Порядок и условия…»."))
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            HStack {
                Text(tr("Приложения")).font(.subheadline.weight(.semibold)).accessibilityAddTraits(.isHeader)
                Spacer()
                Button(tr("Добавить приложение…"), systemImage: "plus") { choosingApp = true }
                    .disabled(model.busy || rules.count >= VPNRouteRule.limit)
            }
            if !apps.isEmpty {
                Text(draft != nil ? tr("Сначала примените или отмените черновик правил.")
                     : tr("После начала записи откройте приложение и повторите нужное действие."))
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(apps) { rule in
                let app = VPNApplicationPresentation(path: rule.value)
                ruleRow(rule, name: app.name, icon: Image(nsImage: app.icon))
            }
            let networks = matches.filter { $0.field == .ipCIDR }
            if !networks.isEmpty {
                Divider()
                Text(tr("IP-сети")).font(.subheadline.weight(.semibold))
                ForEach(networks) { rule in ruleRow(rule, name: rule.value, icon: Image(systemName: "network")) }
            }
        }
        .sheet(item: $detail) { rule in
            RoutingRuleDetails(rule: rule, model: model) { edited in
                stage(rules.map { latest in
                    guard latest.id == edited.id else { return latest }
                    var replacement = edited
                    if edited.sameWebsiteLookup(as: latest), edited.discoveredHosts == rule.discoveredHosts {
                        replacement.discoveredHosts = latest.discoveredHosts
                    }
                    return replacement
                })
            }
        }
        .sheet(item: $serviceRule) { rule in ServiceCheckView(model: model, rule: rule) }
        .sheet(item: $sitePreview) { preview in
            RoutingRulesPreviewForm(model: model, draft: preview.rules, site: preview.rule.value,
                                    appPath: preview.rule.routingApp)
        }
        .sheet(isPresented: $insertingDomains) {
            VPNDomainBatchForm(model: model, rules: rules) { text, serverID in
                guard !model.busy else { return false }
                let batch = VPNDomainBatch(text, appendingTo: rules)
                guard batch.added > 0, batch.rules.count <= VPNRouteRule.limit else { return false }
                let incoming = batch.addedRules(targeting: serverID)
                search = ""
                stage(rules + incoming)
                for rule in incoming {
                    enqueueLookup(for: rule, page: batch.pages[rule.id], expand: false)
                }
                return true
            }
        }
        .fileImporter(isPresented: $choosingApp, allowedContentTypes: [.applicationBundle]) { result in
            if case let .failure(error) = result, !vpnFileSelectionCancelled(error) {
                issue = tr("Не удалось выбрать приложение. Проверьте права доступа и повторите попытку.")
            }
            guard case let .success(url) = result else { return }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            guard Bundle(url: url)?.executableURL != nil else {
                issue = tr("Не удалось найти исполняемый файл приложения.")
                return
            }
            _ = add(.init(field: .processPath, value: url.path, action: .server))
        }
    }

    private var siteControls: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack {
                Text(tr("Сайты")).font(.subheadline.weight(.semibold)).accessibilityAddTraits(.isHeader)
                Spacer()
                ViewThatFits(in: .horizontal) {
                    HStack { siteListActions }.fixedSize()
                    VStack(alignment: .trailing) { siteListActions }
                }
            }
            TextField(tr("Домен или ссылка"), text: $site).textFieldStyle(.roundedBorder)
                .accessibilityLabel(tr("Домен сайта"))
                .onSubmit(addSite)
            LabeledContent(siteApp == nil ? tr("Все приложения") : tr("Только в приложении")) {
                RuleAppPicker(path: $siteApp)
            }
            HStack {
                VPNRuleServerMenu(model: model,
                                  rule: .init(field: .domainSuffix, value: "", action: .server, serverID: siteServerID),
                                  name: tr("Домен сайта")) { siteServerID = $0 }
                Spacer()
                Button(tr("Прогноз…"), action: previewSite)
                    .disabled(site.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Button(tr("Добавить сайт"), systemImage: "plus", action: addSite)
                    .disabled(model.busy || site.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            Text(tr("При добавлении Flow запросит страницу для поиска связанных адресов. Правило охватит поддомены и найденные адреса."))
                .font(.caption)
                .fixedSize(horizontal: false, vertical: true)
            if draft != nil {
                Text(tr("Примените черновик правил, чтобы проверить, как открывается сайт."))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let status = bulkLookupStatus {
                Text(status).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let issue { Label(issue, systemImage: "info.circle").font(.callout).foregroundStyle(.secondary) }
        }
    }

    @ViewBuilder private var siteListActions: some View {
        Button(tr("Найти адреса всех сайтов"), systemImage: "magnifyingglass", action: lookupAllSites)
            .disabled(model.busy || websiteDiscovery.isBusy || searchableSites.isEmpty)
        Button(tr("Вставить список…"), systemImage: "list.bullet.clipboard") { insertingDomains = true }
            .disabled(model.busy || rules.count >= VPNRouteRule.limit)
    }

    private var bulkLookupStatus: String? {
        let results = websiteDiscovery.results(for: bulkLookupSites)
        guard !results.isEmpty else { return nil }
        let failed = results.filter { $0 == .failed }.count
        let checked = results.filter { result in
            if case .found = result { return true }
            return false
        }.count
        if failed > 0 {
            return tr("Проверено сайтов: \(checked) из \(results.count). Ошибок: \(failed).")
        }
        return tr("Проверено сайтов: \(checked) из \(results.count).")
    }

    private func lookupAllSites() {
        guard !model.busy, !websiteDiscovery.isBusy else { return }
        let sites = searchableSites
        bulkLookupSites = Set(sites.map(\.id))
        for rule in sites { enqueueLookup(for: rule, expand: false) }
    }

    private struct SiteGroup: Identifiable {
        let rule: VPNRouteRule
        let corrections: [SiteGroup]
        var id: UUID { rule.id }

        func matchesSearch(_ query: String) -> Bool {
            rule.matchesSearch(query) || corrections.contains { $0.matchesSearch(query) }
        }
    }

    private func siteGroups(matching query: String) -> [SiteGroup] {
        let sorted = VPNRouteRule.newestFirst(rules.filter { $0.field == .domainSuffix })
        let byID = Dictionary(sorted.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var parent = [UUID: UUID]()
        for rule in sorted {
            guard let site = rule.serviceDomain else { continue }
            if let source = rule.serviceRuleID {
                if source != rule.id, byID[source]?.value == site { parent[rule.id] = source }
            } else {
                let candidates = sorted.filter { item in
                    item.value == site && item.id != rule.id && item.serviceDomain == nil &&
                        (item.routingApp == nil || item.routingApp == rule.routingApp)
                }
                if candidates.count == 1 { parent[rule.id] = candidates.first?.id }
            }
        }

        func root(of id: UUID) -> UUID? {
            var current = id
            var visited: Set<UUID> = [id]
            while let next = parent[current] {
                guard visited.insert(next).inserted else { return nil }
                current = next
            }
            return current
        }

        var children = [UUID: [VPNRouteRule]]()
        var roots = [UUID: UUID]()
        for item in sorted {
            roots[item.id] = root(of: item.id)
            if roots[item.id] != nil, let parentID = parent[item.id] {
                children[parentID, default: []].append(item)
            }
        }
        func group(_ rule: VPNRouteRule) -> SiteGroup {
            SiteGroup(rule: rule, corrections: children[rule.id, default: []].map(group))
        }
        var shown = Set<UUID>()
        // The most recent entry determines where the whole group appears.
        return sorted.compactMap { item in
            let id = roots[item.id] ?? item.id
            guard shown.insert(id).inserted, let rule = byID[id] else { return nil }
            let result = group(rule)
            return result.matchesSearch(query) ? result : nil
        }
    }

    private func siteRow(_ group: SiteGroup) -> AnyView {
        let rule = group.rule
        let name = rule.value
        let expanded = expandedSites.contains(rule.id)
        let addresses = Set(rule.relatedDomains).union(group.corrections.map { $0.rule.value }).count
        return AnyView(VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .top, spacing: 8) {
                Button {
                    if expanded { expandedSites.remove(rule.id) }
                    else { expandedSites.insert(rule.id) }
                } label: {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Image(systemName: expanded ? "chevron.down" : "chevron.forward")
                            .font(.caption.weight(.semibold)).frame(width: 12).accessibilityHidden(true)
                        siteLabel(rule, addresses: addresses)
                    }
                    .frame(maxWidth: .infinity, minHeight: 24, alignment: .leading)
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityValue(expanded ? tr("Развёрнуто") : tr("Свёрнуто"))
                .help(name)
                .contextMenu {
                    Button(tr("Подробности правила"), systemImage: "slider.horizontal.3") { detail = rule }
                    Button(tr("Записать соединения…"), systemImage: "waveform") { serviceRule = rule }.disabled(draft != nil)
                    Button(tr("Проверить доступность"), systemImage: "network") { onCheckDomain(name) }
                }
                .accessibilityAction(named: Text(tr("Проверить доступность"))) { onCheckDomain(name) }
                siteActions(rule)
            }
            HStack {
                Button(tr("Прогноз маршрута…")) { sitePreview = SitePreview(rule: rule, rules: rules) }
                    .accessibilityLabel(tr("Прогноз маршрута для \(name)"))
                if rule.routingApp == nil {
                    Button(tr("Уточнить приложение…")) { detail = rule }
                        .accessibilityLabel(tr("Уточнить приложение для \(name)"))
                }
            }
            .buttonStyle(.link)
            .padding(.leading, 18)
            if expanded {
                VStack(alignment: .leading, spacing: 7) {
                    if !group.corrections.isEmpty {
                        Text(tr("Отдельные правила для адресов")).font(.caption.weight(.semibold))
                        ForEach(group.corrections) { correction in
                            siteRow(correction)
                        }
                    }
                    VPNRuleDomainCoverage(rule: rule)
                    if rule.supportsWebsiteLookup {
                        WebsiteLookupStatus(result: websiteDiscovery.result(for: rule)) { enqueueLookup(for: rule) }
                            .font(.caption)
                    }
                }
                .padding(.leading, 18)
                .padding(.bottom, 4)
            }
        })
    }

    private func siteActions(_ rule: VPNRouteRule) -> some View {
        let name = rule.value
        return HStack(spacing: 7) {
            VPNRuleServerMenu(model: model, rule: rule, name: name) { assign($0, to: rule) }
            Button(tr("Записать соединения…"), systemImage: "waveform") { serviceRule = rule }
                .labelStyle(.iconOnly)
                .accessibilityLabel(tr("Записать соединения сайта \(name)"))
                .help(draft != nil ? tr("Сначала примените или отмените черновик правил.") : tr("Записать соединения сайта \(name)"))
                .disabled(draft != nil)
            Button(tr("Подробности правила"), systemImage: "slider.horizontal.3") { detail = rule }
                .labelStyle(.iconOnly)
                .accessibilityLabel(tr("Подробности правила для \(name)"))
                .help(tr("Подробности правила"))
            removeButton(rule, name: name)
        }
        .buttonStyle(.borderless)
        .frame(minHeight: 24)
    }

    private func siteLabel(_ rule: VPNRouteRule, addresses: Int) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Label(rule.value, systemImage: rule.serviceDomain == nil ? "globe" : "link")
                .font(.callout.weight(.medium))
                .lineLimit(1).truncationMode(.middle)
            if addresses > 0 {
                Text(tr("Связанные адреса: \(addresses)"))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if !rule.isEnabled { Text(tr("Выключено")).font(.caption).foregroundStyle(.secondary) }
            VPNRuleApplicationStatus(model: model, rule: rule)
            if let server = model.failedHTTPSProbeServer(for: rule) { VPNFailedHTTPSProbeLabel(server: server) }
            if rule.routingApp != nil || rule.routingCIDR != nil || rule.ports != nil || rule.network != nil {
                Text(rule.conditionsTitle).font(.caption).foregroundStyle(.secondary)
            }
            if let id = rule.serverID, model.serverGroups.contains(where: { $0.id == id }) {
                VPNGroupStatusView(model: model, groupID: id)
            }
        }
    }

    private func ruleRow(_ rule: VPNRouteRule, name: String, icon: Image) -> some View {
        HStack(spacing: 9) {
            Button { detail = rule } label: {
                HStack {
                    icon.resizable().scaledToFit().frame(width: 20, height: 20)
                    VStack(alignment: .leading) {
                        Text(name).lineLimit(1).truncationMode(.middle)
                        if !rule.isEnabled { Text(tr("Выключено")).font(.caption) }
                        VPNRuleApplicationStatus(model: model, rule: rule)
                        if let server = model.failedHTTPSProbeServer(for: rule) {
                            VPNFailedHTTPSProbeLabel(server: server)
                        }
                        if rule.appPath != nil || rule.site != nil || rule.cidr != nil || rule.ports != nil || rule.network != nil {
                            Text(rule.conditionsTitle).font(.caption).foregroundStyle(.secondary)
                        }
                        if let id = rule.serverID, model.serverGroups.contains(where: { $0.id == id }) {
                            VPNGroupStatusView(model: model, groupID: id)
                        }
                    }
                    Spacer(minLength: 0)
                }.contentShape(.rect)
            }.buttonStyle(.plain)
            if let path = rule.routingApp {
                ViewThatFits(in: .horizontal) {
                    HStack { applicationRouteActions(rule, name: name, path: path) }.fixedSize()
                    VStack(alignment: .trailing, spacing: 5) { applicationRouteActions(rule, name: name, path: path) }
                }
            } else {
                Button { serviceRule = rule } label: { Image(systemName: "waveform") }
                    .buttonStyle(.borderless)
                    .help(tr("Записать соединения…")).accessibilityLabel(tr("Записать соединения для \(name)"))
                    .disabled(draft != nil)
                VPNRuleServerMenu(model: model, rule: rule, name: name) { assign($0, to: rule) }
            }
            removeButton(rule, name: name)
        }
        .frame(minHeight: 26)
        .contentShape(.rect)
    }

    private func removeButton(_ rule: VPNRouteRule, name: String) -> some View {
        Button { stage(rules.filter { $0.id != rule.id }) } label: { Image(systemName: "minus.circle") }
            .buttonStyle(.borderless)
            .accessibilityLabel(tr("Удалить правило для \(name)"))
            .help(tr("Удалить правило"))
            .disabled(model.busy)
    }

    @ViewBuilder private func applicationRouteActions(_ rule: VPNRouteRule, name: String, path: String) -> some View {
        VPNRuleServerMenu(model: model, rule: rule, name: name) { assign($0, to: rule) }
        VPNAppRouteCheckButton(appName: VPNApplicationPresentation(path: path).name, hasDraft: draft != nil) {
            serviceRule = rule
        }
    }

    private func assign(_ id: String?, to rule: VPNRouteRule) {
        guard let index = rules.firstIndex(where: { $0.id == rule.id }) else { return }
        var updated = rules
        updated[index].action = .server
        updated[index].serverID = id
        stage(updated)
        if !updated[index].sameWebsiteLookup(as: rule), let result = websiteDiscovery.result(for: rule), result != .skipped {
            enqueueLookup(for: updated[index], page: websiteDiscovery.page(for: rule))
        }
    }

    private func proposedSite() -> VPNRouteRule? {
        let raw = site.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let domain = VPNDomainBatch.domain(raw) else {
            issue = tr("Введите домен или адрес сайта, например example.org.")
            return nil
        }
        var rule = VPNRouteRule(field: .domainSuffix, value: domain, action: .server, serverID: siteServerID,
                                lookupPage: VPNDomainBatch.page(for: raw))
        rule.appPath = siteApp
        return rule
    }

    private func previewSite() {
        guard let rule = proposedSite() else { return }
        do {
            let proposed = VPNDomainBatch.adding(try rule.normalized(), to: rules)
            guard proposed != rules else {
                issue = tr("Такое правило уже есть в списке.")
                return
            }
            guard proposed.count <= VPNRouteRule.limit else {
                issue = tr("В одном списке может быть до 256 правил.")
                return
            }
            issue = nil
            sitePreview = SitePreview(rule: rule, rules: proposed)
        } catch { issue = error.localizedDescription }
    }

    private func addSite() {
        guard let rule = proposedSite() else { return }
        if add(rule), let added = rules.first(where: { $0.id == rule.id }) {
            site = ""
            siteServerID = nil
            siteApp = nil
            enqueueLookup(for: added, page: rule.lookupPage)
        }
    }

    private func enqueueLookup(for rule: VPNRouteRule, page: URL? = nil, expand: Bool = true) {
        guard rule.supportsWebsiteLookup else { return }
        if expand { expandedSites.insert(rule.id) }
        websiteDiscovery.enqueue(rule, page: page, model: model, current: { rules.first { $0.id == rule.id } }) { updated in
            guard let index = rules.firstIndex(where: { $0.id == updated.id }) else { return }
            var latest = rules
            latest[index] = updated
            stage(latest)
        }
    }

    private func add(_ input: VPNRouteRule) -> Bool {
        guard !model.busy else { return false }
        let rule: VPNRouteRule
        do { rule = try input.normalized() }
        catch { issue = error.localizedDescription; return false }
        let updated = VPNDomainBatch.adding(rule, to: rules)
        guard updated.count <= VPNRouteRule.limit else {
            issue = tr("В одном списке может быть до 256 правил.")
            return false
        }
        guard updated != rules else {
            issue = tr("Такое правило уже есть в списке.")
            return false
        }
        stage(updated)
        if !rule.relatedDomains.isEmpty { expandedSites.insert(rule.id) }
        search = ""
        return true
    }

    private func stage(_ rules: [VPNRouteRule]) {
        let original = draft?.original ?? model.routes
        draft = rules == original ? nil : VPNRuleDraft(original: original, rules: rules)
        issue = nil
    }
}

struct VPNAppRouteCheckButton: View {
    let appName: String
    let hasDraft: Bool
    let action: () -> Void

    var body: some View {
        Button(tr("Записать соединения…"), systemImage: "waveform", action: action)
            .buttonStyle(.borderless)
            .accessibilityLabel(tr("Записать соединения приложения \(appName)"))
            .help(hasDraft ? tr("Сначала примените или отмените черновик правил.")
                  : tr("После начала записи откройте приложение и повторите нужное действие."))
            .disabled(hasDraft)
    }
}

struct VPNRuleServerMenu: View {
    @ObservedObject var model: VPNModel
    let rule: VPNRouteRule
    let name: String
    let select: (String?) -> Void

    var body: some View {
        let primaryID = model.observedPrimaryNode?.id ?? (model.selectsServerAutomatically ? nil : model.selectedNodeID)
        let selectedID = rule.serverID ?? primaryID
        let hasServer = rule.serverID.map(model.hasRouteServer) ?? true
        let selectedResult = rule.action == .server && hasServer ? model.latestProbeResult(for: selectedID) : nil
        let selectedName = model.routeDestinationName(rule)
        Menu {
            Button(title(tr("Основной сервер"), with: model.latestProbeResult(for: primaryID))) { select(nil) }
            if !model.serverGroups.isEmpty {
                Menu(tr("Группы серверов")) {
                    ForEach(model.serverGroups) { group in Button(group.name) { select(group.id) } }
                }
            }
            ForEach(model.profiles) { profile in
                Menu(profile.displayName) {
                    ForEach(profile.nodes.filter { !$0.usesHapp }) { node in
                        Button(title(model.routeNodeName(node.id) ?? tr("Сервер"), with: model.latestProbeResult(for: node.id))) {
                            select(node.id)
                        }
                    }
                }
            }
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(selectedName).lineLimit(1).truncationMode(.middle)
                if let selectedResult {
                    Text(selectedResult.httpsSummary).font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: 180)
        .accessibilityLabel(tr("Сервер для правила") + " " + name)
        .accessibilityValue([selectedName, selectedResult?.httpsSummary].compactMap { $0 }.joined(separator: ", "))
        .disabled(model.busy)
    }

    private func title(_ name: String, with result: VPNTestResult?) -> String {
        guard let result else { return name }
        return name + " · " + result.httpsSummary
    }
}

struct VPNFailedHTTPSProbeLabel: View {
    let server: String

    var body: some View {
        Label(tr("При последней проверке через «\(server)» тестовая страница не открылась по HTTPS."),
              systemImage: "exclamationmark.triangle")
            .font(.caption)
            .fixedSize(horizontal: false, vertical: true)
    }
}

struct VPNApplicationPresentation {
    let name: String
    private let app: URL
    var icon: NSImage { NSWorkspace.shared.icon(forFile: app.path) }

    init(path: String) {
        let file = URL(fileURLWithPath: path)
        let components = file.pathComponents
        app = components.firstIndex { $0.lowercased().hasSuffix(".app") }.map {
            URL(fileURLWithPath: NSString.path(withComponents: Array(components[...$0])), isDirectory: true)
        } ?? file
        let bundle = Bundle(url: app)
        name = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? app.deletingPathExtension().lastPathComponent
    }
}

extension VPNRouteRule {
    func matchesSearch(_ query: String) -> Bool {
        query.isEmpty || value.localizedStandardContains(query) ||
            relatedDomains.contains { $0.localizedStandardContains(query) } ||
            field == .processPath && VPNApplicationPresentation(path: value).name.localizedStandardContains(query)
    }
}

struct VPNProblemLine: View {
    @ObservedObject var model: VPNModel
    var body: some View {
        if let message = model.problem {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle")
                Text(tr(verbatim: message))
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 2)
                if model.loaded {
                    Button { model.problem = nil } label: { Image(systemName: "xmark") }
                        .buttonStyle(.plain)
                        .accessibilityLabel(tr("Скрыть сообщение"))
                }
            }
            .font(.callout)
            .accessibilityElement(children: .contain)
        }
    }
}
