import AppKit
import SwiftUI
import UniformTypeIdentifiers

private enum VPNImportMode: String, CaseIterable {
    case subscription = "Подписка"
    case servers = "Ссылки серверов"
}

enum VPNProfileFile {
    static func decode(_ bytes: Data) throws -> String {
        guard bytes.count <= VPNImport.maxBytes else { throw VPNImportError.tooLarge }
        guard let text = String(data: bytes, encoding: .utf8) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        let trim = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}"))
        let content = text.trimmingCharacters(in: trim)
        guard !content.isEmpty else { throw VPNImportError.emptyList }
        return content
    }

    static func message(for error: Error) -> String? {
        if vpnFileSelectionCancelled(error) { return nil }
        switch error as? VPNImportError {
        case .emptyList: return VPNImportError.emptyList.errorDescription
        case .tooLarge: return tr("Список должен занимать не больше 4 МБ.")
        default: return tr("Выберите доступный файл профиля в UTF-8 размером до 4 МБ.")
        }
    }
}

func vpnFileSelectionCancelled(_ error: Error) -> Bool {
    error is CancellationError || (error as? CocoaError)?.code == .userCancelled
        || (error as? URLError)?.code == .cancelled
}

// Examine only the TLS flag. No connection fields, keys or source links are returned to the view.
func vpnUnverifiedCertificateCount(_ nodes: [VPNNode]) -> Int {
    nodes.reduce(into: 0) { count, node in
        let object = try? JSONSerialization.jsonObject(with: node.outboundJSON) as? [String: Any]
        if let tls = object?["tls"] as? [String: Any], tls["insecure"] as? Bool == true { count += 1 }
    }
}

struct VPNImportForm: View {
    @ObservedObject var model: VPNModel
    @Environment(\.dismiss) private var dismiss
    @State private var mode: VPNImportMode = .subscription
    @State private var name = ""
    @State private var secret = ""
    @State private var selectFile = false
    @State private var readingFile = false
    @State private var importing = false
    @State private var closed = false
    @State private var unverifiedCertificates: Int?
    @State private var localError: String?
    private let maxBytes = VPNImport.maxBytes

    private var waiting: Bool { model.busy || model.savingVault || readingFile || importing }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(model.pending == nil ? tr("Добавить сервер или подписку") : tr("Проверка импорта"))
                .font(.title2.bold()).accessibilityAddTraits(.isHeader)
            if let preview = model.pending {
                Text(preview.displayName).font(.headline)
                if preview.isSubscription {
                    Text(tr("При обновлении передаются те же данные, что и при первой проверке подписки."))
                        .font(.callout).foregroundStyle(.secondary)
                }
                HStack(spacing: 16) {
                    Text(tr("Готово к импорту · \(preview.result.nodes.count)"))
                    if preview.result.skipped > 0 {
                        Text(tr("Пропущено · \(preview.result.skipped)")).foregroundStyle(.secondary)
                    }
                }
                if let summary = preview.result.summary, !summary.details.isEmpty {
                    Text(tr("Получено \(summary.received) · \(summary.details)"))
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let count = unverifiedCertificates, count > 0 {
                    Label(tr("Серверы без проверки TLS-сертификата · \(count)"), systemImage: "exclamationmark.triangle")
                        .font(.callout.weight(.medium))
                }
                if !preview.result.nodes.isEmpty {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 7) {
                            ForEach(preview.result.nodes, id: \.id) { node in
                                HStack {
                                    Text(preview.nodeLabels[node.id] ?? tr("Сервер"))
                                        .lineLimit(1).truncationMode(.middle)
                                    Spacer()
                                    Text(vpnDisplayName(node.protocolName, fallback: tr("Прокси")))
                                        .font(.caption.monospaced()).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    .flowScrollGutter()
                    .frame(maxHeight: 180)
                }
                Text(tr("После сохранения проверьте сервер и охват VPN перед подключением."))
                    .font(.callout)
            } else {
                HStack {
                    Picker(tr("Источник"), selection: Binding(get: { mode }, set: { choice in
                        guard choice != mode else { return }
                        mode = choice
                        secret = ""
                        localError = nil
                        model.problem = nil
                    })) {
                        ForEach(VPNImportMode.allCases, id: \.self) { Text(tr(verbatim: $0.rawValue)).tag($0) }
                    }
                    .pickerStyle(.segmented).labelsHidden()
                    .accessibilityLabel(tr("Источник серверов"))
                    Button(tr("Открыть файл…"), systemImage: "doc") { selectFile = true }
                        .help(tr("Подойдут TXT, JSON, Clash YAML, WireGuard (.conf) и OpenVPN (.ovpn)."))
                }
                .disabled(waiting)
                VStack(alignment: .leading, spacing: 4) {
                    Text(tr("Название списка")).font(.callout.weight(.medium))
                    TextField(tr("Например, «Основной»"), text: $name)
                        .accessibilityLabel(tr("Название списка"))
                        .disabled(waiting)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text(mode == .subscription ? tr("Адрес подписки") : tr("Ссылка сервера"))
                        .font(.callout.weight(.medium))
                    SecureField(mode == .subscription ? "https://…" : tr("Вставьте ссылку"), text: $secret)
                        .accessibilityLabel(mode == .subscription ? tr("Секретный адрес подписки") : tr("Секретная ссылка сервера"))
                        .privacySensitive()
                        .disabled(waiting)
                        .onSubmit { preview(secret) }
                }
                if mode == .servers {
                    Text(tr("Подойдут TXT, JSON, Clash YAML, WireGuard (.conf) и OpenVPN (.ovpn)."))
                        .font(.caption).foregroundStyle(.secondary)
                } else if mode == .subscription {
                    Text(tr("Flow отправит на исходный адрес подписки постоянный ID Flow, тип устройства Mac и версию macOS. Подписки с одинаковыми схемой, хостом и портом используют один ID. Провайдер может учесть Flow как отдельное устройство."))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }

            if let localError { Text(localError).font(.callout) }
            VPNProblemLine(model: model)
            Divider()
            HStack {
                if waiting { ProgressView().controlSize(.small) }
                Spacer()
                Button(tr("Отмена")) { closed = true; model.discardPreview(); dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.savingVault)
                if let preview = model.pending {
                    Button(tr("Сохранить список")) {
                        Task { if await model.commitPreview() { dismiss() } }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(waiting || preview.result.nodes.isEmpty || unverifiedCertificates == nil)
                } else {
                    Button(mode == .subscription ? tr("Проверить подписку") : tr("Проверить ссылку")) { preview(secret) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(waiting || secret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .textFieldStyle(.roundedBorder)
        .padding(22)
        .frame(width: 460)
        .interactiveDismissDisabled(waiting)
        .onDisappear {
            closed = true
            secret = ""
            model.discardPreview()
        }
        .task(id: model.pending != nil) {
            unverifiedCertificates = nil
            guard let nodes = model.pending?.result.nodes else { return }
            let count = await Task.detached(priority: .userInitiated) { vpnUnverifiedCertificateCount(nodes) }.value
            if !Task.isCancelled { unverifiedCertificates = count }
        }
        .fileImporter(isPresented: $selectFile,
                      allowedContentTypes: ["txt", "json", "yaml", "yml", "conf", "ovpn"].compactMap { UTType(filenameExtension: $0) }) { result in
            guard !closed else { return }
            switch result {
            case .success(let url):
                read(url)
            case .failure(let error):
                if let message = VPNProfileFile.message(for: error) { localError = message }
            }
        }
    }

    private func preview(_ raw: String, fromFile: Bool = false) {
        guard !waiting else { return }
        guard !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        guard raw.utf8.count <= maxBytes else {
            localError = tr("Список должен занимать не больше 4 МБ.")
            return
        }
        localError = nil
        model.problem = nil
        let isSubscription = !fromFile && mode == .subscription
        importing = true
        Task {
            await model.preview(raw, name: name, subscription: isSubscription)
            if model.pending != nil { secret = "" }
            importing = false
        }
    }

    private func read(_ url: URL) {
        readingFile = true
        localError = nil
        let limit = maxBytes
        Task {
            do {
                let content = try await Task.detached(priority: .userInitiated) {
                    let access = url.startAccessingSecurityScopedResource()
                    defer { if access { url.stopAccessingSecurityScopedResource() } }
                    let handle = try FileHandle(forReadingFrom: url)
                    defer { try? handle.close() }
                    let bytes = try handle.read(upToCount: limit + 1) ?? Data()
                    return try VPNProfileFile.decode(bytes)
                }.value
                readingFile = false
                guard !closed else { return }
                if mode != .servers { secret = "" }
                mode = .servers
                preview(content, fromFile: true)
            } catch {
                readingFile = false
                guard !closed else { return }
                localError = VPNProfileFile.message(for: error)
            }
        }
    }
}

private extension VPNRouteField {
    var viewTitle: String {
        switch self {
        case .domainSuffix: tr("Домен и поддомены")
        case .ipCIDR: tr("IP-сеть (CIDR)")
        case .processPath: tr("Приложение / процесс")
        }
    }
    var example: String {
        switch self {
        case .domainSuffix: "example.org"
        case .ipCIDR: "203.0.113.0/24"
        case .processPath: "/Applications/App.app"
        }
    }
}

private extension VPNRouteAction {
    var viewTitle: String {
        switch self {
        case .server: tr("Через сервер")
        case .direct: tr("Напрямую")
        case .block: tr("Блокировать")
        }
    }
}

struct VPNSettingsForm: View {
    @ObservedObject var model: VPNModel
    @ObservedObject private var tunnel: TunnelEngine
    let showsProxyPort: Bool
    private let onApply: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var port: String
    @State private var rules: [VPNRouteRule]
    @State private var detail: VPNRouteRule?
    @State private var testingRule: VPNRouteRule?
    @State private var previewing = false
    @State private var original: [VPNRouteRule]
    @State private var initialWebsiteRules: [UUID: VPNRouteRule]
    #if FLOW_PORTABLE_POLICY
    @State private var importCheck: PortableRoutes.ImportCheck?
    #endif
    @State private var removing: UUID?
    @State private var choosingAppFor: UUID?
    @State private var showingAppChooser = false
    @State private var insertingDomains = false
    @State private var search = ""
    @State private var localError: String?
    @StateObject private var websiteDiscovery = WebsiteDraftLookups()
    @State private var reviewedWebsiteRules: [UUID: VPNRouteRule] = [:]
    @State private var automaticWebsiteLookup = true
    @State private var reviewingLookupResults = false

    init(model: VPNModel, showsProxyPort: Bool = false, draft: VPNRuleDraft? = nil, onApply: @escaping () -> Void = {}) {
        self.onApply = onApply
        self.model = model
        self.tunnel = model.tunnel
        self.showsProxyPort = showsProxyPort
        _port = State(initialValue: String(model.port))
        let displayedRules = draft?.rules ?? model.routes
        _rules = State(initialValue: displayedRules)
        _original = State(initialValue: draft?.original ?? model.routes)
        _initialWebsiteRules = State(initialValue: Dictionary(displayedRules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first }))
    }

    var body: some View {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let matches = $rules.filter { $0.wrappedValue.matchesSearch(query) }
        VStack(alignment: .leading, spacing: 12) {
            Text(showsProxyPort ? tr("Правила и порт") : tr("Правила маршрутизации"))
                .font(.title2.bold()).accessibilityAddTraits(.isHeader)
            if showsProxyPort {
                HStack {
                    Text(tr("Порт на этом Mac"))
                    TextField("2080", text: $port)
                        .font(.body.monospacedDigit()).textFieldStyle(.roundedBorder)
                        .frame(width: 76)
                        .accessibilityLabel(tr("Порт локального HTTP и SOCKS5 прокси"))
                }
            }
            Divider()
            HStack {
                Text(tr("Правила")).font(.headline).accessibilityAddTraits(.isHeader)
                Spacer()
                Button(tr("Добавить сайт"), systemImage: "plus") {
                    search = ""
                    rules.append(.init(field: .domainSuffix, value: "", action: .server, createdAt: .now))
                }
                .disabled(websiteDiscovery.isBusy || rules.count >= VPNRouteRule.limit)
                Button(tr("Вставить список…"), systemImage: "list.bullet.clipboard") { insertingDomains = true }
                    .disabled(websiteDiscovery.isBusy || rules.count >= VPNRouteRule.limit)
                Button(tr("Добавить приложение"), systemImage: "app.badge.plus") {
                    choosingAppFor = nil
                    showingAppChooser = true
                }
                .disabled(rules.count >= VPNRouteRule.limit)
            }
            Text(tr("Этот список показывает приоритет. Первое подходящее правило выбирает маршрут. Стрелки меняют порядок обработки."))
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            VPNRulesSearch(text: $search)
            ScrollView {
                VPNRemovedRoutingNotes(notes: model.pendingRemovedRouteNotes)
                if matches.isEmpty {
                    Text(rules.isEmpty ? tr("Дополнительных правил пока нет") : tr("Правила не найдены"))
                        .font(.callout).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 16)
                }
                LazyVStack(spacing: 8) {
                    ForEach(matches, id: \.wrappedValue.id) { $rule in
                        VStack(alignment: .leading, spacing: 7) {
                            HStack(spacing: 6) {
                                Picker(tr("Условие"), selection: $rule.field) {
                                    ForEach(VPNRouteField.allCases, id: \.self) { Text($0.viewTitle).tag($0) }
                                }
                                .labelsHidden()
                                .accessibilityLabel(tr("Условие маршрута"))
                                Spacer()
                                Button { detail = withoutOutdatedAddresses(rule) } label: { Image(systemName: "slider.horizontal.3") }
                                    .accessibilityLabel(tr("Подробности правила"))
                                    .help(tr("Подробности правила"))
                                Button { shift(rule.id, by: -1) } label: { Image(systemName: "arrow.up") }
                                    .disabled(!query.isEmpty || rule.id == rules.first?.id)
                                    .accessibilityLabel(tr("Поднять правило")).help(tr("Выше в списке"))
                                Button { shift(rule.id, by: 1) } label: { Image(systemName: "arrow.down") }
                                    .disabled(!query.isEmpty || rule.id == rules.last?.id)
                                    .accessibilityLabel(tr("Опустить правило")).help(tr("Ниже в списке"))
                                Button { removing = rule.id } label: { Image(systemName: "minus.circle") }
                                    .accessibilityLabel(tr("Удалить правило")).help(tr("Удалить правило"))
                            }
                            HStack {
                                if rule.field == .processPath && rule.value.lowercased().hasSuffix(".app") {
                                    let app = VPNApplicationPresentation(path: rule.value)
                                    HStack(spacing: 7) {
                                        Image(nsImage: app.icon).resizable().scaledToFit().frame(width: 20, height: 20)
                                            .accessibilityHidden(true)
                                        Text(app.name).lineLimit(1).truncationMode(.middle)
                                    }
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                } else {
                                    TextField(rule.field.example, text: $rule.value)
                                        .textFieldStyle(.roundedBorder)
                                        .accessibilityLabel(rule.field.viewTitle)
                                }
                                if rule.field == .processPath {
                                    Button {
                                        choosingAppFor = rule.id
                                        showingAppChooser = true
                                    } label: { Image(systemName: "folder") }
                                    .accessibilityLabel(tr("Выбрать приложение"))
                                    .help(tr("Выбрать приложение вместе с его встроенными помощниками. Для отдельного процесса введите путь к исполняемому файлу."))
                                }
                                Picker(tr("Действие"), selection: $rule.action) {
                                    ForEach(VPNRouteAction.allCases, id: \.self) { Text($0.viewTitle).tag($0) }
                                }
                                .labelsHidden().accessibilityLabel(tr("Действие правила"))
                            }
                            if !rule.isEnabled {
                                Text(tr("Правило выключено")).font(.caption).foregroundStyle(.secondary)
                            }
                            VPNRuleApplicationStatus(model: model, rule: rule)
                            if rule.action == .server {
                                HStack {
                                    VPNRuleServerMenu(model: model, rule: rule, name: rule.value) { id in
                                        if let index = rules.firstIndex(where: { $0.id == rule.id }) { rules[index].serverID = id }
                                    }
                                    if let path = rule.routingApp, !path.isEmpty {
                                        VPNAppRouteCheckButton(appName: VPNApplicationPresentation(path: path).name,
                                                               hasDraft: rules != model.routes) { testingRule = rule }
                                    }
                                }
                            }
                            if rule.supportsWebsiteLookup, let result = websiteDiscovery.result(for: rule) {
                                WebsiteLookupStatus(result: result) { enqueueWebsiteLookup(for: rule) }
                                    .font(.caption)
                            }
                        }
                        .padding(8)
                        .background(.primary.opacity(0.055), in: .rect(cornerRadius: 8))
                    }
                }
            }
            .flowScrollGutter()
            .frame(minHeight: 120, maxHeight: .infinity)
            .disabled(websiteDiscovery.isBusy)
            if rules != model.routes {
                Text(tr("Черновик правил · изменения ещё не сохранены."))
                    .font(.callout).foregroundStyle(.secondary)
                VPNRuleReconnectHint(tunnel: tunnel)
            }
            if websiteDiscovery.isBusy {
                WebsiteLookupProgress(skip: websiteDiscovery.skip)
            } else if rules.contains(where: shouldCheckWebsite) {
                Toggle(tr("Искать связанные адреса при сохранении"), isOn: $automaticWebsiteLookup)
                    .font(.callout)
            } else if reviewingLookupResults {
                Text(tr("Проверьте найденные адреса и сохраните правила."))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if let localError { Text(localError).font(.callout) }
            VPNProblemLine(model: model)
            Divider()
            HStack {
                Button(tr("Проверить правило")) { previewing = true }
                #if FLOW_PORTABLE_POLICY
                PortableRoutesMenu(model: model, draft: $rules, original: original) { incoming, check in
                    importCheck = check
                    websiteDiscovery.reset()
                    reviewedWebsiteRules.removeAll()
                    reviewingLookupResults = false
                    initialWebsiteRules = Dictionary(incoming.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
                    search = ""
                    localError = nil
                    rules = incoming
                }
                .disabled(websiteDiscovery.isBusy)
                #endif
                Spacer()
                if model.savingVault { ProgressView().controlSize(.small) }
                Button(tr("Отмена")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Сохранить")) { save() }.keyboardShortcut(.defaultAction)
                    .disabled(websiteDiscovery.isBusy)
            }
        }
        .disabled(model.savingVault)
        .interactiveDismissDisabled(model.savingVault)
        .padding(22)
        .frame(width: 540, height: 450)
        .sheet(isPresented: $previewing) { RoutingRulesPreviewForm(model: model, draft: rules) }
        .sheet(item: $detail) { rule in
            RoutingRuleDetails(rule: rule, model: model, requiresWebsiteLookup: shouldCheckWebsite(rule)) { replacement in
                if let index = rules.firstIndex(where: { $0.id == rule.id }) {
                    reviewedWebsiteRules[rule.id] = replacement
                    rules[index] = replacement
                }
            }
        }
        .sheet(isPresented: $insertingDomains) {
            VPNDomainBatchForm(model: model, rules: rules) { text, serverID in
                let batch = VPNDomainBatch(text, appendingTo: rules)
                guard batch.added > 0, batch.rules.count <= VPNRouteRule.limit else { return false }
                let incoming = batch.addedRules(targeting: serverID)
                rules += incoming
                search = ""
                for rule in incoming {
                    enqueueWebsiteLookup(for: rule, page: batch.pages[rule.id])
                }
                return true
            }
        }
        .fileImporter(isPresented: $showingAppChooser, allowedContentTypes: [.applicationBundle]) { result in
            if case let .failure(error) = result, !vpnFileSelectionCancelled(error) {
                localError = tr("Не удалось выбрать приложение. Проверьте права доступа и повторите попытку.")
            }
            guard case let .success(url) = result else { return }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            guard Bundle(url: url)?.executableURL != nil else {
                localError = tr("В выбранном приложении не найден исполняемый файл.")
                return
            }
            if let choosingAppFor {
                guard let index = rules.firstIndex(where: { $0.id == choosingAppFor }) else { return }
                rules[index].value = url.path
            } else if rules.count < VPNRouteRule.limit {
                search = ""
                rules = VPNDomainBatch.adding(.init(field: .processPath, value: url.path, action: .server), to: rules)
            }
            localError = nil
        }
        .alert(tr("Удалить это правило?"), isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } }
        ), presenting: removing) { id in
            Button(tr("Удалить"), role: .destructive) { rules.removeAll { $0.id == id } }
            Button(tr("Отмена"), role: .cancel) {}
        }
        .sheet(item: $testingRule) { rule in ServiceCheckView(model: model, rule: rule) }
        .onDisappear(perform: websiteDiscovery.reset)
    }

    private func shift(_ id: UUID, by direction: Int) {
        guard let from = rules.firstIndex(where: { $0.id == id }),
              rules.indices.contains(from + direction) else { return }
        rules.swapAt(from, from + direction)
    }

    private func save() {
        guard !model.savingVault, !websiteDiscovery.isBusy else { return }
        guard original == model.routes else {
            localError = tr("Сохранённые правила изменились. Отмените черновик и внесите правки заново.")
            return
        }
        let trimmed = port.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let number = showsProxyPort ? Int(trimmed) : model.port else {
            localError = tr("Введите номер порта от 1024 до 65535.")
            return
        }
        localError = nil
        do {
            let prepared = try rules.map { rule in
                let clean = try withoutOutdatedAddresses(rule).normalized()
                return (rule: clean, page: rule.routingDomain.flatMap(VPNDomainBatch.page))
            }
            let pending = automaticWebsiteLookup ? prepared.filter { shouldCheckWebsite($0.rule) } : []
            rules = prepared.map(\.rule)
            if !pending.isEmpty {
                reviewingLookupResults = true
                for request in pending { enqueueWebsiteLookup(for: request.rule, page: request.page) }
                return
            }
        } catch {
            localError = error.localizedDescription
            return
        }
        model.problem = nil
        let preparedRules = rules
        Task {
            guard !model.savingVault, rules == preparedRules, original == model.routes else { return }
            #if FLOW_PORTABLE_POLICY
            if let issue = importCheck?.issue(for: preparedRules, scope: model.portableScope, catalog: model.portableCatalog) {
                localError = issue
                return
            }
            #endif
            if await model.updateSettings(port: number, routes: preparedRules) {
                onApply()
                dismiss()
            }
        }
    }

    private func shouldCheckWebsite(_ rule: VPNRouteRule) -> Bool {
        guard let clean = try? withoutOutdatedAddresses(rule).normalized(), clean.supportsWebsiteLookup,
              websiteDiscovery.result(for: clean) == nil else { return false }
        let reviewed = reviewedWebsiteRules[rule.id] ?? initialWebsiteRules[rule.id]
        return reviewed.map { !clean.sameWebsiteLookup(as: $0) } ?? true
    }

    private func withoutOutdatedAddresses(_ rule: VPNRouteRule) -> VPNRouteRule {
        var rule = rule
        let domain = rule.routingDomain.flatMap(VPNDomainBatch.domain)
        let known = reviewedWebsiteRules[rule.id] ?? initialWebsiteRules[rule.id]
        if domain == nil || rule.domainIsExact == true || rule.routingCIDR?.isEmpty == false ||
            (known != nil && known?.routingDomain.flatMap(VPNDomainBatch.domain) != domain && websiteDiscovery.result(for: rule) == nil) {
            rule.discoveredHosts = nil
        }
        return rule
    }

    private func enqueueWebsiteLookup(for rule: VPNRouteRule, page: URL? = nil) {
        websiteDiscovery.enqueue(rule, page: page, model: model, current: { rules.first { $0.id == rule.id } }) { updated in
            if let index = rules.firstIndex(where: { $0.id == updated.id }) {
                reviewedWebsiteRules[updated.id] = updated
                rules[index] = updated
            }
        }
    }
}

struct VPNRulesSearch: View {
    @Binding var text: String

    var body: some View {
        HStack(spacing: 7) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
            TextField(tr("Поиск по приложениям и доменам"), text: $text)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel(tr("Поиск по приложениям и доменам"))
            if !text.isEmpty {
                Button { text = "" } label: { Image(systemName: "xmark.circle.fill") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(tr("Очистить поиск"))
                    .help(tr("Очистить поиск"))
            }
        }
    }
}

extension VPNDomainBatch {
    func addedRules(targeting serverID: String?) -> [VPNRouteRule] {
        rules.suffix(added).map { rule in
            var rule = rule
            rule.serverID = serverID
            return rule
        }
    }
}

struct VPNDomainBatchForm: View {
    @ObservedObject var model: VPNModel
    let rules: [VPNRouteRule]
    let commit: (String, String?) -> Bool
    @Environment(\.dismiss) private var dismiss
    @FocusState private var inputFocused: Bool
    @State private var text = ""
    @State private var saveFailed = false
    @State private var batch: VPNDomainBatch?
    @State private var serverID: String?

    var body: some View {
        let canAdd = batch.map { $0.added > 0 && $0.rules.count <= VPNRouteRule.limit } ?? false
        VStack(alignment: .leading, spacing: 12) {
            Text(tr("Добавить список сайтов")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
            Text(tr("Вставьте домены или ссылки, по одному на строку. Flow использует ссылку, чтобы найти связанные адреса на странице."))
                .font(.callout).foregroundStyle(.secondary)
            TextEditor(text: $text)
                .font(.body.monospaced())
                .flowScrollGutter()
                .frame(height: 150)
                .padding(1)
                .border(.separator)
                .accessibilityLabel(tr("Список доменов или ссылок"))
                .focused($inputFocused)
                .onChange(of: text) { _, value in
                    saveFailed = false
                    batch = value.utf8.count <= 256 * 1024 ? VPNDomainBatch(value, appendingTo: rules) : nil
                }
            LabeledContent(tr("Сервер")) {
                VPNRuleServerMenu(model: model,
                                  rule: .init(field: .domainSuffix, value: "", action: .server, serverID: serverID),
                                  name: tr("Сайты")) { serverID = $0 }
            }
            if let batch, !text.isEmpty {
                if batch.rules.count > VPNRouteRule.limit {
                    Text(tr("В списке правил осталось мест: \(max(0, VPNRouteRule.limit - rules.count))."))
                } else {
                    Text(tr("Будет добавлено: \(batch.added). Повторы: \(batch.duplicates). Некорректные записи: \(batch.invalid)."))
                }
            } else if !text.isEmpty {
                Text(tr("Список слишком большой. Вставьте его несколькими частями."))
            }
            if saveFailed { Text(tr("Не удалось сохранить правила. Закройте форму и повторите попытку.")) }
            Divider()
            HStack {
                Spacer()
                Button(tr("Отмена")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Добавить сайты")) {
                    guard canAdd else { return }
                    if commit(text, serverID) { dismiss() }
                    else { saveFailed = true }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!canAdd)
            }
        }
        .padding(22)
        .frame(width: 480)
        .onAppear { inputFocused = true }
    }
}

struct VPNProfileForm: View {
    @ObservedObject var model: VPNModel
    @ObservedObject private var tunnel: TunnelEngine
    let profile: VPNProfile
    private let hasTunnelServers: Bool
    private let hasMixedSettings: Bool
    @State private var applySharedSettings: Bool
    @State private var settings: VPNServerSettings
    @State private var name: String
    @State private var mtu: String
    @State private var issue: String?
    @Environment(\.dismiss) private var dismiss

    init(model: VPNModel, profile: VPNProfile) {
        self.model = model
        self.tunnel = model.tunnel
        self.profile = profile
        let nodes = profile.nodes.filter { !$0.usesHapp }
        let configurations = nodes.map { node in
            var settings = model.serverSettings(for: node.id, in: profile.id)
            settings.name = nil
            return settings
        }
        let saved = configurations.first ?? .init()
        let mixed = configurations.contains { $0 != saved }
        hasTunnelServers = !nodes.isEmpty
        hasMixedSettings = mixed
        _applySharedSettings = State(initialValue: !mixed)
        _settings = State(initialValue: saved)
        _name = State(initialValue: profile.editableName)
        _mtu = State(initialValue: String(saved.mtu))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(profile.canRefresh ? tr("Редактировать подписку") : tr("Редактировать список"))
                .font(.title2.bold()).accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 4) {
                let title = profile.canRefresh ? tr("Название подписки") : tr("Название списка")
                Text(title).font(.callout.weight(.medium))
                TextField(title, text: $name, prompt: Text(profile.localizedDefaultName))
                    .labelsHidden()
                    .accessibilityLabel(title)
            }
            if hasTunnelServers {
                Divider()
                if hasMixedSettings {
                    Toggle(tr("Установить общие параметры подключения"), isOn: $applySharedSettings)
                }
                connectionOptions
                    .disabled(!applySharedSettings)
            }
            if let issue { Text(issue).font(.callout).foregroundStyle(.red) }
            VPNProblemLine(model: model)
            Divider()
            HStack {
                Spacer()
                if model.savingVault { ProgressView().controlSize(.small) }
                Button(tr("Отмена")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Сохранить"), action: save).keyboardShortcut(.defaultAction)
                    .disabled(model.busy || model.pending != nil)
            }
        }
        .disabled(model.savingVault)
        .interactiveDismissDisabled(model.savingVault)
        .textFieldStyle(.roundedBorder)
        .padding(22)
        .frame(width: 480)
    }

    private var connectionOptions: some View {
        let killSwitchAvailable = settings.tunEnabled && model.tunnelSettings.supportsKillSwitch
        return VStack(alignment: .leading, spacing: 10) {
            Toggle(tr("Системный туннель (TUN)"), isOn: $settings.tunEnabled)
            if settings.tunEnabled {
                Picker(tr("Сетевой стек"), selection: $settings.stack) {
                    ForEach(VPNServerStack.allCases, id: \.self) { stack in
                        Text(stack.title).tag(stack)
                    }
                }
                LabeledContent("MTU") {
                    TextField("MTU", text: $mtu).labelsHidden()
                        .font(.body.monospacedDigit())
                        .frame(width: 90)
                        .accessibilityLabel("MTU")
                }
                Picker(tr("DNS внутри туннеля"), selection: $settings.dns) {
                    ForEach(VPNServerDNS.allCases, id: \.self) { dns in
                        Text(dns.title).tag(dns)
                    }
                }
                Text(tr("При правилах для приложений используется gVisor. DNS в режиме IP-сетей остаётся системным."))
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Text(tr("Серверы списка будут доступны как локальный HTTP/SOCKS5-прокси."))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Toggle("Kill switch", isOn: Binding(
                get: { killSwitchAvailable && settings.killSwitch == true },
                set: { settings.killSwitch = $0 ? true : nil }
            ))
            .disabled(!killSwitchAvailable)
            Text(killSwitchAvailable ? tr("При отказе ядра или одного из двух помощников выбранный трафик блокируется до восстановления VPN или явного отключения.")
                 : tr("Доступен с TUN для отдельных сайтов, приложений или IP-сетей через VPN."))
                .font(.caption).foregroundStyle(.secondary)
            Text(tr("Эти параметры действуют для всех серверов списка."))
                .font(.caption).foregroundStyle(.secondary)
            if tunnel.state == .connected && model.tunnelProfileID == profile.id {
                Text(tunnel.protectionActive ? tr("При сохранении Flow обновит настройки VPN. Изменения MTU и отключение защиты вступят в силу при следующем подключении.") :
                     (settings.tunEnabled ? tr("Изменения сетевых параметров переподключат VPN.") : tr("Сохранение отключит системный VPN.")))
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    private func save() {
        guard !model.savingVault else { return }
        let apply = hasTunnelServers && applySharedSettings
        if settings.tunEnabled && apply {
            guard let value = Int(mtu.trimmingCharacters(in: .whitespacesAndNewlines)),
                  (1280...9000).contains(value) else {
                issue = tr("Введите MTU от 1280 до 9000.")
                return
            }
            settings.mtu = value
        }
        issue = nil
        let submittedName = name
        let submittedSettings = apply ? settings : nil
        Task {
            if await model.updateProfile(name: submittedName, connectionSettings: submittedSettings, profileID: profile.id) {
                dismiss()
            }
        }
    }
}
