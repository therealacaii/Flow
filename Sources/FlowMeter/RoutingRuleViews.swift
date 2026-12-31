import AppKit
import Combine
import SwiftUI
import UniformTypeIdentifiers

extension VPNRouteRule {
    var conditionsTitle: String {
        var labels: [String] = []
        if let domain = routingDomain { labels.append(domainIsExact == true ? domain : "*." + domain) }
        if let app = routingApp { labels.append(URL(filePath: app).deletingPathExtension().lastPathComponent) }
        if let ip = routingCIDR { labels.append(ip) }
        if let ports { labels.append(tr("порт \(ports)")) }
        if let network { labels.append(network.rawValue.uppercased()) }
        return labels.joined(separator: " · ")
    }
}

private extension VPNRouteRule {
    var catalogOnly: Self {
        var catalogOnly = self
        catalogOnly.additionalHosts = nil
        catalogOnly.discoveredHosts = nil
        return catalogOnly
    }

    var catalogMembers: [VPNServiceDomains.Member] { catalogOnly.relatedMembers }
}

@MainActor final class WebsiteDraftLookups: ObservableObject {
    enum Result: Equatable {
        case searching, found(Int), failed, skipped
    }

    private struct Entry {
        let rule: VPNRouteRule
        let page: URL?
        let token: UUID
        var result: Result
    }

    private let lookup = WebsiteRuleLookup()
    private var idleObserver: AnyCancellable?
    @Published private var entries: [UUID: Entry] = [:]

    init() {
        idleObserver = lookup.$isBusy.sink { [weak self] busy in
            if !busy { Task { @MainActor [weak self] in self?.finishUnanswered() } }
        }
    }

    var isBusy: Bool { entries.values.contains { $0.result == .searching } }

    func result(for rule: VPNRouteRule) -> Result? {
        guard let entry = entries[rule.id], rule.sameWebsiteLookup(as: entry.rule) else { return nil }
        return entry.result
    }

    func results(for ids: Set<UUID>) -> [Result] {
        ids.compactMap { entries[$0]?.result }
    }

    func page(for rule: VPNRouteRule) -> URL? {
        guard let entry = entries[rule.id], entry.rule.routingDomain == rule.routingDomain else { return nil }
        return entry.page
    }

    func enqueue(_ rule: VPNRouteRule, page: URL?, model: VPNModel,
                 current: @escaping @MainActor () -> VPNRouteRule?,
                 merge: @escaping @MainActor (VPNRouteRule) -> Void) {
        guard rule.supportsWebsiteLookup, VPNDomainBatch.page(for: rule.value) != nil,
              result(for: rule) != .searching else { return }
        let page = page ?? self.page(for: rule)
        let token = UUID()
        entries[rule.id] = Entry(rule: rule, page: page, token: token, result: .searching)
        lookup.enqueue(rule, page: page, model: model) { [weak self] request, hosts in
            guard let self, self.entries[request.id]?.token == token else { return }
            guard let latest = current(), latest.id == request.id, latest.sameWebsiteLookup(as: request) else {
                self.entries.removeValue(forKey: request.id)
                return
            }
            let updated = latest.includingDiscoveredHosts(hosts)
            let added = Set(updated.discoveredHosts ?? []).subtracting(latest.discoveredHosts ?? [])
            self.entries[request.id]?.result = .found(added.count)
            if updated != latest { merge(updated) }
        }
    }

    func skip() {
        lookup.cancel()
        for id in Array(entries.keys) where entries[id]?.result == .searching {
            entries[id]?.result = .skipped
        }
    }

    func reset() {
        lookup.cancel()
        entries.removeAll()
    }

    private func finishUnanswered() {
        guard !lookup.isBusy else { return }
        for id in Array(entries.keys) where entries[id]?.result == .searching {
            entries[id]?.result = .failed
        }
    }
}

struct WebsiteLookupStatus: View {
    let result: WebsiteDraftLookups.Result?
    let retry: () -> Void

    var body: some View {
        switch result {
        case .searching:
            ProgressView(tr("Ищем связанные адреса…")).controlSize(.small)
        case .failed:
            Text(tr("Не удалось найти связанные адреса.")).foregroundStyle(.secondary)
            Button(tr("Повторить поиск"), action: retry)
        case .found(let count) where count == 0:
            Text(tr("Новых связанных адресов нет.")).foregroundStyle(.secondary)
            Button(tr("Поискать снова"), action: retry)
        case .found:
            Button(tr("Поискать снова"), action: retry)
        default:
            Button(tr("Найти связанные адреса"), action: retry)
        }
    }
}

struct WebsiteLookupProgress: View {
    let skip: () -> Void

    var body: some View {
        HStack {
            ProgressView(tr("Ищем связанные адреса…")).controlSize(.small)
            Spacer(minLength: 8)
            Button(tr("Остановить поиск"), action: skip)
        }
        .font(.callout)
    }
}

struct VPNRuleDomainCoverage: View {
    let rule: VPNRouteRule

    var body: some View {
        if rule.routingDomain != nil {
            VStack(alignment: .leading, spacing: 5) {
                Text(rule.domainIsExact == true ? tr("Правило охватывает только этот хост.")
                     : tr("Правило охватывает этот сайт и его поддомены."))
                    .font(.caption).foregroundStyle(.secondary)
                if let manual = rule.additionalHosts, !manual.isEmpty, rule.domainIsExact != true, rule.routingCIDR == nil {
                    Text(tr("Добавлены вручную")).font(.caption.weight(.semibold))
                    ForEach(manual, id: \.self) { host in
                        memberRow(host, includesSubdomains: false)
                    }
                }
                if let found = rule.discoveredHosts, !found.isEmpty, rule.domainIsExact != true, rule.routingCIDR == nil {
                    Text(tr("Найдены на странице сайта")).font(.caption.weight(.semibold))
                    ForEach(found, id: \.self) { host in
                        memberRow(host, includesSubdomains: false)
                    }
                }
                let catalog = rule.catalogMembers
                if !catalog.isEmpty {
                    Text(tr("Из каталога Flow")).font(.caption.weight(.semibold))
                    ForEach(catalog, id: \.host) { member in
                        memberRow(member.host, includesSubdomains: member.includesSubdomains)
                    }
                }
                if !rule.relatedMembers.isEmpty {
                    Text(tr("Связанные адреса используют это правило на его позиции в списке. Для адреса с отдельным правилом действует обычный порядок."))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func memberRow(_ host: String, includesSubdomains: Bool) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Label(host, systemImage: "link").font(.callout)
                .textSelection(.enabled)
            Text(includesSubdomains ? tr("Включая поддомены") : tr("Только этот хост"))
                .font(.caption).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

struct RuleAppPicker: View {
    @Binding var path: String?
    var required = false
    @State private var choosing = false
    var body: some View {
        HStack {
            if let path {
                let app = VPNApplicationPresentation(path: path)
                Image(nsImage: app.icon).resizable().frame(width: 18, height: 18).accessibilityHidden(true)
                Text(app.name).lineLimit(1).truncationMode(.middle)
            }
            Button(path == nil ? tr("Выбрать приложение…") : tr("Заменить…")) { choosing = true }
            if path != nil && !required {
                Button { path = nil } label: { Image(systemName: "xmark.circle") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(tr("Любое приложение"))
                    .help(tr("Любое приложение"))
            }
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.applicationBundle]) { result in
            guard case .success(let url) = result else { return }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            if Bundle(url: url)?.executableURL != nil { path = url.standardizedFileURL.path }
        }
    }
}

private func optionalText(_ binding: Binding<String?>) -> Binding<String> {
    Binding(get: { binding.wrappedValue ?? "" }, set: { binding.wrappedValue = $0.isEmpty ? nil : $0 })
}

struct RoutingRuleDetails: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var model: VPNModel
    @State private var draft: VPNRouteRule
    @State private var additionalHostText: String
    @State private var issue: String?
    @State private var automaticLookup = true
    @State private var discoveredFor: String?
    @StateObject private var discovery = WebsiteDraftLookups()
    private let original: VPNRouteRule
    private let requiresWebsiteLookup: Bool
    let save: (VPNRouteRule) -> Void

    init(rule: VPNRouteRule, model: VPNModel, requiresWebsiteLookup: Bool = false,
         save: @escaping (VPNRouteRule) -> Void) {
        self.model = model
        self.original = rule
        self.requiresWebsiteLookup = requiresWebsiteLookup
        _draft = State(initialValue: rule)
        _discoveredFor = State(initialValue: rule.routingDomain.flatMap(VPNDomainBatch.domain))
        _additionalHostText = State(initialValue: (rule.additionalHosts ?? []).joined(separator: "\n"))
        self.save = save
    }

    private var hasDomain: Bool { draft.routingDomain?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false }
    private var hasCIDR: Bool { draft.routingCIDR?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false }
    private var allowsAdditionalHosts: Bool { hasDomain && draft.domainIsExact != true && !hasCIDR }
    private var matchesDiscoveredDomain: Bool { draft.routingDomain.flatMap(VPNDomainBatch.domain) == discoveredFor }

    private var enteredHosts: [String] {
        additionalHostText.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(tr("Подробности правила")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
            ScrollView {
                Form {
                    VPNRuleApplicationStatus(model: model, rule: draft)
                    Toggle(tr("Правило включено"), isOn: Binding(get: { draft.isEnabled }, set: { draft.disabled = $0 ? nil : true }))
                    Section(tr("Условия соединения")) {
                        if draft.field == .domainSuffix {
                            TextField(tr("Сайт"), text: $draft.value, prompt: Text("example.org"))
                        } else {
                            TextField(tr("Сайт"), text: optionalText($draft.site), prompt: Text(tr("Любой сайт")))
                        }
                        if hasDomain {
                            Toggle(tr("Только этот хост"), isOn: Binding(get: { draft.domainIsExact == true }, set: { draft.domainIsExact = $0 ? true : nil }))
                        }
                        LabeledContent(tr("Приложение")) {
                            if draft.field == .processPath {
                                RuleAppPicker(path: Binding(get: { draft.value.isEmpty ? nil : draft.value }, set: { draft.value = $0 ?? "" }), required: true)
                            } else { RuleAppPicker(path: $draft.appPath) }
                        }
                        if draft.field == .ipCIDR { TextField(tr("IP-сеть (CIDR)"), text: $draft.value) }
                        else { TextField(tr("IP-сеть (CIDR)"), text: optionalText($draft.cidr), prompt: Text(tr("Любая сеть"))) }
                        TextField(tr("Порт или диапазон"), text: optionalText($draft.ports), prompt: Text("8000–8100"))
                        Picker(tr("Протокол"), selection: $draft.network) {
                            Text(tr("Любой")).tag(Optional<RoutingNetwork>.none)
                            ForEach(RoutingNetwork.allCases, id: \.self) { Text($0.rawValue.uppercased()).tag(Optional($0)) }
                        }
                    }
                    Picker(tr("Действие"), selection: $draft.action) {
                        Text(tr("Через сервер")).tag(VPNRouteAction.server)
                        Text(tr("Напрямую")).tag(VPNRouteAction.direct)
                        Text(tr("Блокировать")).tag(VPNRouteAction.block)
                    }
                    if draft.action == .server {
                        LabeledContent(tr("Сервер")) {
                            VPNRuleServerMenu(model: model, rule: draft, name: draft.conditionsTitle) { draft.serverID = $0 }
                        }
                    }
                    additionalHostsSection
                    discoverySection
                }
                .formStyle(.grouped)
                .disabled(discovery.isBusy)
            }
            if let issue { Text(issue).font(.callout).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if discovery.isBusy {
                    ProgressView(tr("Ищем связанные адреса…")).controlSize(.small)
                    Button(tr("Остановить поиск"), action: discovery.skip)
                }
                Spacer()
                Button(tr("Отмена")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Готово"), action: finish)
                    .keyboardShortcut(.defaultAction)
                    .disabled(discovery.isBusy)
            }
        }
        .padding(20)
        .frame(width: 484, height: 460)
        .onDisappear(perform: discovery.reset)
    }

    private func normalizedDraft() throws -> VPNRouteRule {
        var edited = draft
        edited.additionalHosts = allowsAdditionalHosts && !enteredHosts.isEmpty ? enteredHosts : nil
        if !allowsAdditionalHosts || !matchesDiscoveredDomain { edited.discoveredHosts = nil }
        return try edited.normalized()
    }

    private func finish() {
        do {
            let clean = try normalizedDraft()
            if automaticLookup && needsLookup(clean) {
                lookup(clean)
            } else {
                save(clean)
                dismiss()
            }
        } catch { issue = error.localizedDescription }
    }

    private func needsLookup(_ rule: VPNRouteRule) -> Bool {
        rule.supportsWebsiteLookup && (requiresWebsiteLookup || !rule.sameWebsiteLookup(as: original)) && discovery.result(for: rule) == nil
    }

    private func lookup(_ rule: VPNRouteRule) {
        guard !discovery.isBusy else { return }
        let page = draft.routingDomain.flatMap(VPNDomainBatch.page)
        issue = nil
        discovery.enqueue(rule, page: page, model: model, current: { try? normalizedDraft() }) { updated in
            discoveredFor = updated.routingDomain.flatMap(VPNDomainBatch.domain)
            draft.discoveredHosts = updated.discoveredHosts
        }
    }

    @ViewBuilder private var discoverySection: some View {
        if allowsAdditionalHosts && (draft.supportsWebsiteLookup || draft.discoveredHosts?.isEmpty == false && matchesDiscoveredDomain) {
            Section(tr("Найдены на странице сайта")) {
                if matchesDiscoveredDomain, let hosts = draft.discoveredHosts {
                    ForEach(hosts, id: \.self) { host in
                        HStack {
                            Text(host).textSelection(.enabled)
                            Spacer(minLength: 6)
                            Button(role: .destructive) {
                                draft.discoveredHosts?.removeAll { $0 == host }
                                if draft.discoveredHosts?.isEmpty == true { draft.discoveredHosts = nil }
                            } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless)
                            .accessibilityLabel(tr("Убрать найденный адрес \(host)"))
                        }
                    }
                }
                if let clean = try? normalizedDraft(), clean.supportsWebsiteLookup {
                    if needsLookup(clean) {
                        Toggle(tr("Искать адреса для сайта"), isOn: $automaticLookup)
                    }
                    WebsiteLookupStatus(result: discovery.result(for: clean)) { lookup(clean) }
                }
            }
        }
    }

    @ViewBuilder private var additionalHostsSection: some View {
        if allowsAdditionalHosts {
            Section(tr("Дополнительные точные адреса")) {
                TextEditor(text: $additionalHostText)
                    .font(.system(.body, design: .monospaced))
                    .flowScrollGutter()
                    .frame(height: 78)
                    .overlay { RoundedRectangle(cornerRadius: 4).strokeBorder(.separator).allowsHitTesting(false) }
                    .accessibilityLabel(tr("Дополнительные точные адреса"))
                    .onChange(of: additionalHostText) { issue = nil }
                Text(tr("По одному адресу в строке, например media.example.net. Каждый адрес использует действие и условия этого правила."))
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let domain = draft.routingDomain, !VPNServiceDomains.automaticMembers(for: domain).isEmpty {
                Section(tr("Из каталога Flow")) {
                    Toggle(tr("Включить известные связанные адреса"), isOn: Binding(
                        get: { !draft.catalogMembers.isEmpty }, set: { draft.includeServiceDomains = $0 }
                    ))
                    if !draft.catalogMembers.isEmpty {
                        VPNRuleDomainCoverage(rule: draft.catalogOnly)
                    }
                }
            }
        } else if hasDomain && hasCIDR {
            Text(enteredHosts.isEmpty ? tr("Условие по IP-сети отключает связанные адреса.")
                 : tr("При сохранении с условием по IP-сети дополнительные адреса будут удалены."))
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        } else if !enteredHosts.isEmpty {
            Text(hasDomain ? tr("В точном режиме дополнительные адреса не сохраняются.")
                 : tr("Без основного домена дополнительные адреса не сохраняются."))
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct RoutingRulesPreviewForm: View {
    @ObservedObject var model: VPNModel
    @ObservedObject private var tunnel: TunnelEngine
    @ObservedObject private var engine: VPNEngine
    let draft: [VPNRouteRule]
    @Environment(\.dismiss) private var dismiss
    @State private var site = ""
    @State private var appPath: String?
    @State private var ip = ""
    @State private var port = ""
    @State private var network: RoutingNetwork?
    @State private var extras = false
    @State private var recording = false

    init(model: VPNModel, draft: [VPNRouteRule], site: String = "", appPath: String? = nil) {
        self.model = model
        self.tunnel = model.tunnel
        self.engine = model.engine
        self.draft = draft
        _site = State(initialValue: site)
        _appPath = State(initialValue: appPath)
    }

    private var input: RoutingRuleInput {
        .init(domain: VPNDomainBatch.domain(site), appPath: appPath, ip: ip.isEmpty ? nil : ip, port: Int(port), network: network)
    }

    private var invalidInput: String? {
        if !site.isEmpty && VPNDomainBatch.domain(site) == nil { return tr("Проверьте домен сайта.") }
        if !ip.isEmpty && (try? TunnelPrefix.address(ip)) == nil { return tr("Введите IP-адрес соединения.") }
        if !port.isEmpty && !(Int(port).map { (1...65535).contains($0) } ?? false) { return tr("Введите порт от 1 до 65535.") }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(tr("Прогноз маршрута")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    Text(tr("Расчёт по правилам не отправляет запросов. Чтобы узнать фактический маршрут, запишите новое соединение."))
                        .font(.callout)
                    TextField(tr("Сайт"), text: $site, prompt: Text("example.org"))
                    LabeledContent(tr("Приложение")) { RuleAppPicker(path: $appPath) }
                    DisclosureGroup(tr("IP, порт и протокол"), isExpanded: $extras) {
                        VStack(alignment: .leading) {
                            TextField(tr("IP-адрес"), text: $ip)
                            TextField(tr("Порт"), text: $port)
                            Picker(tr("Протокол"), selection: $network) {
                                Text(tr("Неизвестен")).tag(Optional<RoutingNetwork>.none)
                                ForEach(RoutingNetwork.allCases, id: \.self) { Text($0.rawValue.uppercased()).tag(Optional($0)) }
                            }
                        }.padding(.top, 6)
                    }
                    .disclosureGroupStyle(FlowDisclosureStyle())
                    Divider()
                    if let invalidInput { Text(invalidInput) }
                    else if !site.isEmpty || appPath != nil || !ip.isEmpty || !port.isEmpty || network != nil {
                        if let activeSettings = model.observedTunnelSettings {
                            result(tr("По действующим правилам"), rules: model.observedRoutingRules, settings: activeSettings)
                        } else if tunnel.state == .connected {
                            Text(tr("Действующая конфигурация туннеля ещё не подтверждена."))
                                .font(.callout).foregroundStyle(.secondary)
                        } else if engine.state == .connected {
                            result(tr("По действующим правилам"), rules: model.observedRoutingRules, settings: nil)
                        }
                        let settings = model.previewsLocalProxy ? nil : model.tunnelSettings
                        if model.routes != draft {
                            result(tr("По сохранённым правилам"), rules: model.routes, settings: settings)
                            result(tr("По черновику"), rules: draft, settings: settings)
                        } else {
                            result(tr("По сохранённым правилам"), rules: draft, settings: settings)
                        }
                    } else { Text(tr("Укажите сайт или приложение для проверки.")).foregroundStyle(.secondary) }
                    if draft == model.routes, invalidInput == nil, !site.isEmpty || appPath != nil {
                        Button(tr("Записать соединения…"), systemImage: "waveform") { recording = true }
                            .disabled(model.observationEndpoint == nil)
                    }
                    let issues = RoutingRulePreview.conflicts(rules: draft, serverExists: model.hasRouteServer)
                    if !issues.isEmpty {
                        Divider()
                        Text(tr("Конфликты правил")).font(.headline)
                        ForEach(Array(draft.enumerated()), id: \.element.id) { index, rule in
                            if let findings = issues[rule.id] {
                                ForEach(Array(findings.enumerated()), id: \.offset) { _, finding in
                                    Text(explain(finding, index: index, rule: rule)).font(.callout)
                                }
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .textFieldStyle(.roundedBorder)
            Divider()
            HStack { Spacer(); Button(tr("Готово")) { dismiss() }.keyboardShortcut(.cancelAction) }
        }.padding(20).frame(width: 492, height: 435)
        .sheet(isPresented: $recording) {
            ServiceCheckView(model: model, site: input.domain ?? "", applicationPath: appPath)
        }
    }

    private func result(_ title: String, rules: [VPNRouteRule], settings: VPNTunnelSettings?) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.headline)
            let scope = settings == nil ? tr("Для соединений через локальный прокси.") : tr("Для соединений через системный туннель.")
            Text(scope).font(.caption).foregroundStyle(.secondary)
            let coverage = settings.map { RoutingRulePreview.tunnelCoverage(settings: $0, ip: input.ip) } ?? .captured
            if coverage == .outside {
                Text(tr("Напрямую: этот IP-адрес вне сетей туннеля."))
            } else {
                if coverage == .needsIP {
                    Text(tr("Нужен IP-адрес, чтобы определить, захватит ли TUN это соединение. Если захватит:"))
                        .font(.callout).foregroundStyle(.secondary)
                }
                expectedPath(rules, defaultDirect: settings?.defaultDirect == true)
            }
            if let settings,
               VPNTunnelConfig.mayBlockRelatedAddress(settings: settings, routes: rules, flow: input) {
                Text(tr("В туннеле связанный адрес может получить подставной IP (FakeIP). Если исходный IP неизвестен, Flow может заблокировать соединение, потому что не может проверить правило по диапазону. Проверка с введённым IP может показать другой маршрут."))
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder private func expectedPath(_ rules: [VPNRouteRule], defaultDirect: Bool) -> some View {
        switch RoutingRulePreview.evaluate(rules: rules, flow: input) {
            case .matched(let winner):
                Text("\(winner.conditionsTitle) → \(model.routeDestinationName(winner))")
                if let index = rules.firstIndex(where: { $0.id == winner.id }) {
                    Text(tr("Первое совпадение — правило \(index + 1).")).font(.callout).foregroundStyle(.secondary)
                }
            case .uncertain(let rule, let missing):
                Text(tr("Для правила «\(rule.conditionsTitle)» нужны данные: \(missing.joined(separator: ", "))."))
            case .defaultRoute:
                Text(defaultDirect ? tr("Остальной трафик → Напрямую") : tr("Остальной трафик → Основной сервер"))
        }
    }

    private func explain(_ issue: RoutingRulePreview.Conflict, index: Int, rule: VPNRouteRule) -> String {
        let row = index + 1
        switch issue {
        case .missingServer: return tr("Правило \(row): назначенный сервер удалён. Соединения блокируются.")
        case .duplicate(let prior): return tr("Правило \(row) повторяет правило \(prior): \(rule.conditionsTitle).")
        case .shadowed(let prior): return tr("Правило \(prior) перекрывает «\(rule.conditionsTitle)» (правило \(row)).")
        case .intersection(let prior):
            let first = draft[prior - 1]
            return tr("При совпадении «\(first.conditionsTitle)» и «\(rule.conditionsTitle)» победит правило \(prior) → \(model.routeDestinationName(first)). Правило \(row) ведёт через \(model.routeDestinationName(rule)).")
        }
    }
}
