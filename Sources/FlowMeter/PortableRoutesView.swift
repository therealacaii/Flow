#if FLOW_PORTABLE_POLICY
import SwiftUI
import UniformTypeIdentifiers

@MainActor
extension VPNModel {
    var portableScope: PortableRoutes.Scope {
        .init(settings: tunnelSettings, localProxy: selectedUsesLocalProxy && previewsLocalProxy,
              selected: selectedNode, automatic: selectsServerAutomatically, tunnel: tunnelNode, proxy: activeNode,
              activeTunnelSettings: observedTunnelSettings, selectedProxy: selectedUsesLocalProxy)
    }

    var portableCatalog: [String: PortableRoutes.Destination] {
        PortableRoutes.Destination.catalog(nodes: profiles.flatMap(\.nodes), groups: serverGroups, label: routeNodeName)
    }
}

private struct RoutesDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    let data: Data

    init(data: Data) { self.data = data }

    init(configuration: ReadConfiguration) throws {
        guard let contents = configuration.file.regularFileContents else { throw CocoaError(.fileReadCorruptFile) }
        data = contents
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        let wrapper = FileWrapper(regularFileWithContents: data)
        wrapper.fileAttributes = [FileAttributeKey.posixPermissions.rawValue: 0o600]
        return wrapper
    }
}

private struct RoutesImport: Identifiable {
    let id = UUID()
    let url: URL
    let draft: [VPNRouteRule]
}

struct PortableRoutesMenu: View {
    @ObservedObject var model: VPNModel
    @Binding var draft: [VPNRouteRule]
    let original: [VPNRouteRule]
    let replace: ([VPNRouteRule], PortableRoutes.ImportCheck) -> Void
    @State private var choosing = false
    @State private var request: RoutesImport?
    @State private var confirmingExport = false
    @State private var exporting = false
    @State private var document: RoutesDocument?
    @State private var issue: String?

    var body: some View {
        Menu {
            Button(tr("Импортировать правила из JSON…")) { choosing = true }
            Button(tr("Экспортировать черновик в JSON…")) { confirmingExport = true }
                .disabled(draft.isEmpty)
        } label: {
            Label(tr("Перенос правил"), systemImage: "square.and.arrow.up.on.square")
                .labelStyle(.iconOnly)
        }
        .fixedSize()
        .help(tr("Перенос правил"))
        .accessibilityLabel(tr("Перенос правил"))
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.json]) { result in
            switch result {
            case .success(let url): request = RoutesImport(url: url, draft: draft)
            case .failure: issue = tr("Не удалось открыть файл. Выберите другой файл JSON.")
            }
        }
        .sheet(item: $request) { input in
            RoutesImportPreview(model: model, draft: $draft, original: original, input: input, replace: replace)
        }
        .alert(tr("Экспортировать черновик в JSON?"), isPresented: $confirmingExport) {
            Button(tr("Экспортировать…")) {
                do {
                    let scope = model.portableScope
                    document = try RoutesDocument(data: PortableRoutes.export(
                        draft, settings: scope.settings, localProxy: scope.localProxy))
                    exporting = true
                } catch { issue = error.localizedDescription }
            }
            Button(tr("Отмена"), role: .cancel) {}
        } message: {
            Text(tr("Файл содержит домены и IP-адреса в открытом виде. Flow исключит пути к приложениям, ссылки на подписки, названия и ключи серверов."))
            if draft.contains(where: { $0.routingApp != nil }) {
                Text(tr("Файл не различает приложение и отдельный процесс. При импорте выберите нужный вариант для каждого имени."))
            }
        }
        .fileExporter(isPresented: $exporting, document: document, contentType: .json, defaultFilename: "Flow-rules") { result in
            if case .failure = result { issue = tr("Не удалось сохранить файл. Выберите другую папку.") }
        }
        .alert(tr("Перенос правил"), isPresented: Binding(
            get: { issue != nil }, set: { if !$0 { issue = nil } }
        )) {
            Button(tr("Закрыть"), role: .cancel) {}
        } message: { Text(issue ?? "") }
    }
}

private struct RoutesImportPreview: View {
    @ObservedObject var model: VPNModel
    @Binding var draft: [VPNRouteRule]
    let original: [VPNRouteRule]
    let input: RoutesImport
    let replace: ([VPNRouteRule], PortableRoutes.ImportCheck) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var routes: PortableRoutes?
    @State private var apps: [String: String] = [:]
    @State private var processes: Set<String> = []
    @State private var servers: [String: Destination] = [:]
    @State private var issue: String?
    @State private var confirming = false

    private typealias Destination = PortableRoutes.Destination

    var body: some View {
        let choices = routes?.servers.isEmpty == false ? model.portableCatalog : [:]
        VStack(alignment: .leading, spacing: 12) {
            Text(tr("Импорт правил")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
            if let routes {
                Text(tr("Проверьте порядок правил. При прямом подключении трафик идёт в обход VPN."))
                if model.portableScope.localProxy {
                    Text(tr("Правила локального прокси действуют только для трафика, который приложения отправляют через него."))
                }
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        if routes.incompatibility == nil {
                            mappings(routes, choices: choices)
                        }
                        Text(tr("Правила")).font(.headline).accessibilityAddTraits(.isHeader)
                        ForEach(Array(routes.rules.enumerated()), id: \.element.id) { index, row in
                            VStack(alignment: .leading, spacing: 3) {
                                Text(verbatim: "\(index + 1). \(row.summary)")
                                Text(action(row.action, server: row.server)).font(.callout.bold())
                            }
                            .accessibilityElement(children: .combine)
                        }
                        Divider()
                        Text(tr("Если ни одно правило не подошло") + ": " + action(routes.fallback))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .flowScrollGutter()
                if let warning = issue ?? problem(routes, choices: choices) {
                    Label(warning, systemImage: "exclamationmark.triangle")
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text(tr("Чтобы применить правила после замены, нажмите «Сохранить» в редакторе."))
                        .foregroundStyle(.secondary)
                }
            } else if let issue {
                Text(issue)
            } else {
                ProgressView(tr("Чтение правил…")).controlSize(.small)
            }
            Spacer(minLength: 0)
            Divider()
            HStack {
                Spacer()
                Button(tr("Отмена")) { dismiss() }.keyboardShortcut(.cancelAction)
                if let routes {
                    Button(tr("Заменить черновик")) {
                        if input.draft != original { confirming = true } else { apply(routes) }
                    }
                    .disabled(model.busy || model.savingVault || problem(routes, choices: choices) != nil)
                    .alert(tr("Заменить несохранённые правила?"), isPresented: $confirming) {
                        Button(tr("Заменить черновик"), role: .destructive) { apply(routes) }
                        Button(tr("Отмена"), role: .cancel) {}
                    } message: {
                        Text(tr("Вы потеряете несохранённые изменения в списке правил."))
                    }
                }
            }
        }
        .padding(22)
        .frame(width: 540, height: 450)
        .task {
            let url = input.url
            do {
                let parsed = try await Task.detached(priority: .userInitiated) {
                    try PortableRoutes.read(from: url)
                }.value
                if !Task.isCancelled { routes = parsed }
            } catch {
                if !Task.isCancelled { issue = error.localizedDescription }
            }
        }
    }

    @ViewBuilder
    private func mappings(_ routes: PortableRoutes, choices: [String: Destination]) -> some View {
        if !routes.apps.isEmpty {
            Text(tr("Приложения")).font(.headline).accessibilityAddTraits(.isHeader)
            Text(tr("Приложение включает встроенные помощники. Для одного процесса укажите полный путь к исполняемому файлу."))
                .font(.callout)
            ForEach(routes.apps, id: \.self) { key in
                Picker(key, selection: Binding(get: { processes.contains(key) }, set: { single in
                    if single { processes.insert(key) } else { processes.remove(key) }
                    apps[key] = nil
                    issue = nil
                })) {
                    Text(tr("Приложение")).tag(false)
                    Text(tr("Один процесс")).tag(true)
                }
                .pickerStyle(.segmented)
                if processes.contains(key) {
                    TextField("/path/to/executable", text: Binding(
                        get: { apps[key] ?? "" }, set: { apps[key] = $0; issue = nil }))
                        .accessibilityLabel(tr("Путь к исполняемому файлу") + " " + key)
                } else {
                    RuleAppPicker(path: Binding(get: { apps[key] }, set: { apps[key] = $0; issue = nil }), required: true)
                        .accessibilityElement(children: .contain)
                        .accessibilityLabel(key)
                }
            }
        }
        if !routes.servers.isEmpty {
            Text(tr("Серверы")).font(.headline).accessibilityAddTraits(.isHeader)
            ForEach(routes.servers, id: \.self) { key in
                LabeledContent(key) {
                    Menu {
                        if !model.serverGroups.isEmpty {
                            Menu(tr("Группы серверов")) {
                                ForEach(model.serverGroups) { group in
                                    if let choice = choices[group.id] { option(choice, for: key) }
                                }
                            }
                        }
                        ForEach(model.profiles) { profile in
                            if profile.nodes.contains(where: { !$0.usesHapp }) {
                                Menu(profile.displayName) {
                                    ForEach(profile.nodes.filter { !$0.usesHapp }) { node in
                                        if let choice = choices[node.id] { option(choice, for: key) }
                                    }
                                }
                            }
                        }
                    } label: {
                        Text(servers[key]?.name ?? tr("Выбрать сервер")).lineLimit(1).truncationMode(.middle)
                    }
                    .frame(maxWidth: 250)
                    .accessibilityLabel(tr("Сервер для правила") + " " + key)
                    .accessibilityValue(servers[key]?.name ?? tr("Выбрать сервер"))
                    .disabled(choices.isEmpty)
                }
                if servers[key]?.group?.directIfDown == true {
                    Text(key + ": " + tr("Если все серверы группы недоступны, трафик пойдёт в обход VPN."))
                        .font(.callout.bold())
                }
            }
        }
    }

    private func option(_ choice: Destination, for key: String) -> some View {
        Button(choice.name) {
            servers[key] = choice
            issue = nil
        }
    }

    private func action(_ value: String, server: String? = nil) -> String {
        switch value {
        case "direct": tr("Напрямую")
        case "block": tr("Блокировать")
        case "proxy": server.map { tr("Через сервер") + ": " + $0 } ?? tr("Основной сервер")
        default: value
        }
    }

    private func problem(_ routes: PortableRoutes, choices: [String: Destination]) -> String? {
        if let reason = routes.incompatibility { return reason }
        if let scope = model.portableScope.issue { return scope }
        guard original == model.routes, draft == input.draft else {
            return tr("Правила изменились. Закройте окно импорта и проверьте черновик.")
        }
        if !routes.servers.isEmpty && choices.isEmpty {
            return tr("Нет доступных серверов. Добавьте сервер в Flow. Happ для этих правил недоступен.")
        }
        if let stale = servers.first(where: { choices[$0.value.id] != $0.value }) {
            return stale.key + ": " + tr("Сервер или группа изменились. Выберите их заново.")
        }
        guard routes.apps.allSatisfy({ apps[$0]?.isEmpty == false }), routes.servers.allSatisfy({ servers[$0] != nil }) else {
            return tr("Выберите приложение или сервер для каждого имени из файла.")
        }
        return nil
    }

    private func apply(_ routes: PortableRoutes) {
        guard !model.busy, !model.savingVault, problem(routes, choices: model.portableCatalog) == nil else { return }
        for (key, path) in apps {
            guard path.lowercased().hasSuffix(".app") != processes.contains(key),
                  PortableRoutes.availableApp(path) else {
                issue = key + ": " + tr("Выберите приложение .app или укажите полный путь к исполняемому файлу.")
                return
            }
        }
        do {
            let incoming = try routes.resolve(apps: apps, servers: servers.mapValues(\.id))
            replace(incoming, .init(scope: model.portableScope, rules: incoming, selections: servers))
            dismiss()
        } catch { issue = error.localizedDescription }
    }
}
#endif
