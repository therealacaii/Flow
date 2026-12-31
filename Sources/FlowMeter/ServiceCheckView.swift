import SwiftUI
import UniformTypeIdentifiers
import AppKit

struct ServiceCheckView: View {
    @ObservedObject var model: VPNModel
    @ObservedObject private var tunnel: TunnelEngine
    @ObservedObject private var proxy: VPNEngine
    @StateObject private var check: ServiceCheckModel
    @Environment(\.dismiss) private var dismiss
    @State private var choosingApp = false
    @State private var showUnassigned = false
    @State private var showConnections = false
    @State private var showRelatedHosts = false
    @State private var showReferenceHosts = false
    @State private var showComparisons = false

    init(model: VPNModel, rule: VPNRouteRule? = nil, site: String = "", applicationPath: String? = nil) {
        self.model = model
        self.tunnel = model.tunnel
        self.proxy = model.engine
        _check = StateObject(wrappedValue: ServiceCheckModel(model: model, rule: rule, site: site, applicationPath: applicationPath))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(check.phase == .result ? tr("Результат записи") : tr("Запись соединений"))
                .font(.title2.bold()).accessibilityAddTraits(.isHeader)
            switch check.phase {
            case .setup:
                setup
            case .starting, .finishing:
                HStack {
                    ProgressView().controlSize(.small)
                    Text(check.phase == .starting ? tr("Подготавливаем запись…") : tr("Собираем результаты записи…"))
                }
            case .recording:
                recording
            case .result:
                if let report = check.report {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 14) {
                            if let edit = check.preview {
                                preview(edit)
                            } else {
                                summary(report)
                                serviceAddresses(report)
                                if let applied = check.applied {
                                    editStatus(applied)
                                }
                                unconfirmedAddresses(report)
                                if !check.selectedHosts.isEmpty { correctionControls }
                                if let previous = check.previous {
                                    DisclosureGroup(tr("Сравнение с предыдущей записью"), isExpanded: $showComparisons) {
                                        comparisons(report.compare(with: previous))
                                    }
                                    .disclosureGroupStyle(FlowDisclosureStyle())
                                }
                                if !report.rows.isEmpty { connectionDetails(report) }
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading).padding(2)
                    }
                    .flowScrollGutter()
                    .frame(minHeight: 230, idealHeight: 380, maxHeight: 430)
                }
            }
            if let issue = check.issue {
                Label(issue, systemImage: "exclamationmark.triangle")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            if check.phase == .result, check.preview != nil { VPNRuleReconnectHint(tunnel: tunnel) }
            Divider()
            HStack {
                Button(tr("Закрыть")) { check.close(); dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                if check.savingEdit { ProgressView().controlSize(.small) }
                switch check.phase {
                case .setup:
                    Button(tr("Начать запись")) { check.begin() }
                        .keyboardShortcut(.defaultAction).disabled(!check.hasScope)
                        .flowHoverHelp(tr("Начинает запись новых соединений. Затем повторите действие в выбранном приложении."))
                case .recording:
                    Button(tr("Завершить запись")) { check.finish() }.keyboardShortcut(.defaultAction)
                        .flowHoverHelp(tr("Завершает запись и показывает, какой выход использовали новые соединения."))
                case .result:
                    if check.preview != nil {
                        Button(tr("Назад")) { check.discardPreview() }
                        Button(tunnel.protectionActive ? tr("Сохранить") : tr("Применить")) { Task { await check.apply() } }
                            .keyboardShortcut(.defaultAction).disabled(changingConnection)
                    } else {
                        Button(tr("Записать и сравнить")) { check.begin() }
                            .help(tr("Повторите действие в том же приложении. Flow сравнит новые соединения с предыдущей записью."))
                            .disabled(changingConnection)
                        if !check.selectedHosts.isEmpty {
                            Button(tr("Посмотреть исправление")) { check.prepareEdit() }.keyboardShortcut(.defaultAction)
                        }
                    }
                default: EmptyView()
                }
            }
        }
        .disabled(check.savingEdit)
        .interactiveDismissDisabled(check.savingEdit)
        .padding(22)
        .frame(minWidth: 480, idealWidth: 560, maxWidth: 640)
        .fileImporter(isPresented: $choosingApp, allowedContentTypes: [.applicationBundle]) { result in
            if case .success(let url) = result { check.app = url.path }
        }
        .onChange(of: check.phase) { _, phase in
            if phase == .recording {
                showRelatedHosts = false
                showReferenceHosts = false
                showUnassigned = false
                showConnections = false
                showComparisons = check.report != nil
            }
        }
        .onDisappear { check.close() }
    }

    private var changingConnection: Bool {
        model.busy || model.savingVault || model.applyingTunnelConfiguration || model.switchingTunnelServer || model.selectingTunnelServer ||
        tunnel.state == .preparing || tunnel.state == .authorizing || tunnel.state == .stopping ||
        tunnel.routerUnavailable || proxy.state == .starting
    }

    @ViewBuilder private func editStatus(_ edit: ServiceCheckEdit) -> some View {
        switch check.editStatus {
        case .confirmed:
            Label(tr("Применено правил: \(edit.additions.count)"), systemImage: "checkmark.circle")
        case .waiting:
            Label(tr("Правила сохранены. Ждём подтверждения от VPN или прокси."), systemImage: "clock")
        case .unconfirmed:
            Label(tr("Правила сохранены. Подключение ещё не подтвердило их применение."), systemImage: "exclamationmark.triangle")
        case .connectionChanged:
            Label(tr("Правила сохранены. Подключение изменилось."), systemImage: "info.circle")
        case .replaced:
            Label(tr("Сохранённые правила изменились после исправления."), systemImage: "info.circle")
        }
        if check.canUndo {
            Button(tr("Отменить исправление")) { Task { await check.undo() } }.disabled(changingConnection)
        }
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(tr("Укажите сайт или приложение. Начните запись и повторите проблемное действие."))
            if let description = model.observationScopeDescription { Text(description).font(.caption).foregroundStyle(.secondary) }
            TextField(tr("Сайт, например example.org"), text: $check.site)
                .flowHoverHelp(tr("Введите сайт, к которому приложение должно подключиться."))
            HStack {
                if let app = check.app {
                    Label(VPNApplicationPresentation(path: app).name, systemImage: "app")
                    Button { check.app = nil } label: { Image(systemName: "xmark.circle") }
                        .buttonStyle(.plain).accessibilityLabel(tr("Убрать приложение"))
                } else {
                    Button(tr("Выбрать приложение…")) { choosingApp = true }
                        .flowHoverHelp(tr("Ограничивает запись соединениями выбранного приложения."))
                }
            }
            if check.destination.action == .server {
                LabeledContent(tr("Выход по правилу"), value: model.routeDestinationName(check.destination))
                    .font(.callout)
            }
        }
    }

    private var recording: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(tr("Идёт запись соединений"), systemImage: "waveform.path.ecg")
                .font(.headline).accessibilityAddTraits(.isHeader)
            if let path = check.app {
                let appName = VPNApplicationPresentation(path: path).name
                Text(tr("Откройте «\(appName)» и повторите проблемное действие. Затем вернитесь в Flow и нажмите «Завершить запись»."))
                let appURL = URL(filePath: path)
                if appURL.pathExtension.lowercased() == "app" {
                    Button(tr("Открыть \(appName)"), systemImage: "arrow.up.right.square") {
                        if !NSWorkspace.shared.open(appURL) { check.reportAppOpenFailure() }
                    }
                    .flowHoverHelp(tr("Переключает в выбранное приложение. Запись в Flow продолжится."))
                }
            } else {
                Text(tr("Откройте сайт в нужном приложении или обновите страницу. Затем вернитесь в Flow и нажмите «Завершить запись»."))
            }
            if let description = check.observedScope { Text(description).font(.caption).foregroundStyle(.secondary) }
            if let start = check.began {
                TimelineView(.periodic(from: start, by: 1)) { context in
                    let left = max(0, 120 - Int(context.date.timeIntervalSince(start)))
                    ProgressView(value: Double(120 - left), total: 120) {
                        Text(tr("До конца записи: \(left) с"))
                    }.font(.caption).foregroundStyle(.secondary)
                        .onChange(of: left) { _, remaining in if remaining == 0 { check.finish() } }
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.045), in: .rect(cornerRadius: 10))
    }

    @ViewBuilder private func summary(_ report: ServiceCheckReport) -> some View {
        let testedRows = report.testedRows
        if !testedRows.isEmpty {
            let expected = Set(testedRows.map(\.expected)).sorted()
            let actual = Set(testedRows.compactMap(\.actual)).sorted()
            let failures = testedRows.filter { $0.status == .failed || $0.status == .rejected }.count
            VStack(alignment: .leading, spacing: 6) {
                if failures > 0 {
                    Label(tr("Соединений с ошибкой или блокировкой: \(failures)"), systemImage: "exclamationmark.triangle")
                        .font(.headline)
                } else if Set(testedRows.compactMap(\.outbound)).count > 1 {
                    Label(tr("Соединения прошли через разные выходы"), systemImage: "arrow.triangle.branch")
                        .font(.headline)
                }
                LabeledContent(tr("Прогноз маршрута"), value: expected.joined(separator: ", "))
                LabeledContent(tr("По данным ядра"), value: actual.isEmpty ? tr("Не удалось определить") : actual.joined(separator: ", "))
            }
            .font(.callout)
            .padding(12)
            .background(.primary.opacity(0.045), in: .rect(cornerRadius: 10))
        }
        if let server = check.reportedFailedProbeServer { VPNFailedHTTPSProbeLabel(server: server) }
        if testedRows.isEmpty {
            Text(tr("Flow не записал новых соединений с этой целью. Начните запись ещё раз и откройте сайт или повторите действие в приложении."))
        } else {
            Text(tr("Здесь видны маршруты новых соединений. Проверьте загрузку самого сайта или приложения отдельно."))
                .font(.caption).foregroundStyle(.secondary)
        }
        if let description = check.observedScope { Text(description).font(.caption).foregroundStyle(.secondary) }
        if report.dropped > 0 { Text(tr("Достигнут предел записи. Пропущено соединений: \(report.dropped).")) }
        if report.timedOut { Text(tr("Запись завершена по таймеру.")).font(.caption) }
    }

    @ViewBuilder private func serviceAddresses(_ report: ServiceCheckReport) -> some View {
        if !report.serviceHosts.isEmpty {
            let title = report.scope.site ?? report.scope.app.map { VPNApplicationPresentation(path: $0).name }
                ?? tr("Адреса приложения")
            let count = report.serviceHosts.count - (report.scope.site == nil ? 0 : 1)
            let observed = report.serviceHosts.filter(\.observed)
            let references = report.serviceHosts.filter { !$0.observed }
            DisclosureGroup(isExpanded: $showRelatedHosts) {
                VStack(alignment: .leading, spacing: 8) {
                    if !observed.isEmpty {
                        Text(tr("Отметьте адреса, для которых хотите изменить маршрут."))
                            .font(.caption).foregroundStyle(.secondary)
                        ForEach(observed) { host in addressRow(host) }
                    }
                    if references.count > 2 {
                        DisclosureGroup(tr("Не наблюдались (\(references.count))"), isExpanded: $showReferenceHosts) {
                            VStack(alignment: .leading, spacing: 8) {
                                ForEach(references) { host in addressRow(host) }
                            }
                        }
                        .disclosureGroupStyle(FlowDisclosureStyle())
                    } else {
                        ForEach(references) { host in addressRow(host) }
                    }
                }
                .padding(.top, 4)
            } label: {
                VStack(alignment: .leading, spacing: 3) {
                    Label(title, systemImage: report.scope.site == nil ? "app" : "globe")
                        .font(.headline).lineLimit(1).truncationMode(.middle)
                    Text(report.scope.site == nil ? tr("Наблюдалось адресов: \(count)") : tr("Связанные адреса: \(count)"))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .disclosureGroupStyle(FlowDisclosureStyle(inset: 8))
            .background(.primary.opacity(0.045), in: .rect(cornerRadius: 8))
        }
    }

    @ViewBuilder private func unconfirmedAddresses(_ report: ServiceCheckReport) -> some View {
        if !report.otherHosts.isEmpty {
            DisclosureGroup(tr("Связь с сервисом не подтверждена (\(report.otherHosts.count))"), isExpanded: $showUnassigned) {
                VStack(alignment: .leading, spacing: 8) {
                    Text(tr("Эти адреса могли открываться параллельно. Выбирайте их только если знаете, что они относятся к сбою."))
                        .font(.caption).foregroundStyle(.secondary)
                    ForEach(report.otherHosts) { host in addressRow(host) }
                }
                .padding(.top, 4)
            }
            .disclosureGroupStyle(FlowDisclosureStyle())
        }
    }

    private var correctionControls: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(tr("Выбрано адресов: \(check.selectedHosts.count)"))
                .font(.headline).accessibilityAddTraits(.isHeader)
            if let app = check.inferredFixApp {
                Text(tr("Приложение: \(VPNApplicationPresentation(path: app).name)")).font(.callout)
            } else {
                Text(tr("Flow не определил одно приложение для всех выбранных адресов."))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Toggle(tr("Применить выбранные адреса ко всем приложениям"), isOn: $check.allApps)
                .toggleStyle(.checkbox)
            HStack {
                Text(tr("Куда направить"))
                Picker(tr("Действие"), selection: $check.destination.action) {
                    Text(tr("Через сервер")).tag(VPNRouteAction.server)
                    Text(tr("Напрямую")).tag(VPNRouteAction.direct)
                    Text(tr("Блокировать")).tag(VPNRouteAction.block)
                }.labelsHidden().fixedSize()
                if check.destination.action == .server {
                    VPNRuleServerMenu(model: model, rule: check.destination, name: tr("Исправление")) { id in
                        check.destination.serverID = id
                    }
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.045), in: .rect(cornerRadius: 8))
    }

    private func connectionDetails(_ report: ServiceCheckReport) -> some View {
        DisclosureGroup(tr("Подробности соединений (\(report.rows.count))"), isExpanded: $showConnections) {
            LazyVStack(alignment: .leading, spacing: 8) {
                if report.rows.contains(where: { $0.app == nil }) {
                    Text(tr("Для части соединений приложение не удалось определить.")).foregroundStyle(.secondary)
                }
                if report.rows.contains(where: { $0.host == nil }) {
                    Text(tr("Для части соединений ядру известен только IP.")).foregroundStyle(.secondary)
                }
                ForEach(report.rows) { row in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(row.host ?? row.ip ?? tr("Не удалось определить")).fontWeight(.semibold)
                        Text(tr("Приложение: \(row.app.map { VPNApplicationPresentation(path: $0).name } ?? tr("Не удалось определить"))"))
                        Text(tr("По настройкам: \(row.expected)"))
                        Text(tr("По данным ядра: \(row.actual ?? tr("Не удалось определить"))"))
                        Text(tr("Правило: \(row.ruleName ?? tr("Не удалось определить"))"))
                        Text("\(row.network.uppercased()) \(row.port) · \(outcome(row.status))")
                    }.font(.caption).textSelection(.enabled)
                    Divider()
                }
            }
        }
        .disclosureGroupStyle(FlowDisclosureStyle())
    }

    @ViewBuilder private func addressRow(_ entry: ServiceCheckHost) -> some View {
        let note = addressNote(entry)
        if entry.observed {
            Toggle(isOn: Binding(get: { check.selectedHosts.contains(entry.host) }, set: { chosen in
                if chosen { check.selectedHosts.insert(entry.host) } else { check.selectedHosts.remove(entry.host) }
            })) {
                addressLabel(entry.host, note: note)
            }
            .toggleStyle(.checkbox)
            .accessibilityLabel(tr("Выбрать адрес \(entry.host)"))
            .accessibilityHint(note)
        } else {
            addressLabel(entry.host, note: note)
                .padding(.leading, 20)
                .accessibilityElement(children: .combine)
        }
    }

    private func addressLabel(_ address: String, note: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(address).font(.callout.weight(.medium))
            Text(note).font(.caption).foregroundStyle(.secondary)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func addressNote(_ entry: ServiceCheckHost) -> String {
        let kind = switch entry.evidence {
        case .requested: tr("Основной домен")
        case .subdomain: tr("Поддомен")
        case .knownRelated: tr("Известный связанный адрес")
        case .sameApplication: tr("То же приложение")
        case .unconfirmed: tr("Связь не подтверждена")
        }
        guard entry.observed else { return kind + " · " + tr("В этот раз соединение не наблюдалось") }
        let route = entry.actual.isEmpty ? tr("Маршрут не определён") : entry.actual.joined(separator: ", ")
        let failure = entry.failed ? [tr("Наблюдалась ошибка соединения")] : []
        let otherActivity = entry.hasOtherActivity ? [tr("Есть и другие обращения к этому адресу")] : []
        return ([kind, route] + failure + otherActivity).joined(separator: " · ")
    }

    @ViewBuilder private func preview(_ change: ServiceCheckEdit) -> some View {
        Text(tr("Будут добавлены точные правила")).font(.headline)
        Text(tr("Эти адреса получат приоритет над прежними правилами. Поддомены сохранят прежние маршруты."))
        ForEach(change.additions) { rule in
            VStack(alignment: .leading, spacing: 3) {
                Text(rule.value).fontWeight(.semibold)
                let old = Set(check.report?.rows.filter { $0.host == rule.value }.compactMap(\.actual) ?? [])
                let oldName = old.isEmpty ? tr("Не удалось определить") : old.sorted().joined(separator: ", ")
                Text(oldName + " → " + model.routeDestinationName(rule))
                Text(rule.appPath.map { tr("Только \(VPNApplicationPresentation(path: $0).name)") } ?? tr("Все приложения"))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func comparisons(_ changes: [ServiceCheckReport.Comparison]) -> some View {
        ForEach(changes) { change in
            let previous = change.previous.sorted().joined(separator: ", ")
            let current = change.current.sorted().joined(separator: ", ")
            VStack(alignment: .leading, spacing: 2) {
                Text(change.key.address).fontWeight(.semibold)
                let app = change.key.app.map { VPNApplicationPresentation(path: $0).name } ?? tr("Не удалось определить")
                Text("\(app) · \(change.key.network.uppercased()) \(change.key.port)")
                if !change.observedAgain { Text(tr("В этот раз соединение не наблюдалось")) }
                else if !change.previouslySeen { Text(tr("Новое соединение")) }
                else if change.changed == true { Text(previous + " → " + current) }
                else if change.changed == false { Text(tr("Маршрут прежний: \(current)")) }
                else { Text(tr("Недостаточно данных для сравнения маршрутов")) }
                if change.failed { Text(change.previouslyFailed ? tr("Ошибка повторилась") : tr("Наблюдалась ошибка соединения")) }
            }.font(.caption)
        }
    }

    private func outcome(_ status: VPNObservationStatus) -> String {
        switch status {
        case .routed: tr("Выбран маршрут")
        case .failed: tr("Ошибка транспорта")
        case .rejected: tr("Соединение заблокировано")
        case .closed: tr("Соединение закрыто")
        }
    }
}
