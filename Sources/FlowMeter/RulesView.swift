import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct RulesView: View {
    @ObservedObject var model: RulesModel
    @ObservedObject private var offline: OfflineLauncher
    private let isWindowVisible: Bool
    @State private var confirmStart = false
    @State private var restore: OfflineSession?
    @State private var removal: AppRule?
    @State private var showsCoverage = false

    init(model: RulesModel, isWindowVisible: Bool) {
        self.model = model
        self.isWindowVisible = isWindowVisible
        self.offline = model.offline
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            WorkspacePageHeader(title: tr("Ограничения")) {
                Button(tr("Добавить приложение"), systemImage: "plus") { chooseApp() }
                    .buttonStyle(.bordered)
                    .disabled(model.rulesAreReadOnly)
            }
            HStack(alignment: .top, spacing: 12) {
                if model.state == .starting || model.state == .stopping {
                    ProgressView().controlSize(.small).frame(width: 20, height: 20)
                        .accessibilityHidden(true)
                } else {
                    Image(systemName: model.state == .active ? "checkmark.shield.fill" : model.state == .failed ? "exclamationmark.triangle" : "shield")
                        .font(.title3)
                        .foregroundStyle(model.state == .active ? Color(nsColor: .systemGreen) : .secondary)
                        .frame(width: 20, height: 20)
                        .accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text(tr(verbatim: model.message)).font(.headline)
                    Text(model.rulesAreReadOnly
                         ? tr("Flow приостановил применение лимитов. Восстановите файл rules.json из локальной копии и откройте Flow заново.")
                         : model.state == .active
                         ? (model.rulesSubmitted
                            ? tr("Правила переданы. Применение проверяется по новым соединениям.")
                            : tr("Передаём сохранённые правила сетевому расширению…"))
                         : (model.state == .failed
                            ? tr("Модуль остановлен. Сохранённые правила сейчас не действуют.")
                            : tr("Для применения сохранённых правил нужен сетевой модуль.")))
                        .font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if model.state == .active || model.state == .starting {
                    Button(model.state == .starting ? tr("Отменить запуск") : tr("Выключить модуль")) { model.stop() }
                        .fixedSize()
                } else if model.state == .failed {
                    Button(tr("Повторить запуск")) { model.start() }
                        .disabled(!model.canStart)
                        .fixedSize()
                } else if model.state != .stopping {
                    Button(tr("Включить модуль")) { confirmStart = true }
                        .disabled(!model.canStart)
                        .fixedSize()
                }
            }
            .padding(12)
            .background(.primary.opacity(0.05), in: .rect(cornerRadius: 10))
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    if model.rules.isEmpty && offline.sessions.isEmpty && !model.rulesAreReadOnly {
                        ContentUnavailableView(tr("Правил пока нет"), systemImage: "slider.horizontal.3",
                            description: Text(tr("Добавьте приложение, чтобы настроить скорость, квоту или блокировку соединений.")))
                            .frame(maxWidth: .infinity, minHeight: 160)
                    }
                    ForEach(offline.sessions) { session in
                        HStack {
                            Image(systemName: "network.slash")
                            VStack(alignment: .leading) {
                                Text(session.name).font(.headline)
                                Text(tr("Полностью без сети · до закрытия этого запуска")).font(.caption)
                            }
                            Spacer()
                            Button(tr("Вернуть сеть…")) { restore = session }.disabled(offline.busy)
                        }
                        Divider()
                    }
                    if isWindowVisible && !model.rules.isEmpty {
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            ruleRows(at: context.date)
                        }
                    } else {
                        ruleRows(at: .now)
                    }
                    DisclosureGroup(tr("Какие соединения учитываются"), isExpanded: $showsCoverage) {
                        Text(tr("Правила проверяют новые исходящие TCP- и UDP-соединения приложения и его помощников с публичными адресами. Подключённые локальные сети, локальный прокси и частные адреса, в том числе через VPN, остаются доступны. Ранее открытые и входящие соединения могут работать отдельно."))
                            .font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.top, 5)
                    }
                    .disclosureGroupStyle(FlowDisclosureStyle())
                }
            }
            .flowScrollGutter()
        }
        .padding(22)
        .sheet(item: $model.editing) { entry in
            RuleEditor(model: model, entry: entry)
        }
        .alert(tr("Включить управление соединениями?"), isPresented: $confirmStart) {
            Button(tr("Отмена"), role: .cancel) {}
            Button(tr("Включить")) { model.start() }
        } message: { Text(tr("При первом запуске macOS запросит разрешение на Mitmproxy Redirector и его сетевую конфигурацию. Будут применены сохранённые правила. Содержимое HTTPS остаётся зашифрованным.")) }
        .alert(tr("Удалить правило?"), isPresented: Binding(
            get: { removal != nil }, set: { if !$0 { removal = nil } }
        ), presenting: removal) { rule in
            Button(tr("Удалить"), role: .destructive) { model.remove(rule) }
            Button(tr("Отмена"), role: .cancel) {}
        } message: { rule in
            Text(tr("Сохранённые ограничения для «\(rule.name)» будут удалены."))
        }
        .alert(tr("Вернуть обычную сеть?"), isPresented: Binding(get: { restore != nil }, set: { if !$0 { restore = nil } })) {
            Button(tr("Отмена"), role: .cancel) { restore = nil }
            Button(tr("Перезапустить")) {
                if let session = restore { Task { await offline.restore(session) } }
                restore = nil
            }
        } message: { Text(tr("Сохраните работу в приложении. Flow попросит его завершиться и откроет обычным способом.")) }
        .alert(tr("Не удалось выполнить действие"), isPresented: Binding(get: {
            (model.problem != nil || offline.problem != nil) && model.editing == nil
        }, set: { if !$0 { model.problem = nil; offline.problem = nil } })) {
            Button(tr("Закрыть")) { model.problem = nil; offline.problem = nil }
        } message: { Text(tr(verbatim: model.problem ?? offline.problem ?? "")) }
    }

    private func ruleRows(at date: Date) -> some View {
        ForEach(model.rules) { rule in
            HStack(spacing: 12) {
                Image(nsImage: NSWorkspace.shared.icon(forFile: rule.appPath)).resizable()
                    .frame(width: 32, height: 32).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(rule.name).font(.headline)
                    Text(URL(fileURLWithPath: rule.appPath).deletingLastPathComponent().path)
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                        .help(rule.appPath)
                    Text(rule.summary)
                    Text(detail(rule, at: date)).font(.caption).foregroundStyle(.secondary)
                    if let quota = rule.quotaBytes {
                        if model.state == .active, let used = model.usages[rule.id], used.reset > date {
                            Text(tr("Осталось \(AppRule.amount(max(0, quota - used.bytes))) · сброс \(formatted(used.reset))"))
                                .font(.caption).foregroundStyle(.secondary)
                        } else {
                            if !model.rulesAreReadOnly {
                                Text(tr("Остаток появится после подключения модуля")).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                Spacer()
                Button(tr("Изменить")) {
                    model.edit(TrafficEntry(id: rule.id, name: rule.name, bundleURL: URL(fileURLWithPath: rule.appPath)))
                }
                .disabled(model.rulesAreReadOnly)
                .accessibilityLabel(tr("Изменить правило для \(rule.name)"))
                Button { removal = rule } label: {
                    Image(systemName: "trash")
                }
                .disabled(model.rulesAreReadOnly)
                .accessibilityLabel(tr("Удалить правило для \(rule.name)"))
                .help(tr("Удалить правило"))
            }
            .padding(.vertical, 6)
            Divider()
        }
    }

    private func detail(_ rule: AppRule, at date: Date) -> String {
        if rule.awaitsActivation { return tr("15 минут после включения") }
        if rule.expired(at: date) { return tr("Срок закончился") }
        if !FileManager.default.fileExists(atPath: rule.appPath) { return tr("Приложение перемещено или удалено") }
        let state = model.ruleStatus(for: rule.id)
        return state + (rule.expiresAt.map { tr(" · до ") + formatted(Date(timeIntervalSince1970: $0)) } ?? tr(" · бессрочно"))
    }

    private func formatted(_ date: Date) -> String {
        date.formatted(Date.FormatStyle(date: .abbreviated, time: .standard).locale(FlowLocalization.shared.language.locale))
    }

    private func chooseApp() {
        let dialog = NSOpenPanel()
        dialog.allowedContentTypes = [.applicationBundle]
        dialog.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        dialog.allowsMultipleSelection = false
        dialog.prompt = tr("Выбрать")
        let picked: (NSApplication.ModalResponse) -> Void = { response in
            guard response == .OK, let url = dialog.url else { return }
            let name = FileManager.default.displayName(atPath: url.path)
            model.edit(TrafficEntry(id: url.path, name: (name as NSString).deletingPathExtension, bundleURL: url))
        }
        if let parent = NSApp.keyWindow {
            dialog.beginSheetModal(for: parent, completionHandler: picked)
        } else {
            dialog.begin(completionHandler: picked)
        }
    }
}

private struct RuleEditor: View {
    @ObservedObject var model: RulesModel
    @ObservedObject var offline: OfflineLauncher
    let entry: TrafficEntry
    // Keep the draft's initial version even when the module activates mid-edit.
    @State private var original: AppRule?
    private static let afterActivation = -3
    @State private var down: String
    @State private var up: String
    @State private var quota: String
    @State private var after: String
    @State private var block: Bool
    @State private var period: String
    @State private var duration: Int
    @State private var customExpiry: Date
    @State private var issue: String?
    @State private var eligible = false
    @State private var confirmOffline = false
    @Environment(\.dismiss) private var dismiss

    init(model: RulesModel, entry: TrafficEntry) {
        self.model = model; self.offline = model.offline; self.entry = entry
        let url = entry.bundleURL?.resolvingSymlinksInPath()
        let saved = model.rules.first { $0.appPath == url?.path }
        _original = State(initialValue: saved)
        func number(_ bytes: Int?, unit: Double) -> String {
            bytes.map { String(format: "%.6f", Double($0) / unit).replacingOccurrences(of: #"0+$"#, with: "", options: .regularExpression)
                .trimmingCharacters(in: CharacterSet(charactersIn: ".")) } ?? ""
        }
        _down = State(initialValue: number(saved?.downBps, unit: 1000))
        _up = State(initialValue: number(saved?.upBps, unit: 1000))
        _quota = State(initialValue: number(saved?.quotaBytes, unit: 1_000_000))
        _after = State(initialValue: number(saved?.afterQuotaBps, unit: 1000))
        _period = State(initialValue: saved?.quotaPeriod ?? "day")
        _block = State(initialValue: saved?.block ?? false)
        _duration = State(initialValue: saved?.awaitsActivation == true ? Self.afterActivation : (saved?.expiresAt == nil ? 0 : -1))
        _customExpiry = State(initialValue: max(Date().addingTimeInterval(3600),
                                               saved?.expiresAt.map(Date.init(timeIntervalSince1970:)) ?? .distantPast))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                if let url = entry.bundleURL { Image(nsImage: NSWorkspace.shared.icon(forFile: url.path)).resizable().frame(width: 36, height: 36) }
                VStack(alignment: .leading, spacing: 3) {
                    Text(original == nil ? tr("Новое ограничение") : tr("Изменить ограничение"))
                        .font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
                    Text(entry.name).font(.callout).foregroundStyle(.secondary)
                        .lineLimit(2).truncationMode(.middle).help(entry.name)
                }
                Spacer()
            }
            ViewThatFits(in: .vertical) {
                settings.fixedSize(horizontal: false, vertical: true)
                ScrollView { settings }
                    .flowScrollGutter()
            }
            .frame(maxHeight: 355)
            if let url = entry.bundleURL, AppRule.unsuitableReason(for: url) == nil {
                VStack(alignment: .leading, spacing: 4) {
                    expiryPreview.font(.callout.weight(.medium))
                    Text(tr("Охвачены новые исходящие TCP/UDP к публичным адресам и ответы на них. Локальные сети и частные адреса остаются доступны."))
                    Text(tr("Уже начатая загрузка может продолжиться без ограничений."))
                }
                .font(.caption)
                .fixedSize(horizontal: false, vertical: true)
            }
            if let issue = issue ?? model.problem ?? offline.problem {
                Label(issue, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button(tr("Отмена")) { dismiss() }.keyboardShortcut(.cancelAction)
                if let url = entry.bundleURL, AppRule.unsuitableReason(for: url) == nil {
                    Button(tr("Сохранить правило")) { save(url) }.keyboardShortcut(.defaultAction)
                        .disabled(duration == Self.afterActivation && !model.canDeferRule)
                }
            }
        }
        .padding(24).frame(width: 455)
        .task(id: entry.id) { eligible = entry.bundleURL.map { offline.compatible($0) } ?? false }
        .alert(tr("Запустить «\(entry.name)» без сети?"), isPresented: $confirmOffline) {
            Button(tr("Отмена"), role: .cancel) {}
            Button(tr("Запустить без сети")) {
                Task {
                    await offline.launch(entry)
                    if offline.problem == nil { dismiss() }
                }
            }
        } message: { Text(tr("Сохраните работу. Если приложение открыто, Flow попросит его завершиться. Новый запуск блокирует IPv4 и IPv6, в том числе доступ к локальному прокси.")) }
    }

    private var settings: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let url = entry.bundleURL, AppRule.unsuitableReason(for: url) == nil {
                Toggle(tr("Блокировать новые интернет-соединения"), isOn: $block)
                if !block {
                    HStack { field(tr("Приём, КБ/с"), $down); field(tr("Отдача, КБ/с"), $up) }
                    HStack {
                        field(tr("Квота, МБ"), $quota)
                        Picker(tr("Период"), selection: $period) {
                            Text(tr("День")).tag("day"); Text(tr("Месяц")).tag("month")
                        }.frame(width: 165)
                    }
                    if !quota.isEmpty {
                        field(tr("Скорость после квоты, КБ/с"), $after, placeholder: tr("Блокировать"))
                        Text(tr("Flow списывает из квоты байты, допущенные к передаче. При сбое передачи остаток может уменьшиться, даже если сеть не получила эти данные."))
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                let expiry = original?.awaitsActivation == true ? nil : original?.expiresAt.map(Date.init(timeIntervalSince1970:))
                if let expiry {
                    TimelineView(.explicit([expiry])) { _ in
                        durationPicker(expired: expiry <= Date())
                    }
                } else {
                    durationPicker(expired: false)
                }
                if duration == -2 {
                    DatePicker(tr("Действует до"), selection: $customExpiry, in: Date()...,
                               displayedComponents: [.date, .hourAndMinute])
                }
                Divider()
                if eligible {
                    Button(tr("Полностью без сети…"), systemImage: "network.slash") { confirmOffline = true }
                        .disabled(offline.busy)
                    Text(tr("Проверенная версия. Ограничение относится к отдельному запуску и его дочерним процессам до выхода."))
                        .font(.caption).foregroundStyle(.secondary)
                } else {
                    Text(tr("Полная изоляция для этой версии приложения не подтверждена."))
                        .font(.caption).foregroundStyle(.secondary)
                }
            } else {
                Text(entry.bundleURL.flatMap { AppRule.unsuitableReason(for: $0) } ?? tr("macOS показала служебный процесс. Выберите его приложение-владельца в списке или через «Добавить приложение»."))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func durationPicker(expired: Bool) -> some View {
        Picker(tr("Срок правила"), selection: $duration) {
            if original?.expiresAt != nil && original?.awaitsActivation != true {
                Text(expired ? tr("Срок закончился") : tr("Сохранить прежний срок"))
                    .tag(-1).disabled(expired)
            }
            Text(tr("Без срока")).tag(0)
            Text(tr("5 минут")).tag(5)
            Text(tr("15 минут")).tag(15)
            if model.canDeferRule || duration == Self.afterActivation {
                Text(tr("15 минут после включения")).tag(Self.afterActivation)
                    .disabled(!model.canDeferRule)
            }
            Text(tr("30 минут")).tag(30)
            Text(tr("1 час")).tag(60)
            Text(tr("2 часа")).tag(120)
            Text(tr("4 часа")).tag(240)
            Text(tr("8 часов")).tag(480)
            Text(tr("1 день")).tag(1_440)
            Text(tr("3 дня")).tag(4_320)
            Text(tr("1 неделя")).tag(10_080)
            Text(tr("Дата и время…")).tag(-2)
        }
        .onChange(of: duration) { issue = nil }
    }

    @ViewBuilder private var expiryPreview: some View {
        if duration == Self.afterActivation {
            Text(model.canDeferRule
                 ? tr("Отсчёт начнётся, когда модуль подключится. Повторный запуск срок не продлит.")
                 : tr("Выберите другой срок или выключите сетевой модуль."))
        } else if duration > 0 {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let end = context.date.addingTimeInterval(Double(duration * 60))
                Text(tr("Если сохранить сейчас, срок закончится \(endTime(end))."))
                    .monospacedDigit()
            }
        } else if duration == -2 {
            Text(tr("Действует до \(endTime(customExpiry))"))
        } else if duration == -1, let end = original?.expiresAt {
            let date = Date(timeIntervalSince1970: end)
            TimelineView(.explicit([date])) { _ in
                Text(date <= Date() ? tr("Срок закончился") : tr("Действует до \(endTime(date))"))
            }
        } else {
            Text(tr("Без срока"))
        }
    }

    private func endTime(_ date: Date) -> String {
        date.formatted(Date.FormatStyle(date: .abbreviated, time: .standard).locale(FlowLocalization.shared.language.locale))
    }

    private func field(_ title: String, _ value: Binding<String>, placeholder: String = tr("Без лимита")) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            TextField(title, text: value, prompt: Text(placeholder))
                .labelsHidden()
                .accessibilityLabel(title)
        }
    }

    private func save(_ url: URL) {
        issue = nil
        func bytes(_ text: String, times unit: Double) throws -> Int? {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { return nil }
            guard let x = Double(trimmed.replacingOccurrences(of: ",", with: ".")), x.isFinite,
                  x * unit >= 1, x * unit <= Double(AppRule.maximum) else { throw CocoaError(.formatting) }
            return Int((x * unit).rounded())
        }
        do {
            var rule = original ?? AppRule(appPath: url.resolvingSymlinksInPath().path, name: entry.name)
            rule.block = block
            rule.downBps = block ? nil : try bytes(down, times: 1000)
            rule.upBps = block ? nil : try bytes(up, times: 1000)
            rule.quotaBytes = block ? nil : try bytes(quota, times: 1_000_000)
            rule.quotaPeriod = period
            rule.afterQuotaBps = rule.quotaBytes == nil ? nil : try bytes(after, times: 1000)
            if duration == Self.afterActivation {
                rule.deferUntilActivation()
            } else if duration == -2 {
                rule.pendingDurationSeconds = nil
                rule.expiresAt = customExpiry.timeIntervalSince1970
            } else if duration >= 0 {
                rule.pendingDurationSeconds = nil
                rule.expiresAt = duration == 0 ? nil : Date().addingTimeInterval(Double(duration * 60)).timeIntervalSince1970
            }
            guard block || rule.downBps != nil || rule.upBps != nil || rule.quotaBytes != nil else {
                issue = tr("Укажите скорость, квоту или включите блокировку."); return
            }
            guard rule.awaitsActivation || !rule.expired(at: Date()) else {
                issue = tr("Укажите будущую дату окончания правила.")
                return
            }
            if model.save(rule, replacing: original) { dismiss() }
        } catch { issue = tr("Введите положительное число. Дробную часть можно отделить запятой.") }
    }
}
