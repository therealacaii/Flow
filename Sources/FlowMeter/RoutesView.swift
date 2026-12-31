import SwiftUI

struct RoutesView: View {
    @ObservedObject var model: RouteModel
    @Binding var selection: String?
    @State private var input = ""
    @State private var deleting: String?
    @State private var replacingBaseline = false

    private var target: RouteTarget? {
        model.visibleTargets.first { $0.id == selection } ?? model.visibleTargets.first
    }

    private var hasInput: Bool { !input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    private var enteredTarget: RouteTarget? {
        guard let domain = RouteProbe.domain(input) else { return nil }
        let id = model.preferredService.targetID(for: domain)
        return model.targets.first { $0.id == id }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            WorkspacePageHeader(title: WorkspacePage.routes.title) {
                Button(tr("Проверить все"), systemImage: "arrow.clockwise") {
                    model.check(model.targets.map(\.id))
                }
                .disabled(model.targets.allSatisfy { model.busy.contains($0.id) })
            }
            HStack(spacing: 10) {
                TextField(tr("Домен"), text: $input, prompt: Text(tr("Домен, например example.org")))
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(addAndCheck)
                    .accessibilityLabel(tr("Домен для проверки"))
                Picker(selection: Binding(get: { model.preferredService }, set: { model.setPreferredService($0) })) {
                    ForEach(RouteService.allCases, id: \.self) { Text($0.title).tag($0) }
                } label: { Text(tr("Служба для проверки")) }
                .labelsHidden()
                .accessibilityLabel(tr("Служба для проверки"))
                .help(tr("Почтовые службы проверяются с немедленным TLS. STARTTLS на 143 и 587 не поддерживается."))
                .fixedSize()
                Button(enteredTarget == nil ? tr("Добавить и проверить") : tr("Проверить снова"), action: addAndCheck)
                    .disabled(!hasInput || enteredTarget.map { model.busy.contains($0.id) } == true)
            }
            Toggle(tr("Проверять список при смене сети"), isOn: Binding(
                get: { model.automatic }, set: { model.setAutomatic($0) }
            ))
            .toggleStyle(.switch).controlSize(.small)
            .help(tr("При изменении сетевого пути, VPN, DNS или прокси Flow повторит проверки добавленных доменов."))

            if let message = model.message {
                HStack {
                    Label(message, systemImage: "info.circle").font(.callout)
                    Spacer()
                    Button { model.message = nil } label: { Image(systemName: "xmark") }
                        .buttonStyle(.plain).accessibilityLabel(tr("Скрыть сообщение"))
                }
            }

            Divider()
            if let target {
                HStack(alignment: .top, spacing: 12) {
                    List(model.visibleTargets, selection: Binding(get: { target.id }, set: { selection = $0 })) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.domain).lineLimit(1).truncationMode(.middle)
                                Text(item.probeService.title).font(.caption).foregroundStyle(.secondary)
                            }
                            .accessibilityElement(children: .combine)
                            Spacer(minLength: 2)
                            if model.busy.contains(item.id) {
                                ProgressView().controlSize(.mini)
                                    .accessibilityLabel(tr("Проверяется"))
                            }
                        }
                        .tag(item.id)
                        .help("\(item.domain) · \(item.probeService.title)")
                    }
                    .listStyle(.plain)
                    .flowScrollGutter()
                    .scrollContentBackground(.hidden)
                    .accessibilityLabel(tr("Домены"))
                    .frame(minWidth: 120, idealWidth: 168, maxWidth: 180)
                    Divider()
                    ScrollView {
                        detail(target)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .flowScrollGutter()
                    .frame(maxWidth: .infinity)
                }
                .frame(maxHeight: .infinity)
            } else {
                ContentUnavailableView(tr("Добавьте домен для проверки"), systemImage: "point.3.connected.trianglepath.dotted",
                                       description: Text(tr("Выберите службу. Flow проверит DNS, TCP, TLS и покажет интерфейс соединения.")))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding(22)
        .alert(tr("Убрать домен из списка?"), isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }
        ), presenting: deleting) { id in
            Button(tr("Убрать"), role: .destructive) { model.remove(id) }
            Button(tr("Отмена"), role: .cancel) {}
        } message: { id in
            if let item = model.targets.first(where: { $0.id == id }) {
                Text(tr("Проверка \(item.domain) · \(item.probeService.title) и её эталон будут удалены."))
            }
        }
        .alert(tr("Обновить эталон?"), isPresented: $replacingBaseline) {
            Button(tr("Обновить")) { if let target { model.saveBaseline(for: target.id) } }
            Button(tr("Отмена"), role: .cancel) {}
        } message: { Text(tr("Последняя проверка станет новой точкой сравнения.")) }
    }

    private func addAndCheck() {
        guard hasInput, enteredTarget.map({ model.busy.contains($0.id) }) != true else { return }
        if let id = model.addAndCheck(input, service: model.preferredService) {
            selection = id
            input = ""
        }
    }

    private func detail(_ target: RouteTarget) -> some View {
        let isTemporary = model.temporaryTarget?.id == target.id
        return VStack(alignment: .leading, spacing: 12) {
            Text(target.domain).font(.title2.bold())
                .lineLimit(2).truncationMode(.middle).textSelection(.enabled)
                .accessibilityAddTraits(.isHeader).help(target.domain)
            HStack(alignment: .center) {
                Text(target.probeService.title).font(.callout)
                Spacer(minLength: 4)
                Button(target.latest == nil ? tr("Проверить") : tr("Проверить снова")) { model.check([target.id]) }
                    .buttonStyle(.borderedProminent)
                    .disabled(hasInput || model.busy.contains(target.id))
                    .help("\(target.domain) · \(target.probeService.title)")
                    .fixedSize()
                if isTemporary {
                    Button {
                        model.add(target.domain, service: target.probeService)
                    } label: { Image(systemName: "plus") }
                    .accessibilityLabel(tr("Добавить в список")).help(tr("Добавить в список"))
                } else {
                    Button {
                        deleting = target.id
                    } label: { Image(systemName: "trash") }
                    .accessibilityLabel(tr("Убрать домен")).help(tr("Убрать из списка"))
                }
            }
            if !isTemporary {
                Picker(tr("Ожидаемый путь"), selection: Binding(
                    get: { target.expectation }, set: { model.setExpectation($0, for: target.id) }
                )) {
                    ForEach(RouteExpectation.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            if target.probeService == .https {
                Text(tr("Результат показывает путь Flow. У других приложений и внутри VPN путь может отличаться."))
                    .font(.caption)
            } else {
                Text(tr("Почтовые службы проверяются с немедленным TLS. STARTTLS на 143 и 587 не поддерживается."))
                    .font(.caption).foregroundStyle(.secondary)
                Text(tr("Flow открывает TCP и TLS без системного HTTP-прокси. Путь почтового приложения может отличаться."))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if model.busy.contains(target.id) {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small).accessibilityHidden(true)
                    Text(target.latest == nil ? tr("Проверяем маршрут…") : tr("Проверяем снова. Ниже предыдущий результат."))
                }
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            if let latest = target.latest {
                VStack(alignment: .leading, spacing: 4) {
                    Text(latest.connectionSummary).font(.headline)
                    if target.probeService == .https, latest.web == nil {
                        Text(tr("Flow проверил соединение без HTTP-запроса. Ответ сайта неизвестен."))
                            .font(.caption)
                    }
                    Text(tr("Путь Flow · \(latest.observedPath)"))
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    Text(tr("Проверено \(localizedDate(latest.date))"))
                        .font(.caption).foregroundStyle(.secondary)
                    if let verdict = latest.verdict(for: target.expectation) {
                        Text(tr("Сравнение пути · \(verdict)"))
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
                family("IPv4", latest.ipv4, port: target.probeService.port.rawValue)
                family("IPv6", latest.ipv6, port: target.probeService.port.rawValue)
                if let web = latest.web {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(tr("HTTPS с настройками системы")).font(.headline)
                        Text(tr("Конфигурация · \(web.proxyLabel)"))
                        if let status = web.statusCode {
                            Text(tr("Ответ HTTP \(status)"))
                            if web.https.status != .ok { Text(web.https.label) }
                            else if status >= 400 { Text(tr("Служба вернула ошибку HTTP.")) }
                        } else { Text(web.https.label) }
                        if let detail = web.https.technicalDetail { technicalDetail(detail) }
                        if let path = web.path { Text(path.label) }
                        else { Text(tr("Интерфейс соединения не подтверждён")) }
                        if web.proxyUsed == true {
                            Text(tr("Семейство адреса назначения за прокси определяет посредник."))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .font(.callout).textSelection(.enabled)
                }
                Divider()
                if let reference = target.comparison {
                    let source = target.baseline == nil ? tr("Предыдущая проверка") : tr("Сохранённый эталон")
                    Text("\(source) · \(localizedDate(reference.date))")
                        .font(.headline)
                    let changes = latest.differences(from: reference)
                    if changes.isEmpty {
                        Text(tr("Изменений нет")).font(.callout)
                    } else {
                        ForEach(changes, id: \.self) { Text($0).font(.callout).textSelection(.enabled) }
                    }
                }
                if target.baseline != nil {
                    Button(tr("Обновить эталон")) { replacingBaseline = true }
                        .disabled(model.busy.contains(target.id))
                } else if !isTemporary {
                    Button(tr("Сохранить как эталон")) { model.saveBaseline(for: target.id) }
                        .disabled(model.busy.contains(target.id))
                }
            } else if !model.busy.contains(target.id) {
                Text(tr("Нажмите «Проверить», чтобы увидеть DNS, TCP, TLS и интерфейс соединения."))
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func family(_ title: String, _ result: RouteFamilyReport, port: UInt16) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title).font(.headline)
                if let path = result.path { Text(path.label).font(.callout).foregroundStyle(.secondary) }
            }
            if result.addresses.isEmpty {
                Text("DNS · \(result.dns.label)").foregroundStyle(.secondary)
            } else {
                Text("DNS · \(result.addresses.joined(separator: ", "))")
                if let selected = result.selectedAddress {
                    Text(tr("Проверен первый адрес · \(selected)")).foregroundStyle(.secondary)
                    Text("TCP \(port) · \(result.tcp.label)")
                    Text("TLS · \(result.tls.label)")
                    if let detail = result.tcp.technicalDetail ?? result.tls.technicalDetail { technicalDetail(detail) }
                } else {
                    Text("TCP/TLS · \(result.tcp.label)").foregroundStyle(.secondary)
                }
            }
        }
        .font(.callout).textSelection(.enabled)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(.primary.opacity(0.035), in: .rect(cornerRadius: 10))
    }

    private func localizedDate(_ date: Date) -> String {
        date.formatted(Date.FormatStyle(date: .abbreviated, time: .standard).locale(FlowLocalization.shared.language.locale))
    }

    private func technicalDetail(_ detail: String) -> some View {
        DisclosureGroup(tr("Технические подробности")) {
            Text(detail).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
        }
        .disclosureGroupStyle(FlowDisclosureStyle())
    }
}
