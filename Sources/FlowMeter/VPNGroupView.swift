import SwiftUI

struct VPNGroupView: View {
    @ObservedObject var model: VPNModel
    @Environment(\.dismiss) private var dismiss
    @State private var draft = VPNServerGroup()
    @State private var removing = false
    @State private var message: String?

    private var existing: Bool { model.serverGroups.contains { $0.id == draft.id } }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(tr("Группы серверов")).font(.title2.bold())
                Spacer()
                Menu(tr("Выбрать группу")) {
                    Button(tr("Новая группа")) { draft = VPNServerGroup(); message = nil }
                    ForEach(model.serverGroups) { group in
                        Button(group.name) { draft = group; message = nil }
                    }
                }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    TextField(tr("Название группы"), text: $draft.name)
                    Picker(tr("Как выбирать сервер"), selection: $draft.mode) {
                        Text(tr("Основной и запасные")).tag(VPNServerGroup.Mode.ordered)
                        Text(tr("Самый быстрый из доступных")).tag(VPNServerGroup.Mode.fastest)
                    }
                    Text(tr("Flow проверяет TCP через HTTPS-запрос к apple.com, а UDP — через DNS-запрос к 1.1.1.1. Следующая проверка начинается через 30 секунд. После двух ошибок подряд Flow меняет маршрут для этого протокола."))
                        .font(.caption).foregroundStyle(.secondary)
                    ForEach(Array(draft.members.enumerated()), id: \.element) { index, id in
                        HStack {
                            Text(String(index + 1)).monospacedDigit().foregroundStyle(.secondary)
                            Text(model.routeNodeName(id) ?? tr("Сервер удалён")).lineLimit(2)
                            Spacer()
                            Button { draft.members.swapAt(index, index - 1) } label: { Image(systemName: "arrow.up") }
                                .disabled(index == 0).accessibilityLabel(tr("Выше"))
                            Button { draft.members.swapAt(index, index + 1) } label: { Image(systemName: "arrow.down") }
                                .disabled(index + 1 == draft.members.count).accessibilityLabel(tr("Ниже"))
                            Button { draft.members.remove(at: index) } label: { Image(systemName: "minus.circle") }
                                .accessibilityLabel(tr("Убрать сервер из группы"))
                        }
                    }
                    Menu(tr("Добавить сервер в группу")) {
                        ForEach(model.profiles) { profile in
                            Menu(profile.displayName) {
                                ForEach(profile.nodes.filter { !$0.usesHapp && !draft.members.contains($0.id) }) { node in
                                    Button(model.routeNodeName(node.id) ?? tr("Сервер")) { draft.members.append(node.id) }
                                }
                            }
                        }
                    }.disabled(draft.members.count >= 32)
                    Divider()
                    Text(tr("Если все серверы недоступны")).font(.headline)
                    Picker(tr("Действие при отказе"), selection: $draft.directIfDown) {
                        Text(tr("Приостановить трафик")).tag(false)
                        Text(tr("Разрешить прямое соединение")).tag(true)
                    }
                    Text(tr("Правило действует для трафика, который проходит через Flow. При остановленном TUN системные соединения могут идти напрямую."))
                        .font(.callout).foregroundStyle(.secondary)
                    if !draft.members.isEmpty && existing {
                        VPNGroupStatusView(model: model, groupID: draft.id)
                    }
                    if let message { Text(message).foregroundStyle(.secondary) }
                }
            }
            if existing && model.routes.contains(where: { $0.isEnabled && $0.serverID == draft.id }) {
                VPNRuleReconnectHint(tunnel: model.tunnel)
            }
            HStack {
                if existing { Button(tr("Удалить группу"), role: .destructive) { removing = true } }
                Spacer()
                if model.savingVault { ProgressView().controlSize(.small) }
                Button(tr("Закрыть")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Сохранить")) {
                    let group = draft
                    Task {
                        guard !model.savingVault else { return }
                        if await model.saveGroup(group) { dismiss() }
                        else { message = model.problem }
                    }
                }.keyboardShortcut(.defaultAction).disabled(draft.name.isEmpty || draft.members.isEmpty)
            }
        }
        .disabled(model.savingVault)
        .interactiveDismissDisabled(model.savingVault)
        .padding(20).frame(width: 472, height: 465)
        .onAppear { if let first = model.serverGroups.first { draft = first } }
        .alert(tr("Удалить группу?"), isPresented: $removing) {
            Button(tr("Удалить"), role: .destructive) {
                let group = draft
                Task {
                    guard !model.savingVault else { return }
                    if await model.removeGroup(group) { draft = model.serverGroups.first ?? VPNServerGroup() }
                    else { message = model.problem }
                }
            }
            Button(tr("Отмена"), role: .cancel) {}
        } message: {
            if model.tunnel.protectionActive && model.routes.contains(where: { $0.isEnabled && $0.serverID == draft.id }) {
                Text(protectedRuleSaveNote)
            } else {
                Text(tr("Трафик правил с этой группой будет приостановлен до выбора другого выхода."))
            }
        }
    }
}

struct VPNGroupStatusView: View {
    @ObservedObject var model: VPNModel
    let groupID: String
    @State private var status: VPNObservedGroupStatus?

    var body: some View {
        Text(description).font(.caption).foregroundStyle(.secondary)
            .task(id: groupID) {
                while !Task.isCancelled {
                    status = await model.currentGroupStatus(groupID)
                    do { try await Task.sleep(for: .seconds(5)) } catch { return }
                }
            }
    }

    private var description: String {
        guard let status else { return tr("Действующий сервер пока не определён.") }
        let tcp = describe(selected: status.selected, reason: status.reason)
        if let udp = status.udpSelected, let reason = status.udpReason, udp != status.selected || reason != status.reason {
            return "TCP · " + tcp + "\nUDP · " + describe(selected: udp, reason: reason)
        }
        return tcp
    }

    private func describe(selected: String, reason code: String) -> String {
        let name = model.outboundName(selected) ?? tr("Не удалось определить")
        let reason: String = switch code {
        case "checking": tr("идёт проверка")
        case "first": tr("первый выбор после проверки")
        case "unavailable": tr("все серверы недоступны")
        case "failover": tr("предыдущий сервер недоступен")
        case "primary_back": tr("основной сервер снова доступен")
        case "faster": tr("подтверждена меньшая задержка")
        case "recovered": tr("соединение восстановлено")
        default: tr("причина неизвестна")
        }
        return name + " · " + reason
    }
}
