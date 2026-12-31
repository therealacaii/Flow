import SwiftUI

extension VPNModel {
    var quitConfirmationTitle: String? {
        if tunnel.quitStopStatus != .stopped || tunnel.protectionActive || selectingTunnelServer {
            return tr("Отключить VPN и выйти…")
        }
        if proxyAction != nil || engine.state == .starting || engine.state == .connected {
            return tr("Остановить прокси и выйти…")
        }
        return nil
    }
}

extension VPNTunnelSettings {
    var trafficTitle: String {
        if mode == .split {
            return includedCIDRs.isEmpty ? tr("Выбрать трафик…") : tr("Выбранные IP-сети")
        }
        return defaultDirect ? tr("Отдельные сайты и приложения") : tr("Весь интернет с учётом правил")
    }
}

struct FlowPanelVPN: View {
    @ObservedObject var model: VPNModel
    let scrolls: Bool
    @Binding var search: String
    let onVPN: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            if let profile = model.selectedProfile {
                serverControls(profile)
                if model.selectedServerWaitsForConnection {
                    Text(tr("Выбранный сервер будет использоваться при следующем подключении."))
                        .font(.caption).foregroundStyle(.secondary)
                }
                if model.canRetryProtectedConfiguration {
                    Button(tr("Переподключить VPN с сохранёнными настройками"), action: model.retryProtectedConfiguration)
                } else if model.canApplySavedProtectedServer {
                    Button(tr("Переключиться на сохранённый сервер"), action: model.applySavedProtectedServer)
                }
                if model.profiles.count > 1 {
                    Picker(tr("Список серверов"), selection: Binding(get: { model.selectedProfileID }, set: {
                        if let id = $0 { Task { await model.selectProfile(id) } }
                    })) {
                        ForEach(model.profiles) { item in
                            Text(item.displayName).tag(Optional(item.id))
                        }
                    }
                    .help(profile.displayName)
                    .disabled(!model.canChooseServer)
                } else {
                    Text(profile.displayName)
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                        .help(profile.displayName)
                }
                if profile.nodes.isEmpty {
                    importButton
                } else {
                    VPNServerRows(model: model, profile: profile,
                                  maxListHeight: scrolls || profile.nodes.count > 6 ? 134 : nil,
                                  search: $search) { choice in
                        Task { await model.chooseServer(choice) }
                    }
                }
                if let summary = model.testSummary {
                    Text(summary).font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            } else if !model.loaded && model.problem == nil {
                ProgressView(tr("Загрузка списков…"))
            } else if model.loaded {
                importButton
            } else {
                Button(tr("Повторить загрузку")) { model.loadInBackground() }
                    .disabled(model.loadingVault)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var importButton: some View {
        Button(tr("Добавить сервер или подписку…"), systemImage: "plus") {
            model.requestedImport = true
            onVPN()
        }
        .disabled(!model.canChooseServer)
    }

    private func serverControls(_ profile: VPNProfile) -> some View {
        HStack(spacing: 8) {
            if model.testing {
                ProgressView().controlSize(.small).accessibilityHidden(true)
                Text(tr("Проверено \(model.tests.count) из \(model.testNodeCount)"))
                    .font(.caption.monospacedDigit())
            } else {
                Text(tr("Серверов: \(profile.nodes.count)")).font(.callout.weight(.medium))
            }
            Spacer(minLength: 0)
            if model.testing {
                Button(tr("Отменить проверку"), action: model.cancelTesting)
            } else {
                Button(tr("Проверить задержку"), systemImage: "gauge.with.dots.needle.67percent") {
                    Task { await model.checkServerLatencyOnly() }
                }
                .disabled(profile.nodes.isEmpty || !model.canChooseServer)
                .help(tr("HTTPS до Apple через все серверы списка (\(profile.nodes.count))."))
            }
        }
    }
}
