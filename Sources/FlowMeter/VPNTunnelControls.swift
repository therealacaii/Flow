import SwiftUI

extension TunnelLocalReadiness {
    var statusTitle: String? {
        switch self {
        case .interfaceMissing: tr("Интерфейс VPN недоступен · проверяем снова")
        case .unverified: tr("Проверяем состояние туннеля VPN")
        case .ready: nil
        }
    }
}

/// Shares the same live model in the VPN window and the menu-bar panel.
struct VPNTunnelControls: View {
    @ObservedObject var model: VPNModel
    @ObservedObject var tunnel: TunnelEngine
    var compact = false
    var onChooseServer: (() -> Void)? = nil
    var onEditRouting: (() -> Void)? = nil

    var label: String {
        if tunnel.state == .stopping && tunnel.policyCommitUnconfirmed { return tr("Отключение…") }
        if tunnel.policyCommitUnconfirmed && tunnel.state == .connected { return tr("Отключить VPN") }
        if model.applyingTunnelConfiguration { return tr("Отменить") }
        if model.selectingTunnelServer || model.switchingTunnelServer && tunnel.state != .stopping { return tr("Отменить") }
        return switch tunnel.state {
        case .preparing, .authorizing: tr("Отменить")
        case .connected: tr("Отключить VPN")
        case .stopping: tr("Отключение…")
        case .off: tr("Подключить VPN")
        case .failed: tr("Повторить подключение")
        }
    }

    private var canBegin: Bool {
        !model.selectingTunnelServer && !model.switchingTunnelServer && !model.applyingTunnelConfiguration &&
            (tunnel.state == .off || tunnel.state == .failed)
    }
    private var inProgress: Bool {
        model.applyingTunnelConfiguration || model.switchingTunnelServer || model.selectingTunnelServer || tunnel.state == .preparing ||
            tunnel.state == .authorizing || tunnel.state == .stopping
    }

    var statusTitle: String {
        if tunnel.state == .stopping && tunnel.policyCommitUnconfirmed { return tr(verbatim: tunnel.message) }
        if tunnel.state == .connected {
            if tunnel.retainedGuardWithoutPeer {
                return tunnel.protectionActive ? tr("Kill switch удерживает трафик") : tr("Состояние защиты не подтверждено")
            }
            if tunnel.strictGuardRetryInFlight { return tr("Восстановление VPN · защита включена") }
            if tunnel.strictGuardNeedsRecovery || tunnel.strictGuardBackupLost {
                return tr("VPN остановлен · трафик по правилам заблокирован")
            }
            if tunnel.policyCommitUnconfirmed { return tr("Правила VPN не подтверждены") }
            if let localStatus = tunnel.ordinaryTunnelReadiness.statusTitle { return localStatus }
            if !tunnel.routingConfirmed && !tunnel.routerUnavailable && !tunnel.relayUnavailable &&
                !model.applyingTunnelConfiguration && !model.switchingTunnelServer {
                return tr("Проверяем состояние туннеля VPN")
            }
        }
        if model.applyingTunnelConfiguration { return tr("Обновляем настройки VPN…") }
        if model.switchingTunnelServer { return tr("Переключаем сервер VPN…") }
        if model.selectingTunnelServer { return tr("Подбор сервера") }
        return switch tunnel.state {
        case .off: tr("VPN выключен")
        case .preparing: tr("Подключение VPN")
        case .authorizing: tr("Ожидание разрешения")
        case .connected:
            if tunnel.routerUnavailable { tr("Туннель восстанавливается · трафик заблокирован") }
            else if tunnel.relayUnavailable { tr("VPN недоступен · правила защищены") }
            else {
                switch tunnel.upstreamHealth {
                case .reachable: tr("VPN подключён")
                case .unreachable: tr("Туннель запущен · выход не подтверждён")
                case .checking: tr("Туннель запущен · проверяем выход")
                case .unknown: tr("Туннель запущен")
                }
            }
        case .stopping: tr(verbatim: tunnel.message)
        case .failed: tr("Ошибка VPN")
        }
    }

    var activeScope: String? {
        model.connectedTrafficScope.map { tr("Действующая область VPN · \($0)") }
    }

    var upstreamProbeStatus: String? {
        guard tunnel.state == .connected, !tunnel.routerUnavailable, !tunnel.relayUnavailable,
              tunnel.routingConfirmed, !tunnel.policyCommitUnconfirmed,
              tunnel.ordinaryTunnelReadiness == .ready,
              !model.switchingTunnelServer, !model.applyingTunnelConfiguration else { return nil }
        switch tunnel.upstreamHealth {
        case .unknown: return nil
        case .checking: return tr("Проверяем HTTPS до Apple через основной выход")
        case .reachable, .unreachable:
            let result = tunnel.upstreamHealth == .reachable
                ? tr("HTTPS до Apple · есть ответ")
                : tr("HTTPS до Apple · проверка не прошла")
            guard let checkedAt = tunnel.upstreamCheckedAt else { return result }
            let date = Calendar.current.isDateInToday(checkedAt) ? Date.FormatStyle.DateStyle.omitted : .abbreviated
            let time = checkedAt.formatted(Date.FormatStyle(date: date, time: .shortened)
                .locale(FlowLocalization.shared.language.locale))
            return tr("\(result) · \(time)")
        }
    }

    var strictGuardDetail: String? {
        guard tunnel.state == .connected else { return nil }
        if tunnel.retainedGuardWithoutPeer { return tr(verbatim: tunnel.message) }
        if tunnel.strictGuardRetryInFlight { return tr("Ожидаем подтверждения маршрутизатора.") }
        if tunnel.strictGuardBackupLost {
            return tr("Резерв защиты недоступен. Чтобы подключиться заново, явно отключите VPN.")
        }
        if tunnel.strictGuardNeedsRecovery {
            return tr("Системный помощник остановился. Восстановите VPN с сохранением защиты или явно отключите его.")
        }
        return nil
    }

    var canRecoverStrictGuard: Bool {
        tunnel.state == .connected && (tunnel.strictGuardNeedsRecovery || tunnel.strictGuardRetryInFlight) &&
            !tunnel.retainedGuardWithoutPeer && !tunnel.strictGuardBackupLost
    }

    @ViewBuilder var strictDisconnectButton: some View {
        if canRecoverStrictGuard {
            Button(tr("Отключить VPN"), action: model.toggleTunnel)
                .buttonStyle(.borderless)
                .disabled(disabled)
        }
    }

    @ViewBuilder var strictRecoveryButton: some View {
        if canRecoverStrictGuard {
            Button(tunnel.strictGuardRetryInFlight ? tr("Восстановление…") : tr("Восстановить VPN"), action: tunnel.retryStrictGuard)
                .buttonStyle(.borderedProminent)
                .disabled(tunnel.strictGuardRetryInFlight)
                .fixedSize()
                .help(tr("Повторить подключение, удерживая защищённый трафик"))
        }
    }

    @ViewBuilder var savedRoutingNotice: some View {
        if let failure = model.savedRoutingFailure {
            VStack(alignment: .leading, spacing: 5) {
                Label(tr("Сохранённые правила не применены"), systemImage: "exclamationmark.triangle")
                    .font(.callout.weight(.medium))
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                if model.observedTunnelSettings != nil {
                    Text(tr("Действует прежний маршрут."))
                        .font(.caption).foregroundStyle(.secondary)
                }
                if !failure.message.isEmpty {
                    Text(failure.message)
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(compact ? 2 : 3)
                        .fixedSize(horizontal: false, vertical: true)
                        .help(failure.message)
                }
                if strictGuardDetail == nil {
                    if let action = model.savedRoutingRecoveryAction {
                        let title = action == .connect ? tr("Подключить с сохранёнными правилами")
                            : (tunnel.protectionActive ? tr("Повторить применение") : tr("Переподключить VPN"))
                        Button(title, action: model.recoverSavedRouting)
                        .buttonStyle(.bordered)
                    }
                    if let onEditRouting {
                        Button(tr("Исправить правила…"), action: onEditRouting)
                            .buttonStyle(.borderless)
                            .disabled(!model.canChooseServer)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .contain)
        }
    }

    private var indicator: VPNMenuBarIndicator {
        VPNMenuBarIndicator(state: tunnel.state, protectionActive: tunnel.protectionActive,
                            relayUnavailable: tunnel.relayUnavailable, routerUnavailable: tunnel.routerUnavailable,
                            upstreamVerified: tunnel.upstreamHealth == .reachable && tunnel.routingConfirmed)
    }

    var failureMessage: String? {
        tunnel.state == .failed ? tr(verbatim: tunnel.message) : nil
    }

    private var statusIcon: String {
        switch tunnel.state {
        case .connected: indicator == .blocking ? "lock.shield" :
            (indicator == .connected ? "checkmark.shield.fill" : "shield")
        case .failed: "exclamationmark.triangle"
        case .authorizing: "lock.shield"
        default: "shield"
        }
    }

    var canRestartProtectedRouter: Bool {
        tunnel.state == .connected && tunnel.protectionActive && !canRecoverStrictGuard &&
            !tunnel.routerUnavailable && !tunnel.policyCommitUnconfirmed &&
            !model.applyingTunnelConfiguration && !model.switchingTunnelServer
    }

    private var disabled: Bool {
        if tunnel.state == .stopping && tunnel.policyCommitUnconfirmed { return true }
        if model.applyingTunnelConfiguration { return false }
        if model.switchingTunnelServer { return tunnel.state == .stopping }
        if model.selectingTunnelServer { return false }
        return switch tunnel.state {
        case .stopping: true
        case .preparing, .authorizing, .connected: false
        case .off, .failed: !model.canStartTunnel
        }
    }

    var body: some View {
        if compact {
            Group {
                if canRecoverStrictGuard {
                    strictRecoveryButton
                } else if model.savedRoutingRecoveryAction != .connect {
                    connectionButton
                }
            }
            .controlSize(.small)
        } else {
            VStack(alignment: .leading, spacing: 9) {
                workspaceStatus
                savedRoutingNotice
            }
            .padding(12)
            .background(.primary.opacity(0.05), in: .rect(cornerRadius: 10))
        }
    }

    private var workspaceStatus: some View {
        HStack(alignment: .top, spacing: 12) {
            if inProgress {
                ProgressView().controlSize(.small).frame(width: 20, height: 20)
                    .accessibilityHidden(true)
            } else {
                Image(systemName: statusIcon)
                    .font(.title3)
                    .foregroundStyle(indicator == .connected ? Color(nsColor: .systemGreen) : .secondary)
                    .frame(width: 20, height: 20)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(statusTitle).font(.headline)
                    .accessibilityAddTraits(.isHeader)
                if model.observedTunnelSettings != nil, let name = model.activeTunnelServerName {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(tr("Сейчас · \(name)")).font(.callout)
                            .lineLimit(2).truncationMode(.middle)
                            .fixedSize(horizontal: false, vertical: true)
                            .help(name)
                        if let onChooseServer {
                            Button(tr("Сменить…"), action: onChooseServer)
                                .buttonStyle(.borderless)
                                .fixedSize()
                                .accessibilityLabel(tr("Сменить сервер VPN"))
                                .disabled(!model.canChooseServer)
                        }
                    }
                }
                if let activeScope {
                    Text(activeScope)
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let upstreamProbeStatus {
                    Text(upstreamProbeStatus)
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .help(tr("Проверяется контрольный HTTPS-адрес через основной выход VPN. Другие сайты и правила проверяются отдельно."))
                }
                if let detail {
                    Text(detail)
                        .font(.callout).foregroundStyle(.secondary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                        .help(detail)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            VStack(alignment: .trailing, spacing: 6) {
                if canRecoverStrictGuard {
                    strictRecoveryButton
                    strictDisconnectButton
                } else if model.savedRoutingRecoveryAction != .connect {
                    connectionButton
                }
                if canRestartProtectedRouter {
                    Button(tr("Перезапустить туннель"), action: tunnel.restartProtectedRouter)
                        .buttonStyle(.borderless)
                        .help(tr("Перезапускает действующую конфигурацию с сохранением защиты."))
                }
            }
        }
    }

    @ViewBuilder private var connectionButton: some View {
        if tunnel.state == .stopping && disabled {
            if compact {
                ProgressView().controlSize(.small).frame(width: 33, height: 20)
                    .accessibilityHidden(true)
            }
        } else if compact && (canBegin && tunnel.state == .off || tunnel.state == .connected && !inProgress) {
            compactPowerButton
        } else if canBegin {
            Button(compact && tunnel.state == .failed ? tr("Повторить") : label, action: model.toggleTunnel)
                .buttonStyle(.borderedProminent)
                .accessibilityLabel(label)
                .flowHoverHelp(label)
                .disabled(disabled)
                .fixedSize()
        } else {
            Button(label, action: model.toggleTunnel)
                .buttonStyle(.bordered)
                .disabled(disabled)
                .fixedSize()
        }
    }

    @ViewBuilder private var compactPowerButton: some View {
        let showsConnected = indicator == .connected
        let actionTitle = tunnel.state == .connected ? tr("Отключить") : tr("Включить")
        let content = Label(actionTitle, systemImage: "power")
            .labelStyle(.titleAndIcon)
            .lineLimit(1)
        let button = Button(action: model.toggleTunnel) {
            if showsConnected {
                // A nonactivating panel can render a prominent button's tint as gray.
                content
                    .foregroundStyle(.black)
                    .padding(.horizontal, 7)
                    .frame(minHeight: 20)
                    .background(Color(nsColor: .systemGreen), in: .rect(cornerRadius: 5))
                    .contentShape(.rect(cornerRadius: 5))
            } else {
                content
            }
        }
        .accessibilityLabel(label)
        .flowHoverHelp(label)
        .disabled(disabled)
        .fixedSize()

        if showsConnected {
            button.buttonStyle(.borderless)
        } else {
            button.buttonStyle(.bordered)
        }
    }

    private var detail: String? {
        if let strictGuardDetail { return strictGuardDetail }
        if tunnel.policyCommitUnconfirmed { return tr(verbatim: tunnel.message) }
        if (model.switchingTunnelServer || model.applyingTunnelConfiguration) && tunnel.protectionActive {
            return tr("Kill switch защищает трафик по правилам VPN во время переключения.")
        }
        if model.switchingTunnelServer || model.applyingTunnelConfiguration { return nil }
        if model.selectingTunnelServer { return tr("Проверяем доступные серверы перед подключением.") }
        if tunnel.state == .connected {
            if tunnel.routerUnavailable {
                return tr("На время восстановления трафик, проходящий через туннель, заблокирован. Это может затронуть прямые правила.")
            }
            if tunnel.relayUnavailable {
                if let failure = tunnel.xrayFailureMessage { return tr(verbatim: failure) }
                return tr("Kill switch блокирует трафик по правилам, пока VPN восстанавливается.")
            }
            guard tunnel.routingConfirmed else { return nil }
            if model.savedRoutingFailure != nil {
                if tunnel.upstreamHealth == .unreachable {
                    return tr("Проверьте нужный сайт или выберите другой сервер.")
                }
                return nil
            }
            if model.canRetryProtectedConfiguration { return model.protectedConfigurationStatus }
            if model.canApplySavedProtectedServer {
                return tr("Продолжает действовать прежний сервер. Можно повторить переключение с включённым kill switch.")
            }
            if model.tunnelHasPendingConfiguration {
                return tunnel.protectionActive ? model.protectedConfigurationStatus : tr("Действует прежняя конфигурация VPN. Проверьте сохранённые изменения.")
            }
            if tunnel.upstreamHealth == .unreachable {
                return tr("Проверьте нужный сайт или выберите другой сервер.")
            }
            if tunnel.protectionActive { return tr("Kill switch включён для трафика по правилам VPN.") }
            return nil
        }
        if tunnel.state == .failed || tunnel.state == .stopping { return nil }
        if tunnel.state != .off { return tr(verbatim: tunnel.message) }
        if !model.loaded { return tr("Загружаем настройки подключения.") }
        if model.selectedNode == nil { return tr("Добавьте сервер или подписку для подключения.") }
        if model.selectedUsesLocalProxy { return tr("Этот сервер настроен как локальный прокси.") }
        if let serverTitle { return tr("Сервер для подключения · \(serverTitle)") }
        return tr("Готов к подключению.")
    }

    private var serverTitle: String? {
        if model.selectsServerAutomatically { return tr("Автовыбор") }
        return model.selectedNode.map { model.serverLabel(for: $0) }
    }
}
