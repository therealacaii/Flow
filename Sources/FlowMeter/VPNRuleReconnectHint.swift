import SwiftUI

@MainActor var protectedTunnelChangesNote: String {
    tr("Действует прежняя конфигурация. Сохранённые изменения вступят в силу при следующем подключении.")
}

@MainActor var protectedRuleSaveNote: String {
    tr("Flow попробует обновить правила с включённым Kill switch. Действующие правила будут показаны после подтверждения.")
}

struct VPNRuleReconnectHint: View {
    @ObservedObject var tunnel: TunnelEngine

    var body: some View {
        if tunnel.state == .connected {
            Text(tunnel.protectionActive
                 ? protectedRuleSaveNote
                 : tr("После сохранения Flow попробует переподключить VPN с новыми правилами."))
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
