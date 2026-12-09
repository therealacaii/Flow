import SwiftUI

struct VPNTunnelSettingsView: View {
    @ObservedObject var model: VPNModel
    @ObservedObject private var tunnel: TunnelEngine
    @Environment(\.dismiss) private var dismiss
    @State private var mode: VPNTunnelMode
    @State private var included: String
    @State private var excluded: String
    @State private var defaultDirect: Bool

    init(model: VPNModel) {
        self.model = model
        self.tunnel = model.tunnel
        let saved = model.tunnelSettings
        _mode = State(initialValue: saved.mode)
        _included = State(initialValue: saved.includedCIDRs.joined(separator: "\n"))
        _excluded = State(initialValue: saved.excludedCIDRs.joined(separator: "\n"))
        _defaultDirect = State(initialValue: saved.defaultDirect)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(tr("Что проходит через туннель")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
            Picker(tr("Трафик Mac"), selection: $mode) {
                Text(tr("Только выбранные сети")).tag(VPNTunnelMode.split)
                Text(tr("Весь интернет")).tag(VPNTunnelMode.full)
            }
            .pickerStyle(.segmented)
            .onChange(of: mode) { _, value in
                if value == .split { defaultDirect = false }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if mode == .split {
                        addresses(tr("Сети для туннеля"), text: $included,
                                  hint: tr("Введите IPv4, IPv6 или диапазон, например 10.20.0.0/16. Туннель сохранит настройки DNS вашего Mac."))
                    } else {
                        Text(defaultDirect ? tr("Flow обрабатывает DNS для сайтов из правил. Остальные DNS-запросы используют настройки macOS.")
                             : tr("Flow перехватывает DNS-запросы IPv4 и IPv6. Поставщик DNS выбран в настройках списка серверов."))
                            .foregroundStyle(.secondary)
                    }
                    addresses(tr("Сети в обход туннеля"), text: $excluded,
                              hint: tr("Можно оставить пустым. Например, укажите подсеть домашнего роутера, чтобы сохранить доступ к принтеру."))
                    Divider()
                    Text(tr("Если ни одно правило не подошло")).font(.headline)
                    Picker(tr("Маршрут по умолчанию"), selection: $defaultDirect) {
                        Text(tr("Через VPN-сервер")).tag(false)
                        Text(tr("Напрямую")).tag(true)
                    }
                    .pickerStyle(.radioGroup)
                    Text(tr("Для VPN только у отдельных приложений или сайтов выберите «Весь интернет» и «Напрямую». В правилах укажите нужным приложениям или доменам действие «Через сервер»."))
                        .font(.callout).foregroundStyle(.secondary)
                    if tunnel.state == .connected {
                        Text(tunnel.protectionActive ? protectedTunnelChangesNote
                             : tr("При сохранении активный VPN переподключится."))
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            .flowScrollGutter()
            VPNProblemLine(model: model)
            Divider()
            HStack {
                Spacer()
                if model.savingVault { ProgressView().controlSize(.small) }
                Button(tr("Отмена")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Сохранить")) {
                    let settings = VPNTunnelSettings(mode: mode, includedCIDRs: entries(included),
                                                     excludedCIDRs: entries(excluded), defaultDirect: defaultDirect)
                    Task { if await model.updateTunnelSettings(settings) { dismiss() } }
                }.keyboardShortcut(.defaultAction)
            }
        }
        .disabled(model.savingVault)
        .interactiveDismissDisabled(model.savingVault)
        .padding(22)
        .frame(width: 490, height: 515)
    }

    private func addresses(_ title: String, text: Binding<String>, hint: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.headline)
            TextField(tr("IPv4 или IPv6, по одному в строке"), text: text, axis: .vertical)
                .textFieldStyle(.roundedBorder)
                .flowScrollGutter()
                .font(.body.monospaced())
                .lineLimit(2...5)
                .accessibilityLabel(title)
            Text(hint).font(.callout).foregroundStyle(.secondary)
        }
    }

    private func entries(_ text: String) -> [String] {
        text.split { $0.isWhitespace || $0 == "," }.map(String.init)
    }
}
