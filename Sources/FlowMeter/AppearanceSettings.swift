import AppKit
import SwiftUI

enum FlowTheme: String, CaseIterable {
    case system, light, dark

    var title: String {
        switch self {
        case .system: tr("Как в macOS")
        case .light: tr("Светлая")
        case .dark: tr("Тёмная")
        }
    }

    var appearance: NSAppearance? {
        switch self {
        case .system: nil
        case .light: NSAppearance(named: .aqua)
        case .dark: NSAppearance(named: .darkAqua)
        }
    }
}

enum PanelTransparency: String, CaseIterable {
    case system, reduced, opaque

    var title: String {
        switch self {
        case .system: tr("Системная")
        case .reduced: tr("Приглушённая")
        case .opaque: tr("Непрозрачная")
        }
    }
}

@MainActor
final class AppearanceSettings: ObservableObject {
    private let defaults: UserDefaults

    @Published var theme: FlowTheme {
        didSet {
            defaults.set(theme.rawValue, forKey: "appearance.theme")
            applyTheme()
        }
    }
    @Published var transparency: PanelTransparency {
        didSet { defaults.set(transparency.rawValue, forKey: "appearance.panelTransparency") }
    }
    @Published var animatesPanel: Bool {
        didSet { defaults.set(animatesPanel, forKey: "appearance.animatesPanel") }
    }
    @Published var panelLayout: FlowPanelLayout {
        didSet {
            defaults.set(panelLayout.order.map(\.rawValue), forKey: "appearance.panelOrder")
            defaults.set(panelLayout.order.filter { panelLayout.hidden.contains($0) }.map(\.rawValue),
                         forKey: "appearance.hiddenPanelSections")
        }
    }
    @Published var monitorsApplicationTraffic: Bool {
        didSet { defaults.set(monitorsApplicationTraffic, forKey: "traffic.monitorsApplications") }
    }
    @Published var monitorsAdapterTraffic: Bool {
        didSet { defaults.set(monitorsAdapterTraffic, forKey: "traffic.monitorsAdapters") }
    }
    @Published var language: FlowLanguage {
        didSet {
            defaults.set(language.rawValue, forKey: FlowLanguage.defaultsKey)
            FlowLocalization.shared.language = language
        }
    }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        theme = defaults.string(forKey: "appearance.theme").flatMap(FlowTheme.init(rawValue:)) ?? .system
        transparency = defaults.string(forKey: "appearance.panelTransparency")
            .flatMap(PanelTransparency.init(rawValue:)) ?? .system
        animatesPanel = defaults.object(forKey: "appearance.animatesPanel") as? Bool ?? true
        panelLayout = FlowPanelLayout(
            order: (defaults.stringArray(forKey: "appearance.panelOrder") ?? []).compactMap(FlowPanelSection.init(rawValue:)),
            hidden: Set((defaults.stringArray(forKey: "appearance.hiddenPanelSections") ?? [])
                .compactMap(FlowPanelSection.init(rawValue:)))
        )
        monitorsApplicationTraffic = defaults.object(forKey: "traffic.monitorsApplications") as? Bool ?? true
        monitorsAdapterTraffic = defaults.object(forKey: "traffic.monitorsAdapters") as? Bool ?? true
        language = defaults.string(forKey: FlowLanguage.defaultsKey)
            .flatMap(FlowLanguage.init(rawValue:)) ?? .russian
    }

    func applyTheme() {
        NSApp.appearance = theme.appearance
    }
}

struct AppearanceSettingsView: View {
    @ObservedObject var settings: AppearanceSettings
    let updates: FlowUpdates
    let onHelp: () -> Void
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ScrollView {
            contents
                .padding(20)
        }
        .scrollBounceBehavior(.basedOnSize)
        .environment(\.locale, settings.language.locale)
    }

    private var contents: some View {
        VStack(alignment: .leading, spacing: 18) {
            settingsSection(tr("Общие")) {
                LabeledContent(tr("Язык")) {
                    Picker(tr("Язык"), selection: $settings.language) {
                        ForEach(FlowLanguage.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    .labelsHidden()
                    .fixedSize()
                    .flowHoverHelp(tr("Язык интерфейса и встроенной справки."))
                }
                .padding(.vertical, 8)
            }
            if let installedVersion = updates.installedVersion {
                settingsSection(tr("Обновления")) {
                    FlowUpdateSettings(updates: updates, installedVersion: installedVersion)
                }
            }
            settingsSection(tr("Мониторинг")) {
                Toggle(isOn: $settings.monitorsApplicationTraffic) {
                    Text(tr("Собирать трафик по приложениям"))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .toggleStyle(.switch)
                .padding(.vertical, 8)
                Divider()
                Toggle(isOn: $settings.monitorsAdapterTraffic) {
                    Text(tr("Собирать трафик Wi‑Fi и Ethernet"))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .toggleStyle(.switch)
                .padding(.vertical, 8)
                accessibilityNote(tr("Чтобы остановить сбор трафика в фоне, выключите оба переключателя. История сохранится, VPN продолжит работать."))
            }
            settingsSection(tr("Оформление")) {
                LabeledContent(tr("Тема")) {
                    Picker(tr("Тема"), selection: $settings.theme) {
                        ForEach(FlowTheme.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .frame(width: 310)
                    .flowHoverHelp(tr("Оформление Flow. «Как в macOS» следует системной теме."))
                }
                .padding(.vertical, 8)
            }
            settingsSection(tr("Панель в строке меню")) {
                LabeledContent(tr("Прозрачность Liquid Glass")) {
                    Picker(tr("Прозрачность Liquid Glass"), selection: $settings.transparency) {
                        ForEach(PanelTransparency.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    .labelsHidden()
                    .fixedSize()
                    .disabled(reduceTransparency)
                    .flowHoverHelp(tr("Выберите, насколько фон виден через панель в строке меню."))
                }
                .padding(.vertical, 8)
                if reduceTransparency {
                    accessibilityNote(tr("В macOS включено уменьшение прозрачности. Панель непрозрачна."))
                }
                Divider()
                let animationTitle = tr("Анимировать переключение объёма и скорости")
                LabeledContent(animationTitle) {
                    Toggle(animationTitle, isOn: $settings.animatesPanel)
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .fixedSize()
                        .disabled(reduceMotion)
                        .flowHoverHelp(tr("Плавное переключение между объёмом и скоростью в панели Flow."))
                }
                .padding(.vertical, 8)
                if reduceMotion {
                    accessibilityNote(tr("В macOS включено уменьшение движения."))
                }
                Divider()
                panelSectionSettings
            }
            settingsSection(tr("Справка")) {
                LabeledContent {
                    Button(tr("Открыть справку"), action: onHelp)
                        .accessibilityLabel(tr("Открыть справку"))
                        .flowHoverHelp(tr("Открыть руководство Flow с поиском по разделам."))
                } label: {
                    Label(tr("Руководство Flow"), systemImage: "book.closed")
                }
                .padding(.vertical, 8)
            }
            settingsSection(tr("О приложении")) {
                let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
                LabeledContent(tr("Версия")) {
                    Text(version ?? "—").foregroundStyle(.secondary)
                }
                .padding(.vertical, 8)
                Divider()
                LabeledContent(tr("Разработчик")) {
                    Text("Maksim Ziryanov").foregroundStyle(.secondary)
                }
                .padding(.vertical, 8)
            }
        }
        .labeledContentStyle(SettingsRowStyle())
    }

    private var panelSectionSettings: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(tr("Разделы панели"))
                .font(.subheadline.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            Text(tr("Скрытие разделов не останавливает сбор трафика. Отключить его можно в разделе «Мониторинг»."))
                .font(.callout)
                .foregroundStyle(.secondary)
            ForEach(settings.panelLayout.order) { section in
                let order = settings.panelLayout.order
                let index = order.firstIndex(of: section) ?? 0
                HStack(spacing: 8) {
                    Toggle(section.title, isOn: Binding(
                        get: { !settings.panelLayout.hidden.contains(section) },
                        set: { settings.panelLayout.setVisible($0, for: section) }
                    ))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    moveButton(section, symbol: "chevron.up", label: tr("Переместить «\(section.title)» выше"), offset: -1)
                        .disabled(index == order.startIndex)
                    moveButton(section, symbol: "chevron.down", label: tr("Переместить «\(section.title)» ниже"), offset: 1)
                        .disabled(index == order.count - 1)
                }
            }
            Button(tr("Восстановить порядок и видимость")) { settings.panelLayout = FlowPanelLayout() }
                .disabled(settings.panelLayout == FlowPanelLayout())
                .padding(.top, 4)
        }
        .padding(.vertical, 10)
    }

    private func moveButton(_ section: FlowPanelSection, symbol: String, label: String, offset: Int) -> some View {
        Button {
            guard let index = settings.panelLayout.order.firstIndex(of: section) else { return }
            settings.panelLayout.move(from: index, by: offset)
        } label: {
            Image(systemName: symbol).frame(width: 20, height: 20)
        }
        .accessibilityLabel(label)
        .flowHoverHelp(label)
    }

    private func settingsSection<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline)
                .accessibilityAddTraits(.isHeader)
                .padding(.horizontal, 10)
            VStack(alignment: .leading, spacing: 0, content: content)
                .padding(.horizontal, 10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.primary.opacity(0.04), in: .rect(cornerRadius: 10))
        }
    }

    private func accessibilityNote(_ note: String) -> some View {
        Text(note).font(.callout).foregroundStyle(.secondary)
            .padding(.bottom, 8)
    }
}

private struct FlowUpdateSettings: View {
    @Bindable var updates: FlowUpdates
    let installedVersion: String

    var body: some View {
        Toggle(isOn: $updates.checksAutomatically) {
            Text(tr("Проверять обновления автоматически"))
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .toggleStyle(.switch)
        .padding(.vertical, 8)
        Text(tr("Flow запрашивает версию на GitHub при запуске и каждые 12 часов. При ошибке первая повторная проверка — через 30 минут. Мониторинг трафика на это не влияет."))
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.bottom, 8)
        Divider()
        LabeledContent {
            Button(tr("Проверить обновления")) { updates.check() }
                .disabled(updates.isChecking)
                .accessibilityLabel(tr("Проверить обновления"))
        } label: {
            Text(tr("Установлен Flow \(installedVersion)"))
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 8)
        if updates.isChecking {
            HStack {
                ProgressView().controlSize(.small).accessibilityHidden(true)
                Text(tr("Проверяем GitHub Releases…"))
            }
            .font(.callout)
            .foregroundStyle(.secondary)
        } else if updates.result == .failed {
            Text(tr("Не удалось проверить GitHub Releases. Повторите попытку."))
                .font(.callout)
                .foregroundStyle(.secondary)
        } else if updates.result == .checked && updates.update == nil {
            Text(tr("Доступных обновлений нет."))
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        if let update = updates.update {
            let title = updates.result == .failed ? tr("Последний найденный релиз: Flow \(update.version)") : tr("Доступен Flow \(update.version)")
            LabeledContent(title) {
                HStack(spacing: 8) {
                    Link(tr("Скачать обновление"), destination: update.downloadURL)
                        .buttonStyle(.bordered)
                        .accessibilityLabel(tr("Скачать Flow \(update.version)"))
                    Link(tr("О релизе"), destination: update.releaseURL)
                        .accessibilityLabel(tr("Описание релиза Flow \(update.version) на GitHub"))
                }
            }
            .padding(.vertical, 8)
        }
    }
}

private struct SettingsRowStyle: LabeledContentStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 12) {
            configuration.label
            Spacer(minLength: 0)
            configuration.content
        }
    }
}
