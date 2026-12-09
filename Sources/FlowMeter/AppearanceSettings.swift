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
        language = defaults.string(forKey: FlowLanguage.defaultsKey)
            .flatMap(FlowLanguage.init(rawValue:)) ?? .russian
    }

    func applyTheme() {
        NSApp.appearance = theme.appearance
    }
}

struct AppearanceSettingsView: View {
    @ObservedObject var settings: AppearanceSettings
    let onHelp: () -> Void
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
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
        .padding(20)
        .fixedSize(horizontal: false, vertical: true)
        .frame(width: 480)
        .environment(\.locale, settings.language.locale)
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

private struct SettingsRowStyle: LabeledContentStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 12) {
            configuration.label
            Spacer(minLength: 0)
            configuration.content
        }
    }
}
