import SwiftUI

extension VPNTestResult {
    var httpsSummary: String {
        let summary = milliseconds == nil ? tr("Сбой HTTPS до Apple") : tr("HTTPS до Apple · \(displayValue)")
        switch origin {
        case .current: return summary
        case .beforeNetworkChange: return tr("До смены сети · \(summary)")
        case .cached: return tr("До запуска Flow · \(summary)")
        }
    }

    var measurementHelp: String {
        let date = measuredAt.formatted(Date.FormatStyle(date: .abbreviated, time: .shortened)
            .locale(FlowLocalization.shared.language.locale))
        return httpsSummary + " · " + date
    }
}

struct VPNServerRowText {
    let name: String
    let protocolName: String
    let role: String?
    let action: String?
    let test: VPNTestResult?

    var spoken: String {
        [name, protocolName, role, action, test?.httpsSummary].compactMap { $0 }.joined(separator: ", ")
    }

    var help: String {
        [name, protocolName, action, test?.measurementHelp].compactMap { $0 }.joined(separator: "\n")
    }
}

struct VPNServerRows: View {
    @ObservedObject var model: VPNModel
    @ObservedObject private var tunnel: TunnelEngine
    @ObservedObject private var engine: VPNEngine
    let profile: VPNProfile
    var maxListHeight: CGFloat?
    let onSelection: (VPNServerChoice) -> Void
    private let externalSearch: Binding<String>?
    @State private var localSearch = ""
    @State private var keyboard = VPNServerKeyboard()

    init(model: VPNModel, profile: VPNProfile, maxListHeight: CGFloat? = nil,
         search: Binding<String>? = nil, onSelection: @escaping (VPNServerChoice) -> Void) {
        self.model = model
        self.tunnel = model.tunnel
        self.engine = model.engine
        self.profile = profile
        self.maxListHeight = maxListHeight
        self.externalSearch = search
        self.onSelection = onSelection
    }

    func matchingNodes(_ term: String) -> [VPNNode] {
        term.isEmpty ? profile.nodes : profile.nodes.filter {
            model.serverLabel(for: $0, in: profile.id).localizedStandardContains(term) ||
                $0.protocolName.localizedStandardContains(term)
        }
    }

    func rowText(for node: VPNNode) -> VPNServerRowText {
        VPNServerRowText(name: model.serverLabel(for: node, in: profile.id),
                         protocolName: vpnDisplayName(node.protocolName, fallback: tr("Прокси")),
                         role: model.activeRole(of: node.id, in: profile.id)?.label,
                         action: model.serverChoiceActionDescription(.node(node.id)),
                         test: model.latestProbeResult(for: node.id))
    }

    var body: some View {
        let search = externalSearch ?? $localSearch
        let showsSearch = profile.nodes.count > 6
        let term = showsSearch ? search.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines) : ""
        let nodes = matchingNodes(term)
        let autoCount = profile.nodes.filter { !$0.usesHapp }.count
        let showAuto = autoCount > 0 && (term.isEmpty || tr("Автовыбор").localizedStandardContains(term))
        let choices: [VPNServerChoice] = (showAuto ? [.automatic] : []) + nodes.map { .node($0.id) }
        return ScrollViewReader { proxy in
            VStack(alignment: .leading, spacing: 5) {
                if showsSearch {
                    ServerSearchField(text: search) {
                        guard model.canChooseServer, let first = choices.first else { return false }
                        keyboard.focus(first) { proxy.scrollTo(first) }
                        return true
                    }
                    .frame(height: 24)
                    if !term.isEmpty {
                        Text(tr("Найдено серверов: \(nodes.count) из \(profile.nodes.count)"))
                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
                let items = rows(nodes, showAuto: showAuto, autoCount: autoCount, term: term) { choice, step in
                    guard let index = choices.firstIndex(of: choice) else { return }
                    let next = index + step
                    if choices.indices.contains(next) {
                        let target = choices[next]
                        keyboard.focus(target) { proxy.scrollTo(target) }
                    }
                }
                if let maxListHeight {
                    // A single search match can wrap its measurement to a second line.
                    let minimum: CGFloat = nodes.count == 1 && model.latestProbeResult(for: nodes.first?.id) != nil ? 68 : 36
                    ScrollView { items }
                        .flowScrollGutter()
                        .frame(height: min(maxListHeight, max(minimum, CGFloat(choices.count) * 36)))
                        .accessibilityLabel(tr("Серверы"))
                } else {
                    items
                }
            }
            .onChange(of: choices) {
                if let pending = keyboard.pending, !choices.contains(pending) { keyboard.pending = nil }
            }
            .onChange(of: profile.id) {
                if externalSearch == nil { localSearch = "" }
                keyboard.pending = nil
            }
        }
    }

    private func rows(_ nodes: [VPNNode], showAuto: Bool, autoCount: Int, term: String,
                      move: @escaping (VPNServerChoice, Int) -> Void) -> some View {
        return Group {
            if nodes.isEmpty && !showAuto {
                Text(term.isEmpty ? tr("В списке нет серверов") : tr("Серверы не найдены"))
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                LazyVStack(spacing: 2) {
                    if showAuto { automaticServerRow(count: autoCount, move: move) }

                    ForEach(nodes, id: \.id) { node in
                        let selected = model.savedServerChoice == .node(node.id)
                        let row = rowText(for: node)
                        HStack(spacing: 9) {
                            Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                .foregroundStyle(selected ? Color.accentColor : .secondary)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(row.name).lineLimit(1).truncationMode(.middle)
                                if let role = row.role {
                                    Text(role).font(.caption.weight(.medium))
                                }
                                if let action = row.action {
                                    Text(action)
                                        .font(.caption).foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                if let test = row.test {
                                    Text(test.httpsSummary).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            Spacer(minLength: 4)
                            Text(row.protocolName)
                                .font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
                        .background(selected ? Color.primary.opacity(0.07) : .clear, in: .rect(cornerRadius: 7))
                        .accessibilityHidden(true)
                        .overlay {
                            rowButton(.node(node.id), name: row.spoken, help: row.help, selected: selected, move: move)
                        }
                        .id(VPNServerChoice.node(node.id))
                    }
                }
            }
        }
    }

    private func automaticServerRow(count: Int, move: @escaping (VPNServerChoice, Int) -> Void) -> some View {
        let selected = model.savedServerChoice == .automatic
        let action = model.serverChoiceActionDescription(.automatic)
        let single = count == 1 ? tr("Доступен один сервер") : nil
        let name = [tr("Автовыбор"), single, action].compactMap { $0 }.joined(separator: ", ")
        let help = [action, tr("Подключиться к лучшему серверу из ответивших за отведённое время.")]
            .compactMap { $0 }.joined(separator: "\n")
        return HStack(spacing: 9) {
            Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(selected ? Color.accentColor : .secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(tr("Автовыбор"))
                if let single { Text(single).font(.caption).foregroundStyle(.secondary) }
                if let action {
                    Text(action).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 4)
        }
        .padding(.horizontal, 8)
        .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
        .background(selected ? Color.primary.opacity(0.07) : .clear, in: .rect(cornerRadius: 7))
        .accessibilityHidden(true)
        .overlay {
            rowButton(.automatic, name: name, help: help, selected: selected, move: move)
        }
        .id(VPNServerChoice.automatic)
    }

    private func rowButton(_ choice: VPNServerChoice, name: String, help: String, selected: Bool,
                           move: @escaping (VPNServerChoice, Int) -> Void) -> some View {
        ServerRowControl(choice: choice, keyboard: keyboard, name: name, help: help,
                         enabled: model.canChooseServer, selected: selected,
                         choose: { onSelection(choice) }, move: { move(choice, $0) })
    }
}

@MainActor
final class VPNServerKeyboard {
    private struct Entry { weak var button: VPNServerRowButton? }
    private var buttons: [VPNServerChoice: Entry] = [:]
    var pending: VPNServerChoice?

    func focus(_ choice: VPNServerChoice, scroll: () -> Void) {
        pending = choice
        scroll()
        if let button = buttons[choice]?.button { finishFocus(choice, button) }
    }

    func register(_ choice: VPNServerChoice, button: VPNServerRowButton) {
        buttons[choice] = Entry(button: button)
        finishFocus(choice, button)
    }

    private func finishFocus(_ choice: VPNServerChoice, _ button: VPNServerRowButton) {
        guard pending == choice, button.isEnabled, let window = button.window,
              window.makeFirstResponder(button) else { return }
        pending = nil
    }
}

final class VPNServerRowButton: NSButton {
    var choose: () -> Void = {}
    var move: (Int) -> Void = { _ in }
    var joinedWindow: () -> Void = {}

    override var acceptsFirstResponder: Bool { isEnabled }
    override var needsPanelToBecomeKey: Bool { true }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window != nil { joinedWindow() }
    }

    @objc func selectRow() { if isEnabled { choose() } }

    override func accessibilityPerformConfirm() -> Bool {
        guard isEnabled else { return false }
        selectRow()
        return true
    }

    override func keyDown(with event: NSEvent) {
        guard isEnabled, event.modifierFlags.intersection([.command, .option, .control]).isEmpty else {
            super.keyDown(with: event)
            return
        }
        switch event.keyCode {
        case 125: move(1)
        case 126: move(-1)
        case 36, 76, 49: if !event.isARepeat { selectRow() }
        default: super.keyDown(with: event)
        }
    }

    override func drawFocusRingMask() {
        NSBezierPath(roundedRect: bounds.insetBy(dx: 2, dy: 2), xRadius: 6, yRadius: 6).fill()
    }

    override var focusRingMaskBounds: NSRect { bounds }
}

private struct ServerRowControl: NSViewRepresentable {
    let choice: VPNServerChoice
    let keyboard: VPNServerKeyboard
    let name: String
    let help: String
    let enabled: Bool
    let selected: Bool
    let choose: () -> Void
    let move: (Int) -> Void

    func makeNSView(context: Context) -> VPNServerRowButton {
        let button = VPNServerRowButton()
        button.title = ""
        button.isBordered = false
        button.focusRingType = .exterior
        button.target = button
        button.action = #selector(VPNServerRowButton.selectRow)
        return button
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView: VPNServerRowButton, context: Context) -> CGSize? {
        guard let width = proposal.width, let height = proposal.height else { return nil }
        return CGSize(width: width, height: height)
    }

    func updateNSView(_ button: VPNServerRowButton, context: Context) {
        button.isEnabled = enabled
        button.toolTip = help
        button.setAccessibilityLabel(name)
        button.setAccessibilitySelected(selected)
        button.setAccessibilityHelp(help)
        button.choose = choose
        button.move = move
        button.joinedWindow = { [weak button, weak keyboard] in
            if let button { keyboard?.register(choice, button: button) }
        }
        keyboard.register(choice, button: button)
    }
}

// The field editor receives arrow keys before SwiftUI key handlers on macOS.
private struct ServerSearchField: NSViewRepresentable {
    @Binding var text: String
    let focusFirst: () -> Bool

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSSearchField {
        let field = NSSearchField()
        field.delegate = context.coordinator
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateNSView(_ field: NSSearchField, context: Context) {
        context.coordinator.parent = self
        field.placeholderString = tr("Поиск сервера")
        field.setAccessibilityLabel(tr("Поиск по названию или протоколу"))
        if field.stringValue != text { field.stringValue = text }
    }

    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var parent: ServerSearchField
        init(_ parent: ServerSearchField) { self.parent = parent }

        func controlTextDidChange(_ notification: Notification) {
            if let field = notification.object as? NSSearchField { parent.text = field.stringValue }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy command: Selector) -> Bool {
            command == #selector(NSResponder.moveDown(_:)) && parent.focusFirst()
        }
    }
}
