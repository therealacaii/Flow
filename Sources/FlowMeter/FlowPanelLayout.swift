import Foundation

enum FlowPanelSection: String, CaseIterable, Identifiable {
    case overview, applications, vpn, session, shortcuts

    var id: Self { self }

    var title: String {
        switch self {
        case .overview: tr("Скорость и график")
        case .applications: tr("Приложения")
        case .vpn: "VPN"
        case .session: tr("Итоги сеанса")
        case .shortcuts: tr("Кнопки разделов")
        }
    }
}

struct FlowPanelLayout: Equatable {
    private(set) var order: [FlowPanelSection]
    private(set) var hidden: Set<FlowPanelSection>

    init(order: [FlowPanelSection] = [], hidden: Set<FlowPanelSection> = []) {
        var seen = Set<FlowPanelSection>()
        self.order = (order + FlowPanelSection.allCases).filter { seen.insert($0).inserted }
        self.hidden = hidden
    }

    var visibleSections: [FlowPanelSection] { order.filter { !hidden.contains($0) } }

    var showsTraffic: Bool {
        visibleSections.contains { $0 == .overview || $0 == .applications || $0 == .session }
    }

    mutating func setVisible(_ visible: Bool, for section: FlowPanelSection) {
        if visible {
            hidden.remove(section)
        } else {
            hidden.insert(section)
        }
    }

    mutating func move(from index: Int, by offset: Int) {
        let destination = index + offset
        guard order.indices.contains(index), order.indices.contains(destination) else { return }
        order.insert(order.remove(at: index), at: destination)
    }
}
