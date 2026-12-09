import Foundation
import Testing
@testable import FlowMeter

struct FlowPanelLayoutTests {
    @MainActor @Test func settingsKeepIndependentChoicesAcrossRestarts() throws {
        let suite = "FlowPanelLayoutTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let settings = AppearanceSettings(defaults: defaults)
        #expect(settings.monitorsApplicationTraffic)
        #expect(settings.panelLayout.visibleSections == [.overview, .applications, .vpn, .session, .shortcuts])

        settings.panelLayout.move(from: 2, by: -1)
        settings.panelLayout.setVisible(false, for: .applications)
        #expect(settings.monitorsApplicationTraffic)
        settings.monitorsApplicationTraffic = false

        let restored = AppearanceSettings(defaults: defaults)
        #expect(!restored.monitorsApplicationTraffic)
        #expect(restored.panelLayout.visibleSections == [.overview, .vpn, .session, .shortcuts])
        restored.panelLayout.setVisible(true, for: .applications)
        #expect(restored.panelLayout.visibleSections == [.overview, .vpn, .applications, .session, .shortcuts])

        restored.panelLayout = FlowPanelLayout()
        let reset = AppearanceSettings(defaults: defaults)
        #expect(reset.panelLayout.visibleSections == FlowPanelSection.allCases)
        #expect(!reset.monitorsApplicationTraffic)
    }

    @Test func oldOrDuplicateSectionsDoNotLoseNewSections() {
        var layout = FlowPanelLayout(order: [.vpn, .vpn, .session], hidden: [.session])
        layout.move(from: 0, by: -1)
        layout.move(from: 4, by: 1)
        #expect(layout.order == [.vpn, .session, .overview, .applications, .shortcuts])
        #expect(layout.visibleSections == [.vpn, .overview, .applications, .shortcuts])

        for section in FlowPanelSection.allCases {
            layout.setVisible(false, for: section)
        }
        #expect(layout.visibleSections.isEmpty)
    }
}
