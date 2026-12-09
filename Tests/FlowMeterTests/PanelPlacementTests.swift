import Foundation
import Testing
@testable import FlowMeter

struct PanelPlacementTests {
    let standard = CGSize(width: 416, height: 550)

    @MainActor @Test func collapsedPanelUsesTheMeasuredContentForEachVPNState() throws {
        let model = FlowPanelModel()
        model.showsApplications = false
        let sections = FlowPanelSection.allCases
        let collapsedVPN = try #require(model.compactLayout(sections: sections, hasServerList: false))
        #expect(model.updateCompactHeight(.init(layout: collapsedVPN, header: 60, content: 264.4)))
        #expect(model.preferredHeight(sections: sections, hasServerList: false) == 325)
        #expect(!model.updateCompactHeight(.init(layout: collapsedVPN, header: 60, content: 264.9)))

        model.showsVPN = true
        let expandedVPN = try #require(model.compactLayout(sections: sections, hasServerList: true))
        #expect(model.updateCompactHeight(.init(layout: expandedVPN, header: 60, content: 455.5)))
        #expect(model.preferredHeight(sections: sections, hasServerList: true) == 516)
        #expect(model.preferredHeight(sections: sections, hasServerList: false) != 516)

        model.showsVPN = false
        #expect(model.preferredHeight(sections: sections, hasServerList: true) == 325)
    }

    @MainActor @Test func changingVisibleSectionsUsesOnlyMatchingCompleteMeasurements() throws {
        let model = FlowPanelModel()
        model.showsApplications = false
        let sections = FlowPanelSection.allCases
        let fullLayout = try #require(model.compactLayout(sections: sections, hasServerList: false))
        #expect(model.updateCompactHeight(.init(layout: fullLayout, header: 60, content: 260)))

        model.showsApplications = true
        let visible: [FlowPanelSection] = [.overview, .session]
        let reducedLayout = try #require(model.compactLayout(sections: visible, hasServerList: false))
        let estimate = model.preferredHeight(sections: visible, hasServerList: false)
        #expect(estimate < 320)
        #expect(!model.updateCompactHeight(.init(layout: reducedLayout, header: 60)))
        #expect(!model.updateCompactHeight(.init(layout: reducedLayout, header: 60, content: 0)))
        #expect(model.preferredHeight(sections: visible, hasServerList: false) == estimate)
        #expect(model.updateCompactHeight(.init(layout: reducedLayout, header: 61, content: 160)))
        #expect(model.preferredHeight(sections: visible, hasServerList: false) == 221)
        #expect(model.preferredHeight(sections: [.session, .overview], hasServerList: false) == estimate)

        let emptyLayout = try #require(model.compactLayout(sections: [], hasServerList: false))
        let headerEstimate = model.preferredHeight(sections: [], hasServerList: false)
        #expect(headerEstimate > 0 && headerEstimate < estimate)
        #expect(model.updateCompactHeight(.init(layout: emptyLayout, header: 63.5, content: 0)))
        #expect(model.preferredHeight(sections: [], hasServerList: false) == 64)
    }

    @Test func restoredWorkspaceFitsTheCurrentDisplay() {
        let visible = CGRect(x: 0, y: 0, width: 1512, height: 949)
        let oldFrame = CGRect(x: 433, y: -631, width: 975, height: 1580)
        #expect(PanelPlacement.workspaceFrame(oldFrame, on: visible) == CGRect(x: 433, y: 0, width: 975, height: 949))
        let normal = CGRect(x: 100, y: 90, width: 975, height: 640)
        #expect(PanelPlacement.workspaceFrame(normal, on: visible) == normal)
    }

    @Test func retinaLaptopOpensEntirePanelBelowMenuBar() {
        let visible = CGRect(x: 0, y: 0, width: 1512, height: 949)
        let frame = PanelPlacement.frame(visible: visible, menuBottom: 950, anchorX: 1140, preferred: standard)
        #expect(frame.size == standard)
        #expect(frame.maxY == 943)
        #expect(visible.contains(frame))
    }

    @Test func shortSecondaryDisplayUsesAvailableSpaceAtEitherEdge() {
        let visible = CGRect(x: -640, y: -430, width: 640, height: 410)
        for x in [-650.0, -320.0, 5.0] {
            let frame = PanelPlacement.frame(visible: visible, menuBottom: -23, anchorX: x, preferred: standard)
            #expect(visible.contains(frame))
            #expect(frame.maxY == -29)
            #expect(frame.height < standard.height)
        }
    }
}
