import Foundation
import Testing
@testable import FlowMeter

struct PanelPlacementTests {
    let standard = CGSize(width: 416, height: 550)

    @MainActor @Test func collapsedPanelUsesTheMeasuredContentForEachVPNState() {
        let model = FlowPanelModel()
        model.showsApplications = false
        #expect(model.updateCollapsedHeight(324.4))
        #expect(model.preferredHeight(hasServerList: false) == 325)
        #expect(!model.updateCollapsedHeight(324.9))
        model.showsVPN = true
        #expect(model.updateCollapsedHeight(515.5))
        #expect(model.preferredHeight(hasServerList: true) == 516)
        model.showsVPN = false
        #expect(model.preferredHeight(hasServerList: true) == 325)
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
