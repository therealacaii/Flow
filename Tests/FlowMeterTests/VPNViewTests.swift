import AppKit
import CryptoKit
import SwiftUI
import Testing
@testable import FlowMeter

struct VPNViewTests {
    @MainActor @Test func arrowFocusAndReturnChooseTheFocusedServerOnce() throws {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 240, height: 90),
                              styleMask: [.borderless], backing: .buffered, defer: false)
        let keyboard = VPNServerKeyboard()
        let first = VPNServerRowButton(), second = VPNServerRowButton()
        let search = NSSearchField()
        let content = try #require(window.contentView)
        for view in [search, first, second] { content.addSubview(view) }
        keyboard.register(.node("A"), button: first)
        keyboard.register(.node("B"), button: second)
        var choices: [String] = []
        first.choose = { choices.append("A") }
        first.move = { if $0 == 1 { keyboard.focus(.node("B")) {} } }
        second.choose = { choices.append("B") }
        #expect(window.makeFirstResponder(search))
        keyboard.focus(.node("A")) {}
        #expect(window.firstResponder === first)

        func event(code: UInt16, repeated: Bool = false) throws -> NSEvent {
            try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0,
                                          windowNumber: window.windowNumber, context: nil,
                                          characters: "", charactersIgnoringModifiers: "", isARepeat: repeated, keyCode: code))
        }
        window.firstResponder?.keyDown(with: try event(code: 125))
        #expect(window.firstResponder === second && choices.isEmpty)
        window.firstResponder?.keyDown(with: try event(code: 36))
        window.firstResponder?.keyDown(with: try event(code: 36, repeated: true))
        #expect(choices == ["B"])
    }

    @Test func serverRowShowsHTTPSLatencyAndMeasurementDate() {
        let result = VPNTestResult(milliseconds: 174, measuredAt: Date(timeIntervalSinceReferenceDate: 0))
        let https = tr("HTTPS до Apple · \(result.displayValue)")
        #expect(result.httpsSummary == https)
        #expect(result.measurementHelp.hasPrefix(https + " · "))
    }

    @Test func menuBarDotDistinguishesBlockingFromAnEnabledKillSwitch() {
        func indicator(_ state: TunnelEngineState, protected: Bool, unavailable: Bool, verified: Bool = true) -> VPNMenuBarIndicator {
            VPNMenuBarIndicator(state: state, protectionActive: protected, relayUnavailable: unavailable, upstreamVerified: verified)
        }

        #expect(indicator(.connected, protected: false, unavailable: false) == .connected)
        #expect(indicator(.connected, protected: true, unavailable: false) == .connected)
        #expect(indicator(.connected, protected: true, unavailable: true) == .blocking)
        #expect(indicator(.connected, protected: false, unavailable: true) == .hidden)
        #expect(indicator(.connected, protected: true, unavailable: false, verified: false) == .hidden)
        #expect(VPNMenuBarIndicator(state: .connected, protectionActive: true, relayUnavailable: false,
                                    routerUnavailable: true, upstreamVerified: true) == .blocking)
        for state in [TunnelEngineState.off, .preparing, .authorizing, .stopping, .failed] {
            #expect(indicator(state, protected: true, unavailable: true) == .hidden)
        }
    }

    @Test func draftCountsEachChangedRuleOnce() {
        let original = VPNRouteRule(field: .domainSuffix, value: "direct.example", action: .direct)
        let removed = VPNRouteRule(field: .domainSuffix, value: "removed.example", action: .server)
        let new = VPNRouteRule(field: .domainSuffix, value: "added.example", action: .server)
        var changed = original
        changed.action = .server
        let draft = VPNRuleDraft(original: [original, removed], rules: [changed, new])
        #expect(draft.changeCount == 3)
    }

    @Test func repeatedLabelsUseDistinctOrdinalsWithoutProfileFingerprints() throws {
        let nodes = try VPNImport.parse([
            "socks5://name:synthetic@192.0.2.5:1080#Office",
            "socks5://name:synthetic@192.0.2.6:1080#office",
            "socks5://name:synthetic@192.0.2.7:1080",
        ].joined(separator: "\n")).nodes
        let labels = vpnDistinctNodeLabels(Array(zip(nodes, ["Office", "office", "Office · SOCKS · 1"])))
        #expect(Set(labels.values.map { $0.lowercased() }).count == 3)
        for node in nodes {
            let label = try #require(labels[node.id])
            #expect(!label.contains(node.id.prefix(8)))
            #expect(!label.contains(node.host))
            #expect(!label.contains("synthetic"))
        }
    }

    @Test func bulkDomainRulesKeepPriorityAndIgnoreRepeatedLinks() {
        let existing = VPNRouteRule(field: .domainSuffix, value: "keep.example", action: .direct)
        let batch = VPNDomainBatch("""
        https://www.example.org/a?test=123,456
        keep.example
        www.Example.org.
        http://second.example:8080/path
        wrong_value
        https://test:synthetic@private.example/path
        third.example;FOURTH.example,fifth.example
        """, appendingTo: [existing])
        #expect(batch.added == 5 && batch.duplicates == 2 && batch.invalid == 2)
        #expect(batch.rules.first == existing)
        #expect(batch.rules.dropFirst().map(\.value) == [
            "www.example.org", "second.example", "third.example", "fourth.example", "fifth.example"
        ])
        #expect(batch.rules.dropFirst().allSatisfy { $0.action == .server && $0.field == .domainSuffix })
    }

    @Test @MainActor func populatedWorkspaceFitsBothShortAndTallWindows() async throws {
        _ = NSApplication.shared
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        let model = VPNModel(store: VPNStore(directory: directory, key: { _ in key }),
                             engine: VPNEngine(executable: nil))
        model.load()
        let servers = (1...20).map { "socks5://example.invalid:\(1400 + $0)#Fixture-\($0)" }
        await model.preview(servers.joined(separator: "\n"), name: "QA", subscription: false)
        try #require(await model.commitPreview())
        let navigation = WorkspaceNavigation()
        navigation.page = .vpn
        let workspace = FlowWorkspace(navigation: navigation,
                                      history: HistoryModel(url: directory.appending(path: "history.sqlite")),
                                      routes: RouteModel(file: directory.appending(path: "routes.json")),
                                      rules: RulesModel(directory: directory, backend: nil), vpn: model)
        let controller = NSHostingController(rootView: workspace)
        controller.sizingOptions = []
        let window = NSWindow(contentViewController: controller)
        window.styleMask = [.titled, .resizable, .fullSizeContentView]
        @MainActor func splitView(in parent: NSView) -> NSSplitView? {
            if let split = parent as? NSSplitView { return split }
            for child in parent.subviews {
                if let split = splitView(in: child) { return split }
            }
            return nil
        }
        // Never order the test window onto the user's screen.
        for size in [NSSize(width: 975, height: 949), NSSize(width: 730, height: 460)] {
            window.setFrame(NSRect(origin: .zero, size: size), display: false)
            controller.view.layoutSubtreeIfNeeded()
            let split = try #require(splitView(in: controller.view))
            #expect(abs(split.bounds.height - controller.view.bounds.height) <= 1)
        }
    }

    @Test func importedTitlesNeverRenderSubscriptionURLsOrEncodedCredentials() {
        let hidden = "Сервер"
        for title in [
            "Узел https://example.invalid/path",
            "https%3A%2F%2Fexample.invalid%2Fprivate",
            "vless://secret@example.invalid",
            "provider TOKEN=private",
            "Example 123e4567-e89b-12d3-a456-426614174000",
            String(repeating: "A", count: 60),
            "Example\nprivate"
        ] {
            #expect(vpnDisplayName(title, fallback: hidden) == hidden)
        }
        #expect(vpnDisplayName(" 🇫🇮 Хельсинки #2 ", fallback: hidden) == "🇫🇮 Хельсинки #2")
    }

    @Test func previewCountsOnlyExplicitlyUnverifiedTLSConfigurations() {
        let fixtures = [#"{"tls":{"insecure":true}}"#, #"{"tls":{"insecure":false}}"#, #"{"tls":{}}"#, "{}"]
        let nodes = fixtures.enumerated().map { index, json in
            VPNNode(id: String(index), name: "Узел", kind: "test", host: "localhost", port: 443,
                    outboundJSON: Data(json.utf8))
        }
        #expect(vpnUnverifiedCertificateCount(nodes) == 1)
    }
}
