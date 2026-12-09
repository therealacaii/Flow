#if DEBUG
import AppKit
import CryptoKit
import SwiftUI

/// A separate QA process with synthetic loopback exits and a disposable vault.
/// Release builds do not include this host.
@MainActor
final class ServiceCheckFixture: NSObject, NSApplicationDelegate {
    private var window: NSWindow?
    private var model: VPNModel?
    private let directory = FileManager.default.temporaryDirectory.appendingPathComponent("flow-service-qa-" + UUID().uuidString)

    static func launch() {
        let app = NSApplication.shared
        let fixture = ServiceCheckFixture()
        app.setActivationPolicy(.regular)
        app.delegate = fixture
        withExtendedLifetime(fixture) { app.run() }
    }

    private func node(_ label: String) throws -> VPNNode {
        guard let raw = ProcessInfo.processInfo.environment["FLOW_QA_EXIT_" + label], let port = UInt16(raw), port > 1023 else {
            throw VPNIssue("Проверьте параметры локального порта, узла и правил.")
        }
        let outbound: [String: Any] = ["type": "http", "server": "127.0.0.1", "server_port": Int(port)]
        return VPNNode(id: "fixture-" + label, name: "Выход " + label, kind: "http", host: "127.0.0.1",
                       port: Int(port), outboundJSON: try JSONSerialization.data(withJSONObject: outbound))
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            FlowLocalization.shared.language = ProcessInfo.processInfo.environment["FLOW_QA_LANGUAGE"] == "en" ? .english : .russian
            let key = SymmetricKey(size: .bits256)
            let store = VPNStore(directory: directory, key: { _ in key })
            let a = try node("A"), b = try node("B")
            let proxy = Int(try TunnelProof.make(excluding: [UInt16(a.port), UInt16(b.port)]).port)
            let expectedHost = ProcessInfo.processInfo.arguments.contains("--youtube") ? "youtube.com" : "main.flow.test"
            let rule = VPNRouteRule(field: .domainSuffix, value: expectedHost, action: .server, serverID: a.id)
            let profile = VPNProfile(id: "fixture", name: "QA", nodes: [a, b], sourceURL: nil, lastNodeID: b.id)
            var configuration = try store.read()
            configuration.profiles = [profile]
            configuration.selectedProfileID = profile.id
            configuration.selectedNodeID = b.id
            configuration.port = proxy
            configuration.routes = [rule]
            try store.write(configuration)
            let model = VPNModel(store: store, engine: VPNEngine())
            self.model = model
            model.load()
            model.startProxy(b)
            FileHandle.standardOutput.write(Data("FLOW_QA_PROXY=\(proxy)\n".utf8))
            let workspace = ProcessInfo.processInfo.environment["FLOW_QA_WORKSPACE"] == "1"
            let content = workspace ? AnyView(ServiceCheckWorkspace(model: model)) : AnyView(ServiceCheckView(model: model, rule: rule))
            let window = NSWindow(contentViewController: NSHostingController(rootView: content))
            window.title = "Flow Service QA"
            window.styleMask = [.titled, .closable, .resizable]
            window.setContentSize(NSSize(width: workspace ? 810 : 600, height: workspace ? 640 : 530))
            window.center()
            window.makeKeyAndOrderFront(nil)
            self.window = window
            NSApp.activate()
        } catch {
            FileHandle.standardError.write(Data("The service fixture could not initialise.\n".utf8))
            NSApp.terminate(nil)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ notification: Notification) {
        model?.disconnect()
        try? FileManager.default.removeItem(at: directory)
    }
}
private struct ServiceCheckWorkspace: View {
    @ObservedObject var model: VPNModel
    @State private var draft: VPNRuleDraft?
    var body: some View {
        VPNView(model: model, ruleDraft: $draft, onCheckDomain: { _ in })
    }
}
#endif
