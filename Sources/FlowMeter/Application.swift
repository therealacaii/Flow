import AppKit
import Combine
import Observation
import SwiftUI

@main
@MainActor
enum FlowApplication {
    static func main() {
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("--flow-service-check-fixture") {
            ServiceCheckFixture.launch()
            return
        }
        #endif
        FlowUpgrade.restorePreferences()
        let application = NSApplication.shared
        let delegate = FlowDelegate()
        application.delegate = delegate
        withExtendedLifetime(delegate) { application.run() }
    }
}

@MainActor
private final class TrafficWindow: NSPanel {
    var closePanel: (() -> Void)?
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { closePanel?() }
}

enum FlowQuitStatus: Equatable { case stopped, stopping, unconfirmed }

struct FlowQuitPrompt {
    let title: String
    let message: String

    init?(vpnTitle: String?, limits: FlowQuitStatus) {
        guard vpnTitle != nil || limits != .stopped else { return nil }
        title = vpnTitle ?? tr("Остановить ограничения и выйти…")
        var notices: [String] = []
        if vpnTitle != nil {
            notices.append(tr("Flow отключит VPN или локальный прокси. После отключения трафик может пойти напрямую."))
        }
        if limits != .stopped {
            notices.append(tr("Flow остановит сетевой модуль. Ограничения приложений перестанут действовать до следующего запуска модуля."))
        }
        message = notices.joined(separator: "\n\n")
    }

    static func canProceed(vpnTitle: String?, limits: FlowQuitStatus,
                           confirm: (Self) -> Bool) -> Bool {
        guard let prompt = Self(vpnTitle: vpnTitle, limits: limits) else { return true }
        return confirm(prompt)
    }
}

@MainActor
func waitForFlowStop(timeout: Duration = .seconds(25), statuses: () -> [FlowQuitStatus]) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now + timeout
    while statuses().contains(.stopping) && clock.now < deadline {
        do { try await clock.sleep(until: min(deadline, clock.now + .milliseconds(100))) }
        catch { return false }
    }
    return !Task.isCancelled && statuses().allSatisfy { $0 == .stopped }
}

enum FlowQuitResult: Equatable { case confirmed, stopFailed, archivePending }

@MainActor
func prepareFlowTermination(archive: HistoryModel, stopTimeout: Duration = .seconds(25),
                            archiveTimeout: Duration = .seconds(4), statuses: () -> [FlowQuitStatus],
                            suspend: () -> Void, resume: () -> Void) async -> FlowQuitResult {
    // Keep measuring while a system authorization or probe is still pending.
    guard await waitForFlowStop(timeout: stopTimeout, statuses: statuses) else { return .stopFailed }
    suspend()
    archive.requestQuitFlush()
    // Recheck every prerequisite, including probes, while SQLite retries.
    let confirmed = await waitForFlowStop(timeout: archiveTimeout) {
        statuses() + [archive.hasPendingWrites ? .stopping : .stopped]
    }
    if confirmed { return .confirmed }
    let result: FlowQuitResult = archive.hasPendingWrites && statuses().allSatisfy({ $0 == .stopped })
        ? .archivePending : .stopFailed
    resume()
    return result
}

enum VPNMenuBarIndicator: Equatable {
    case hidden, connected, blocking

    init(state: TunnelEngineState, protectionActive: Bool, relayUnavailable: Bool, routerUnavailable: Bool = false, upstreamVerified: Bool) {
        guard state == .connected else { self = .hidden; return }
        if relayUnavailable || routerUnavailable { self = protectionActive ? .blocking : .hidden }
        else { self = upstreamVerified ? .connected : .hidden }
    }
}

@MainActor
final class VPNStatusDot: NSView {
    var indicator: VPNMenuBarIndicator = .hidden {
        didSet {
            isHidden = indicator == .hidden
            needsDisplay = true
        }
    }

    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override func draw(_ dirtyRect: NSRect) {
        switch indicator {
        case .hidden: return
        case .connected: NSColor.systemGreen.setFill()
        case .blocking: NSColor.systemRed.setFill()
        }
        NSBezierPath(ovalIn: bounds).fill()
    }
}

@MainActor
private final class FlowUpdateBadge: NSImageView {
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

@MainActor
private final class FlowDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let model = FlowPanelModel()
    private let archive = HistoryModel()
    private let routes = RouteModel(legacyFile: FlowUpgrade.legacySupport?.appending(path: "routes.json"))
    private let rules = RulesModel()
    private let vpn = VPNModel(engine: VPNEngine(retryPolicy: .bounded))
    private let appearance = AppearanceSettings()
    private let updates = FlowUpdates()
    private let navigation = WorkspaceNavigation()
    private var workspace: NSWindow?
    private var settingsWindow: NSWindow?
    private var helpWindow: NSWindow?
    private let panel = TrafficWindow(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
    private var lastAnchor: (screen: NSScreen, x: CGFloat)?
    private var host: NSHostingView<FlowPanel>?
    private var statusItem: NSStatusItem?
    private let statusDot = VPNStatusDot()
    private let updateBadge = FlowUpdateBadge()
    private var monitor: FlowMonitor?
    private var outsideClickMonitor: Any?
    private var localClickMonitor: Any?
    private var shortcutMonitor: Any?
    private var languageObservation: AnyCancellable?
    private var trafficMonitoringObservation: AnyCancellable?
    private var adapterMonitoringObservation: AnyCancellable?
    private var panelTrafficObservation: AnyCancellable?
    private var tunnelObservation: AnyCancellable?
    private var systemIsAsleep = false
    private var screensAreAsleep = false
    private var dismissPanelAfterSleep = false
    private var displayRefresh: Task<Void, Never>?
    private var monitorResume: Task<Void, Never>?
    private var terminationRequest: Task<Void, Never>?
    private var monitoringPausedForQuit = false
    private var confirmingQuit = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        appearance.applyTheme()
        let item = NSStatusBar.system.statusItem(withLength: max(35, NSStatusBar.system.thickness))
        item.autosaveName = "FlowMeter"
        statusItem = item
        if let button = item.button {
            button.image = NSImage(systemSymbolName: "arrow.up.arrow.down", accessibilityDescription: nil)
            button.image?.isTemplate = true
            button.target = self
            button.action = #selector(togglePanel)
            statusDot.translatesAutoresizingMaskIntoConstraints = false
            statusDot.setAccessibilityElement(false)
            button.addSubview(statusDot)
            updateBadge.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 9, weight: .semibold)
            updateBadge.image = NSImage(systemSymbolName: "arrow.down.circle.fill", accessibilityDescription: nil)
            updateBadge.translatesAutoresizingMaskIntoConstraints = false
            updateBadge.setAccessibilityElement(false)
            button.addSubview(updateBadge)
            NSLayoutConstraint.activate([
                statusDot.centerXAnchor.constraint(equalTo: button.centerXAnchor, constant: 12),
                statusDot.centerYAnchor.constraint(equalTo: button.centerYAnchor),
                statusDot.widthAnchor.constraint(equalToConstant: 6),
                statusDot.heightAnchor.constraint(equalTo: statusDot.widthAnchor),
                updateBadge.centerXAnchor.constraint(equalTo: button.centerXAnchor, constant: -12),
                updateBadge.centerYAnchor.constraint(equalTo: button.centerYAnchor),
                updateBadge.widthAnchor.constraint(equalToConstant: 10),
                updateBadge.heightAnchor.constraint(equalToConstant: 10)
            ])
        }
        routes.observeNetworkChanges { [weak vpn] physical in vpn?.networkDidChange(affectsUplink: physical) }
        let tunnel = vpn.tunnel
        tunnelObservation = tunnel.objectWillChange.merge(with: vpn.objectWillChange)
            .sink { [weak self] _ in
                Task { @MainActor in self?.updateStatusItem() }
            }

        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.level = .floating
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.transient, .moveToActiveSpace, .fullScreenAuxiliary, .ignoresCycle]
        panel.closePanel = { [weak self] in self?.dismissPanel() }
        FlowHoverHelp.shared.register(panel)
        FlowHoverHelp.shared.start()
        let center = NSWorkspace.shared.notificationCenter
        center.addObserver(self, selector: #selector(willSleep), name: NSWorkspace.willSleepNotification, object: nil)
        center.addObserver(self, selector: #selector(didWake), name: NSWorkspace.didWakeNotification, object: nil)
        center.addObserver(self, selector: #selector(screensDidSleep), name: NSWorkspace.screensDidSleepNotification, object: nil)
        center.addObserver(self, selector: #selector(screensDidWake), name: NSWorkspace.screensDidWakeNotification, object: nil)
        center.addObserver(self, selector: #selector(dismissPanelForEnvironmentChange), name: NSWorkspace.activeSpaceDidChangeNotification, object: nil)
        updateLocalizedChrome()
        languageObservation = appearance.$language.dropFirst().sink { [weak self] _ in
            Task { @MainActor in self?.updateLocalizedChrome() }
        }
        shortcutMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            self?.handleShortcut(event) == true ? nil : event
        }
        offerWelcome()
        monitor = FlowMonitor(model: model, archive: archive,
                              monitorsApplicationTraffic: appearance.monitorsApplicationTraffic,
                              monitorsAdapterTraffic: appearance.monitorsAdapterTraffic)
        trafficMonitoringObservation = appearance.$monitorsApplicationTraffic.dropFirst().sink { [weak self] enabled in
            self?.monitor?.setApplicationTrafficMonitoring(enabled)
        }
        adapterMonitoringObservation = appearance.$monitorsAdapterTraffic.dropFirst().sink { [weak self] enabled in
            self?.monitor?.setAdapterTrafficMonitoring(enabled)
        }
        panelTrafficObservation = appearance.$panelLayout.map(\.showsTraffic).removeDuplicates().dropFirst()
            .sink { [weak self] showsTraffic in
                guard let self, panel.isVisible else { return }
                monitor?.setPanelVisible(showsTraffic && !systemIsAsleep && !screensAreAsleep)
            }
        monitor?.start()
        observeUpdateOffer()
        updates.start()
    }

    private func offerWelcome() {
        let key = "welcome.shown"
        guard !UserDefaults.standard.bool(forKey: key) else { return }
        let folder = URL.applicationSupportDirectory.appending(path: "io.github.therealacaii.Flow")
        let hadHistory = FileManager.default.fileExists(atPath: folder.appending(path: "History.sqlite").path)
        let hadProfiles = FileManager.default.fileExists(atPath: folder.appending(path: "VPN/profiles.sealed").path)
        UserDefaults.standard.set(true, forKey: key)
        let hadLegacyProfiles = FlowUpgrade.legacySupport.map {
            FileManager.default.fileExists(atPath: $0.appending(path: "VPN/profiles.sealed").path)
        } ?? false
        guard !hadHistory && !hadProfiles && !hadLegacyProfiles else { return }
        Task { @MainActor [weak self] in
            guard let self else { return }
            let welcome = NSAlert()
            welcome.messageText = tr("Flow в строке меню")
            welcome.informativeText = tr("Значок с двумя стрелками открывает панель трафика и быстрые действия VPN.")
            welcome.addButton(withTitle: tr("Посмотреть трафик"))
            welcome.addButton(withTitle: tr("Настроить VPN"))
            welcome.addButton(withTitle: tr("Позже")).keyEquivalent = "\u{1b}"
            NSApp.activate()
            switch welcome.runModal() {
            case .alertFirstButtonReturn: showWorkspace(.history)
            case .alertSecondButtonReturn: showWorkspace(.vpn)
            default: break
            }
        }
    }

    @objc private func togglePanel() {
        if panel.isVisible { dismissPanel() } else { showPanel(fromMenu: true) }
    }

    private func showPanel(fromMenu: Bool) {
        guard let button = statusItem?.button else { return }
        vpn.loadInBackground()
        if fromMenu { vpn.tunnel.refreshRetainedGuard() }
        // The menu bar can be hosted in another process. Use its X coordinate
        // for the anchor, and the actual display for the window's top edge.
        let screens = NSScreen.screens
        let pointer = NSEvent.mouseLocation
        let pointerScreen = screens.first { $0.frame.contains(pointer) }
        let buttonFrame = button.window?.convertToScreen(button.convert(button.bounds, to: nil))
        let anchorScreen = buttonFrame.flatMap { rect in
            screens.first {
                rect.width > 0 && rect.midX >= $0.frame.minX && rect.midX < $0.frame.maxX &&
                    abs($0.frame.maxY - rect.midY) <= max($0.safeAreaInsets.top, NSStatusBar.system.thickness) + 3
            }
        }
        let clickScreen = fromMenu ? pointerScreen.flatMap { screen in
            pointer.y >= screen.frame.maxY - max(screen.safeAreaInsets.top, NSStatusBar.system.thickness) - 2 ? screen : nil
        } : nil
        guard let screen = clickScreen ?? anchorScreen ?? pointerScreen ?? NSScreen.main else { return }
        let anchorX: CGFloat
        if screen == anchorScreen, let buttonFrame {
            anchorX = buttonFrame.midX
        } else if clickScreen != nil {
            anchorX = pointer.x
        } else if let lastAnchor, lastAnchor.screen == screen {
            anchorX = lastAnchor.x
        } else {
            anchorX = screen.visibleFrame.maxX - FlowPanel.width / 2
        }
        lastAnchor = (screen, anchorX)
        // Use the samples gathered while the panel was closed in the first layout pass.
        monitor?.setPanelVisible(appearance.panelLayout.showsTraffic && !systemIsAsleep && !screensAreAsleep)
        let frame = panelFrame(on: screen, anchorX: anchorX)
        if host == nil {
            let view = FlowPanel(
                model: model, vpn: vpn, appearance: appearance, updates: updates, rules: rules,
                onSettings: { [weak self] in self?.showSettings() },
                onQuit: { NSApp.terminate(nil) },
                onRoutes: { [weak self] in self?.showWorkspace(.routes) },
                onHistory: { [weak self] target in
                    self?.archive.openHistory(target)
                    self?.showWorkspace(.history)
                },
                onVPN: { [weak self] in self?.showWorkspace(.vpn) },
                onRules: { [weak self] in self?.showWorkspace(.rules) },
                onResize: { [weak self] in self?.resizePanel() }
            )
            let newHost = NSHostingView(rootView: view)
            newHost.sizingOptions = []
            newHost.frame = CGRect(origin: .zero, size: frame.size)
            newHost.autoresizingMask = [.width, .height]
            panel.contentView = newHost
            host = newHost
        }
        panel.setFrame(frame, display: true)
        panel.makeKeyAndOrderFront(nil)
        watchOutsideClicks()
    }

    private func panelFrame(on screen: NSScreen, anchorX: CGFloat) -> CGRect {
        PanelPlacement.frame(
            visible: screen.visibleFrame,
            menuBottom: screen.frame.maxY - max(screen.safeAreaInsets.top, NSStatusBar.system.thickness),
            anchorX: anchorX,
            preferred: CGSize(width: FlowPanel.width, height: model.preferredHeight(
                sections: appearance.panelLayout.visibleSections, hasServerList: vpn.selectedProfile != nil
            ))
        )
    }

    private func resizePanel() {
        guard panel.isVisible, let (screen, x) = lastAnchor else { return }
        panel.setFrame(panelFrame(on: screen, anchorX: x), display: true)
    }


    @objc private func dismissPanel() {
        monitor?.setPanelVisible(false)
        FlowHoverHelp.shared.dismiss()
        guard !systemIsAsleep && !screensAreAsleep else {
            dismissPanelAfterSleep = true
            return
        }
        dismissPanelAfterSleep = false
        if let outsideClickMonitor { NSEvent.removeMonitor(outsideClickMonitor) }
        if let localClickMonitor { NSEvent.removeMonitor(localClickMonitor) }
        outsideClickMonitor = nil
        localClickMonitor = nil
        if panel.isVisible { panel.orderOut(nil) }
    }

    private func watchOutsideClicks() {
        guard outsideClickMonitor == nil, localClickMonitor == nil else { return }
        let clicks: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        outsideClickMonitor = NSEvent.addGlobalMonitorForEvents(matching: clicks) { [weak self] _ in
            self?.dismissIfOutside()
        }
        localClickMonitor = NSEvent.addLocalMonitorForEvents(matching: clicks) { [weak self] event in
            // A SwiftUI popover or sheet can extend past the panel's frame.
            if let self, event.window !== panel, event.window?.parent !== panel,
               event.window?.sheetParent !== panel {
                dismissIfOutside()
            }
            return event
        }
    }

    private func dismissIfOutside() {
        let point = NSEvent.mouseLocation
        if panel.frame.contains(point) { return }
        // The menu bar may deliver the same click from its own process.
        // Let the status button toggle the panel exactly once on mouse-up.
        if let (screen, x) = lastAnchor,
           screen.frame.contains(point),
           point.y >= screen.frame.maxY - max(screen.safeAreaInsets.top, NSStatusBar.system.thickness),
           abs(point.x - x) <= (statusItem?.length ?? NSStatusBar.system.thickness) / 2 + 2 { return }
        dismissPanel()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if helpWindow?.isVisible == true { helpWindow?.makeKeyAndOrderFront(nil) }
        else if settingsWindow?.isVisible == true { settingsWindow?.makeKeyAndOrderFront(nil) }
        else if workspace?.isVisible == true { workspace?.makeKeyAndOrderFront(nil) }
        else { showPanel(fromMenu: false) }
        return true
    }

    private func showWorkspace(_ page: WorkspacePage) {
        dismissPanel()
        navigation.page = page
        if page == .vpn { vpn.tunnel.refreshRetainedGuard() }
        if workspace == nil {
            let root = FlowWorkspace(navigation: navigation, history: archive, routes: routes,
                                     rules: rules, vpn: vpn, traffic: model,
                                     onLiveVisibilityChange: { [weak self] visible in
                                         self?.monitor?.setLiveTrafficVisible(visible)
                                     }, onSettings: { [weak self] in self?.showSettings() })
            let controller = NSHostingController(rootView: root)
            controller.sizingOptions = []
            let window = NSWindow(contentViewController: controller)
            window.delegate = self
            window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
            window.title = "Flow"
            window.isReleasedWhenClosed = false
            window.setContentSize(NSSize(width: 975, height: 640))
            window.minSize = NSSize(width: 730, height: 460)
            window.center()
            window.setFrameAutosaveName("PotokWorkspace")
            FlowHoverHelp.shared.register(window)
            workspace = window
        }
        fitWorkspaceToScreen()
        NSApp.activate()
        workspace?.makeKeyAndOrderFront(nil)
        updateWorkspaceVisibility()
    }

    func windowDidChangeOcclusionState(_ notification: Notification) {
        if notification.object as? NSWindow === workspace { updateWorkspaceVisibility() }
    }

    func windowWillClose(_ notification: Notification) {
        if notification.object as? NSWindow === workspace { navigation.setWindowVisible(false) }
    }

    func windowDidMiniaturize(_ notification: Notification) {
        if notification.object as? NSWindow === workspace { navigation.setWindowVisible(false) }
    }

    func windowDidDeminiaturize(_ notification: Notification) {
        if notification.object as? NSWindow === workspace { updateWorkspaceVisibility() }
    }

    private func updateWorkspaceVisibility() {
        let visible = if let workspace {
            !systemIsAsleep && !screensAreAsleep && workspace.isVisible && !workspace.isMiniaturized &&
                workspace.occlusionState.contains(.visible)
        } else {
            false
        }
        navigation.setWindowVisible(visible)
    }

    @objc private func showSettings() {
        dismissPanel()
        if settingsWindow == nil {
            let root = AppearanceSettingsView(settings: appearance, updates: updates) { [weak self] in self?.showHelp() }
            let controller = NSHostingController(rootView: root)
            controller.sizingOptions = []
            let window = NSWindow(contentViewController: controller)
            window.title = tr("Настройки Flow")
            window.styleMask = [.titled, .closable]
            window.delegate = self
            window.isReleasedWhenClosed = false
            window.setContentSize(NSSize(width: 480, height: 720))
            window.center()
            FlowHoverHelp.shared.register(window)
            settingsWindow = window
        }
        fitSettingsToScreen()
        NSApp.activate()
        settingsWindow?.makeKeyAndOrderFront(nil)
    }

    @objc private func showHelp() {
        if helpWindow == nil {
            let controller = NSHostingController(rootView: FlowHelpView(settings: appearance))
            controller.sizingOptions = []
            let window = NSWindow(contentViewController: controller)
            window.title = tr("Справка Flow")
            window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
            window.isReleasedWhenClosed = false
            window.contentMinSize = NSSize(width: 700, height: 440)
            window.setContentSize(NSSize(width: 948, height: 655))
            if let settingsWindow {
                window.setFrameOrigin(NSPoint(x: settingsWindow.frame.midX - window.frame.width / 2,
                                              y: settingsWindow.frame.midY - window.frame.height / 2))
            } else {
                window.center()
            }
            FlowHoverHelp.shared.register(window)
            helpWindow = window
        }
        fitHelpToScreen()
        NSApp.activate()
        helpWindow?.makeKeyAndOrderFront(nil)
    }

    private func updateLocalizedChrome() {
        FlowHoverHelp.shared.dismiss()
        let name = "Flow"
        updateStatusItem()
        panel.title = name
        workspace?.title = name
        settingsWindow?.title = tr("Настройки Flow")
        helpWindow?.title = tr("Справка Flow")
        installMainMenu()
    }

    private func observeUpdateOffer() {
        withObservationTracking {
            _ = updates.update
        } onChange: { [weak self] in
            Task { @MainActor in
                self?.observeUpdateOffer()
                self?.updateStatusItem()
            }
        }
    }

    private func updateStatusItem() {
        let tunnel = vpn.tunnel
        let indicator = VPNMenuBarIndicator(state: tunnel.state, protectionActive: tunnel.protectionActive,
                                            relayUnavailable: tunnel.relayUnavailable, routerUnavailable: tunnel.routerUnavailable,
                                            upstreamVerified: tunnel.upstreamHealth == .reachable && tunnel.routingConfirmed &&
                                                tunnel.ordinaryTunnelReadiness == .ready)
        statusDot.indicator = indicator
        let status: String?
        switch indicator {
        case .blocking: status = tr("Kill switch блокирует трафик по правилам VPN")
        case .connected:
            status = [tr("VPN подключён"), vpn.activeTunnelServerName, vpn.connectedTrafficScope].compactMap { $0 }.joined(separator: " · ")
        case .hidden:
            status = if tunnel.retainedGuardWithoutPeer || tunnel.policyCommitUnconfirmed {
                tr(verbatim: tunnel.message)
            } else { switch tunnel.state {
            case .off: nil
            case .preparing: tr("Подключение VPN")
            case .authorizing: tr("Ожидание разрешения")
            case .connected:
                if let title = tunnel.ordinaryTunnelReadiness.statusTitle {
                    title
                } else {
                    switch tunnel.upstreamHealth {
                    case .checking: tr("Туннель запущен · проверяем выход")
                    case .unreachable: tr("Туннель запущен · проверка выхода не прошла")
                    default: tr("Туннель запущен")
                    }
                }
            case .stopping: tr("Отключение VPN")
            case .failed: tr("Ошибка VPN")
            }
            }
        }
        let availableUpdate = updates.update.map { tr("Доступен Flow \($0.version)") }
        updateBadge.isHidden = availableUpdate == nil
        let details = [status, availableUpdate].compactMap { $0 }
        statusItem?.button?.setAccessibilityLabel("Flow")
        statusItem?.button?.setAccessibilityValue(details.isEmpty ? nil : details.joined(separator: " · "))
        statusItem?.button?.toolTip = details.isEmpty
            ? tr("Flow — сетевой трафик приложений")
            : (["Flow"] + details).joined(separator: " · ")
    }

    private func installMainMenu() {
        let bar = NSMenu()
        func submenu(_ title: String) -> NSMenu {
            let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            let menu = NSMenu(title: title)
            item.submenu = menu; bar.addItem(item)
            return menu
        }
        let applicationMenu = submenu("Flow")
        let settings = applicationMenu.addItem(withTitle: tr("Настройки…"), action: #selector(showSettings), keyEquivalent: ",")
        settings.target = self
        applicationMenu.addItem(.separator())
        applicationMenu.addItem(withTitle: tr("Завершить Flow"), action: #selector(NSApp.terminate(_:)), keyEquivalent: "q")
        let edit = submenu(tr("Правка"))
        for (title, action, key) in [(tr("Отменить правку"),"undo:","z"), (tr("Вырезать"),"cut:","x"),
                                     (tr("Скопировать"),"copy:","c"), (tr("Вставить"),"paste:","v"), (tr("Выбрать всё"),"selectAll:","a")] {
            edit.addItem(withTitle: title, action: Selector(action), keyEquivalent: key)
        }
        let sections = submenu(tr("Разделы"))
        for (index, page) in WorkspacePage.allCases.enumerated() {
            let item = sections.addItem(withTitle: page.title, action: #selector(openSection(_:)),
                                        keyEquivalent: String(index + 1))
            item.target = self
            item.tag = index
        }
        submenu(tr("Окно")).addItem(withTitle: tr("Закрыть окно"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        let guide = submenu(tr("Справка")).addItem(withTitle: tr("Руководство Flow"), action: #selector(showHelp), keyEquivalent: "?")
        guide.target = self
        NSApp.mainMenu = bar
    }

    @objc private func openSection(_ sender: NSMenuItem) {
        let pages = WorkspacePage.allCases
        guard pages.indices.contains(sender.tag) else { return }
        if pages[sender.tag] == .history { archive.openHistory(.overview) }
        showWorkspace(pages[sender.tag])
    }

    private func handleShortcut(_ event: NSEvent) -> Bool {
        let modifiers: NSEvent.ModifierFlags = [.command, .shift, .option, .control]
        guard event.modifierFlags.intersection(modifiers) == .command,
              let window = event.window, window.attachedSheet == nil,
              window === workspace || window === settingsWindow || window === panel || window === helpWindow,
              let key = event.charactersIgnoringModifiers else { return false }

        // Menu-bar apps can have a focused window while macOS displays another app's menu.
        if key == "," {
            showSettings()
            return true
        }
        if key == "q" {
            if !event.isARepeat { NSApp.terminate(nil) }
            return true
        }
        let pages = WorkspacePage.allCases
        if let index = Int(key), (1...pages.count).contains(index) {
            if pages[index - 1] == .history { archive.openHistory(.overview) }
            showWorkspace(pages[index - 1])
            return true
        }
        return false
    }

    @objc private func dismissPanelForEnvironmentChange() {
        if !dismissPanelAfterSleep { dismissPanel() }
    }

    func applicationDidResignActive(_ notification: Notification) { dismissPanelForEnvironmentChange() }
    func applicationDidChangeScreenParameters(_ notification: Notification) {
        scheduleDisplayRefresh()
    }

    func windowDidChangeScreen(_ notification: Notification) {
        guard let window = notification.object as? NSWindow, window === settingsWindow else { return }
        fitSettingsToScreen()
    }

    private func scheduleDisplayRefresh() {
        displayRefresh?.cancel()
        displayRefresh = nil
        guard !systemIsAsleep && !screensAreAsleep else { return }
        displayRefresh = Task { [weak self] in
            // AppKit can announce several display configurations while waking.
            do { try await Task.sleep(for: .milliseconds(350)) } catch { return }
            guard let self else { return }
            displayRefresh = nil
            if dismissPanelAfterSleep { dismissPanel() }
            else if panel.isVisible { showPanel(fromMenu: false) }
            fitWorkspaceToScreen()
            fitSettingsToScreen()
            fitHelpToScreen()
        }
    }

    private func fitSettingsToScreen() {
        guard let window = settingsWindow, let screen = window.screen ?? NSScreen.main else { return }
        let size = window.frameRect(forContentRect: CGRect(x: 0, y: 0, width: 480, height: 720)).size
        let fitted = PanelPlacement.workspaceFrame(
            CGRect(x: window.frame.minX, y: window.frame.maxY - size.height, width: size.width, height: size.height),
            on: screen.visibleFrame
        )
        if fitted != window.frame { window.setFrame(fitted, display: window.isVisible) }
    }

    private func fitHelpToScreen() {
        guard let window = helpWindow, let screen = window.screen ?? settingsWindow?.screen ?? NSScreen.main else {
            return
        }
        let fitted = PanelPlacement.workspaceFrame(window.frame, on: screen.visibleFrame)
        if fitted != window.frame { window.setFrame(fitted, display: window.isVisible) }
    }

    private func fitWorkspaceToScreen() {
        guard let window = workspace, let screen = window.screen ?? NSScreen.main else { return }
        let fitted = PanelPlacement.workspaceFrame(window.frame, on: screen.visibleFrame)
        if fitted != window.frame { window.setFrame(fitted, display: window.isVisible) }
    }

    @objc private func willSleep() {
        FlowHoverHelp.shared.dismiss()
        systemIsAsleep = true
        vpn.tunnel.powerDidChange(.systemWillSleep)
        dismissPanelAfterSleep = true
        displayRefresh?.cancel()
        displayRefresh = nil
        monitorResume?.cancel()
        monitorResume = nil
        monitor?.setPanelVisible(false)
        monitor?.suspend()
        updateWorkspaceVisibility()
    }

    @objc private func didWake() {
        vpn.tunnel.powerDidChange(.systemDidWake)
        guard systemIsAsleep else { return }
        systemIsAsleep = false
        // Some wakes have no display event, e.g. a Mac running with its lid closed.
        scheduleMonitorResume(after: screensAreAsleep ? .seconds(8) : .seconds(1))
        updateWorkspaceVisibility()
        scheduleDisplayRefresh()
    }

    @objc private func screensDidSleep() {
        FlowHoverHelp.shared.dismiss()
        screensAreAsleep = true
        vpn.tunnel.powerDidChange(.screensDidSleep)
        dismissPanelAfterSleep = true
        displayRefresh?.cancel()
        displayRefresh = nil
        monitor?.setPanelVisible(false)
        updateWorkspaceVisibility()
    }

    @objc private func screensDidWake() {
        screensAreAsleep = false
        vpn.tunnel.powerDidChange(.screensDidWake)
        if !systemIsAsleep && monitorResume != nil { scheduleMonitorResume(after: .seconds(1)) }
        updateWorkspaceVisibility()
        scheduleDisplayRefresh()
    }

    private func scheduleMonitorResume(after delay: Duration) {
        monitorResume?.cancel()
        monitorResume = Task { [weak self] in
            do { try await Task.sleep(for: delay) } catch { return }
            guard let self else { return }
            monitorResume = nil
            guard !monitoringPausedForQuit, !systemIsAsleep else { return }
            monitor?.start()
        }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard terminationRequest == nil else { return .terminateLater }
        guard !confirmingQuit else { return .terminateCancel }
        let proceed = FlowQuitPrompt.canProceed(vpnTitle: vpn.quitConfirmationTitle, limits: rules.quitStopStatus) { prompt in
            confirmingQuit = true
            defer { confirmingQuit = false }
            dismissPanel()
            let alert = NSAlert()
            alert.messageText = tr("Завершить Flow?")
            alert.informativeText = prompt.message
            alert.addButton(withTitle: tr("Отмена")).keyEquivalent = "\r"
            alert.addButton(withTitle: tr("Завершить Flow")).hasDestructiveAction = true
            sender.activate()
            return alert.runModal() == .alertSecondButtonReturn
        }
        guard proceed else { return .terminateCancel }
        vpn.prepareToQuit()
        rules.prepareToQuit()
        terminationRequest = Task { [weak self] in
            // While macOS waits for this reply, users can complete or cancel
            // any native authorization and Flow keeps its controls available.
            guard let self else { sender.reply(toApplicationShouldTerminate: false); return }
            let result = await prepareFlowTermination(archive: archive, statuses: { self.quitStatuses }) {
                self.monitoringPausedForQuit = true
                self.monitorResume?.cancel()
                self.monitorResume = nil
                self.monitor?.suspend()
            } resume: {
                self.monitoringPausedForQuit = false
                if !self.systemIsAsleep { self.monitor?.start() }
            }
            if result != .confirmed { showQuitFailure(result) }
            sender.reply(toApplicationShouldTerminate: result == .confirmed)
            terminationRequest = nil
        }
        return .terminateLater
    }

    private var quitStatuses: [FlowQuitStatus] {
        [vpn.tunnel.quitStopStatus, vpn.engine.state == .off ? .stopped : .stopping,
         rules.quitStopStatus, vpn.savingVault ? .stopping : .stopped,
         VPNProbe.hasRunningProbes ? .stopping : .stopped]
    }

    private func showQuitFailure(_ result: FlowQuitResult) {
        let tunnelStatus = vpn.tunnel.quitStopStatus
        let rulesStatus = rules.quitStopStatus
        vpn.quitWasCancelled()
        rules.quitWasCancelled()
        if result == .archivePending {
            showWorkspace(.history)
            let alert = NSAlert()
            alert.messageText = tr("Выход отменён: история ещё не сохранена")
            alert.informativeText = tr("Flow продолжит запись в фоне. Повторите выход после сохранения истории.")
            if let workspace { alert.beginSheetModal(for: workspace) }
            else { alert.runModal() }
            return
        }
        if rulesStatus != .stopped {
            rules.problem = rulesStatus == .stopping
                ? tr("Flow всё ещё ждёт отключения ограничений. Дождитесь завершения и повторите выход.")
                : tr("Flow не подтвердил отключение ограничений. Запустите модуль и выключите его снова.")
            showWorkspace(.rules)
            return
        }
        if tunnelStatus == .unconfirmed {
            vpn.problem = tr(verbatim: vpn.tunnel.message)
        } else if tunnelStatus == .stopping {
            vpn.problem = tr("Flow всё ещё ждёт отключения VPN. Завершите или отмените запрос macOS и повторите выход.")
        } else if vpn.engine.state != .off {
            vpn.problem = tr("Flow всё ещё ждёт отключения локального прокси. Повторите выход после остановки.")
        } else if vpn.savingVault {
            vpn.problem = tr("Flow всё ещё сохраняет профили. Дождитесь окончания записи и повторите выход.")
        } else if VPNProbe.hasRunningProbes {
            vpn.problem = tr("Flow ждёт завершения проверок серверов. Повторите выход после их остановки.")
        }
        showWorkspace(.vpn)
    }

    func applicationWillTerminate(_ notification: Notification) {
        updates.stop()
        FlowHoverHelp.shared.stop()
        displayRefresh?.cancel()
        monitorResume?.cancel()
        dismissPanel()
        if let shortcutMonitor { NSEvent.removeMonitor(shortcutMonitor) }
        // Sampling stopped and the archive committed before the affirmative reply.
        NSWorkspace.shared.notificationCenter.removeObserver(self)
    }
}

