import AppKit
import SwiftUI

extension View {
    /// A brief description of what this control does, available to VoiceOver and on hover.
    func flowHoverHelp(_ text: String) -> some View {
        accessibilityHint(text)
            .background { FlowHoverMarker(text: text).allowsHitTesting(false).accessibilityHidden(true) }
    }
}

private struct FlowHoverMarker: NSViewRepresentable {
    let text: String

    func makeNSView(context: Context) -> Anchor {
        let anchor = Anchor()
        FlowHoverHelp.shared.add(anchor)
        return anchor
    }

    func updateNSView(_ anchor: Anchor, context: Context) { anchor.text = text }

    final class Anchor: NSView {
        var text = ""

        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        var visibleScreenFrame: NSRect? {
            guard let window, !isHiddenOrHasHiddenAncestor, !visibleRect.isEmpty else { return nil }
            return window.convertToScreen(convert(visibleRect, to: nil))
        }
    }
}

@MainActor
final class FlowHoverHelp: NSObject {
    static let shared = FlowHoverHelp()
    private static let interactiveRoles: Set<NSAccessibility.Role> = [
        .button, .popUpButton, .menuButton, .checkBox, .radioButton, .disclosureTriangle,
        .textField, .textArea, .comboBox, .slider, .incrementor, .row, .link, .init(rawValue: "AXSwitch")
    ]

    private let anchors = NSHashTable<FlowHoverMarker.Anchor>.weakObjects()
    private let windows = NSHashTable<NSWindow>.weakObjects()
    private let tip = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
    private let delay: Duration = .milliseconds(800)
    private weak var candidateWindow: NSWindow?
    private var candidatePoint: NSPoint?
    private var deadline: ContinuousClock.Instant?
    private var pending: Task<Void, Never>?
    private var localMonitor: Any?
    private var outsideMonitor: Any?

    private override init() {
        super.init()
        tip.isOpaque = false
        tip.backgroundColor = .clear
        tip.hasShadow = true
        tip.ignoresMouseEvents = true
        tip.hidesOnDeactivate = false
        tip.isReleasedWhenClosed = false
        tip.collectionBehavior = [.transient, .moveToActiveSpace, .fullScreenAuxiliary, .ignoresCycle]
        tip.setAccessibilityElement(false)
    }

    func register(_ window: NSWindow) {
        windows.add(window)
        window.acceptsMouseMovedEvents = true
    }

    fileprivate func add(_ anchor: FlowHoverMarker.Anchor) { anchors.add(anchor) }

    func start() {
        guard localMonitor == nil else { return }
        let clicks: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        let actions: NSEvent.EventTypeMask = [.leftMouseDragged, .rightMouseDragged, .otherMouseDragged,
                                             .keyDown, .scrollWheel, .magnify, .rotate, .swipe]
        localMonitor = NSEvent.addLocalMonitorForEvents(matching: clicks.union(actions).union(.mouseMoved)) { [weak self] event in
            if event.type == .mouseMoved { self?.move(event) }
            else { self?.dismiss() }
            return event
        }
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(windowBecameKey(_:)), name: NSWindow.didBecomeKeyNotification, object: nil)
        for name in [NSWindow.willCloseNotification, NSWindow.didMiniaturizeNotification,
                     NSWindow.didMoveNotification, NSWindow.didResizeNotification] {
            center.addObserver(self, selector: #selector(windowChanged(_:)), name: name, object: nil)
        }
    }

    func stop() {
        dismiss()
        if let localMonitor { NSEvent.removeMonitor(localMonitor) }
        localMonitor = nil
        NotificationCenter.default.removeObserver(self)
    }

    func dismiss() {
        pending?.cancel()
        pending = nil
        candidatePoint = nil
        candidateWindow = nil
        deadline = nil
        if let outsideMonitor { NSEvent.removeMonitor(outsideMonitor) }
        outsideMonitor = nil
        hideTip()
    }

    @objc private func windowBecameKey(_ notification: Notification) {
        dismiss()
        if let window = notification.object as? NSWindow, belongsToFlow(window) {
            window.acceptsMouseMovedEvents = true
        }
    }

    @objc private func windowChanged(_ notification: Notification) {
        if let window = notification.object as? NSWindow,
           window === candidateWindow || window === tip.parent { dismiss() }
    }

    private func belongsToFlow(_ window: NSWindow) -> Bool {
        if windows.contains(window) { return true }
        if let parent = window.sheetParent ?? window.parent { return belongsToFlow(parent) }
        return false
    }

    private func move(_ event: NSEvent) {
        guard let window = event.window, belongsToFlow(window) else { dismiss(); return }
        let point = window.convertPoint(toScreen: event.locationInWindow)
        guard candidateWindow !== window || candidatePoint != point else { return }
        hideTip()
        candidateWindow = window
        candidatePoint = point
        deadline = .now + delay
        if outsideMonitor == nil {
            outsideMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.mouseMoved, .leftMouseDown, .rightMouseDown, .otherMouseDown]) { [weak self] _ in
                self?.dismiss()
            }
        }
        if pending == nil {
            pending = Task { [weak self] in
                while let self, let deadline, !Task.isCancelled {
                    if deadline <= .now {
                        pending = nil
                        showIfStationary()
                        return
                    }
                    do { try await ContinuousClock().sleep(until: deadline) } catch { return }
                }
            }
        }
    }

    private func showIfStationary() {
        guard let window = candidateWindow, let point = candidatePoint, window.isVisible,
              abs(NSEvent.mouseLocation.x - point.x) <= 1, abs(NSEvent.mouseLocation.y - point.y) <= 1,
              NSWindow.windowNumber(at: point, belowWindowWithWindowNumber: 0) == window.windowNumber,
              let screen = NSScreen.screens.first(where: { $0.frame.contains(point) }),
              let target = target(in: window, at: point) else { return }

        let content = NSHostingView(rootView: FlowHoverBubble(text: target.text))
        content.setAccessibilityElement(false)
        let size = content.fittingSize
        guard size.width > 0, size.height > 0,
              let frame = tipFrame(size: size, target: target.frame, window: window.frame, screen: screen.visibleFrame) else { return }
        tip.contentView = content
        tip.setFrame(frame, display: true)
        window.addChildWindow(tip, ordered: .above)
        tip.orderFront(nil)
    }

    private func hideTip() {
        if tip.isVisible { tip.orderOut(nil) }
        tip.parent?.removeChildWindow(tip)
    }

    private func target(in window: NSWindow, at point: NSPoint) -> (text: String, frame: NSRect)? {
        let marked = anchors.allObjects.compactMap { anchor -> (text: String, frame: NSRect)? in
            guard anchor.window === window, let frame = anchor.visibleScreenFrame, frame.contains(point) else { return nil }
            return (anchor.text, frame)
        }.min { $0.frame.width * $0.frame.height < $1.frame.width * $1.frame.height }
        if let marked, !marked.text.isEmpty { return marked }

        var element = window.accessibilityHitTest(point) as AnyObject?
        var fallback: (text: String, frame: NSRect)?
        for _ in 0..<8 {
            guard let item = element, item !== window else { break }
            // SwiftUI accessibility objects need not be NSView instances.
            // Views with native SwiftUI/AppKit tooltips keep their system-provided help.
            if let help = item.accessibilityHelp?() ?? nil, !help.isEmpty { return nil }
            if fallback == nil, let role = item.accessibilityRole?() ?? nil, Self.interactiveRoles.contains(role) {
                // Only use labels and placeholders. An editable value can hold a secret.
                let labels = [item.accessibilityLabel?() ?? nil, item.accessibilityTitle?() ?? nil,
                              item.accessibilityPlaceholderValue?() ?? nil]
                let title = labels.compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .first { !$0.isEmpty }
                if let title, let frame = item.accessibilityFrame?(), frame.contains(point) { fallback = (title, frame) }
            }
            element = (item.accessibilityParent?() ?? nil) as AnyObject?
        }
        return fallback
    }

    private func tipFrame(size: CGSize, target: NSRect, window: NSRect, screen: NSRect) -> NSRect? {
        let gap: CGFloat = 7
        let bounds = screen.insetBy(dx: 5, dy: 5)
        func candidates(around rect: NSRect) -> [NSRect] {
            let x = min(max(target.midX - size.width / 2, bounds.minX), bounds.maxX - size.width)
            let y = min(max(target.midY - size.height / 2, bounds.minY), bounds.maxY - size.height)
            return [NSRect(origin: CGPoint(x: x, y: rect.minY - gap - size.height), size: size),
                    NSRect(origin: CGPoint(x: x, y: rect.maxY + gap), size: size),
                    NSRect(origin: CGPoint(x: rect.maxX + gap, y: y), size: size),
                    NSRect(origin: CGPoint(x: rect.minX - gap - size.width, y: y), size: size)]
        }
        return (candidates(around: window) + candidates(around: target)).first(where: bounds.contains)
    }
}

private struct FlowHoverBubble: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.callout)
            .lineLimit(3)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .frame(maxWidth: 245)
            .background(.regularMaterial, in: .rect(cornerRadius: 7))
            .overlay { RoundedRectangle(cornerRadius: 7).strokeBorder(.primary.opacity(0.16)) }
            .accessibilityHidden(true)
    }
}
