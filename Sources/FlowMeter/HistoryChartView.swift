import AppKit
import SwiftUI

enum HistoryChartMetric: Hashable {
    case volume, rate

    var perSecond: Bool { self == .rate }

    func value(_ amount: Int64, covered: Double) -> Double {
        guard perSecond else { return Double(amount) }
        return covered > 0 ? Double(amount) / covered : 0
    }

    func description(_ amount: Int64, covered: Double) -> String {
        HistoryFormat.bytes(value(amount, covered: covered), perSecond: perSecond)
    }
}

private struct HistoryChartScale {
    let maximum: Double

    init(report: HistoryReport, metric: HistoryChartMetric) {
        let greatest = report.points.reduce(0.0) { peak, point in
            let amount = metric.perSecond ? point.measuredAmount : point.amount
            return max(peak, metric.value(amount.received, covered: point.covered),
                       metric.value(amount.sent, covered: point.covered))
        }
        let peak = max(greatest, 2)
        let base = pow(10, floor(log10(peak)))
        maximum = [1, 2, 5, 10].map { $0 * base }.first { $0 >= peak } ?? peak
    }
}

enum HistoryZoom {
    static func trackpadScale(_ magnification: Double) -> Double {
        guard magnification.isFinite, magnification > 0 else { return 1 }
        return pow(min(4, max(0.25, magnification)), 3)
    }

    static func limits(for range: DateInterval, now: Date = .now) -> DateInterval {
        DateInterval(start: min(range.start, now.addingTimeInterval(-HistoryStore.archiveAge)),
                     end: max(now, range.end))
    }

    static func range(from current: DateInterval, scale: Double, anchor: Double,
                      within limits: DateInterval, resolution: Int, snap: Bool = true) -> DateInterval {
        guard scale.isFinite, scale > 0, anchor.isFinite else { return current }
        let fraction = min(1, max(0, anchor))
        // Only the final query needs whole sample slots. The preview follows sub-slot movements.
        let step = Double(max(1, resolution))
        let wanted = current.duration / scale
        let length = min(limits.duration, max(step, snap ? (wanted / step).rounded() * step : wanted))
        let pivot = current.start.timeIntervalSince1970 + current.duration * fraction
        let origin = pivot - length * fraction
        let proposed = Date(timeIntervalSince1970: snap ? (origin / step).rounded() * step : origin)
        let start = max(limits.start, min(proposed, limits.end.addingTimeInterval(-length)))
        return DateInterval(start: start, duration: length)
    }

    static func shifted(_ current: DateInterval, by seconds: TimeInterval, within limits: DateInterval,
                        resolution: Int, snap: Bool = true) -> DateInterval {
        guard seconds.isFinite else { return current }
        let step = Double(max(1, resolution))
        let origin = current.start.timeIntervalSince1970 + seconds
        let proposed = Date(timeIntervalSince1970: snap ? (origin / step).rounded() * step : origin)
        let start = max(limits.start, min(proposed, limits.end.addingTimeInterval(-current.duration)))
        return DateInterval(start: start, duration: current.duration)
    }
}

enum HistoryChartCoordinates {
    static func time(at x: CGFloat, width: CGFloat, in viewport: DateInterval) -> Date? {
        guard x.isFinite, width.isFinite, width > 0, x >= 0, x <= width, viewport.duration > 0 else { return nil }
        return viewport.start.addingTimeInterval(viewport.duration * Double(x / width))
    }

    static func visibleSelection(_ selection: DateInterval?, in viewport: DateInterval) -> DateInterval? {
        guard let visible = selection?.intersection(with: viewport), visible.duration > 0 else { return nil }
        return visible
    }
}

private struct HistoryPlotCursor<Content: View>: View {
    let viewport: DateInterval
    let resolution: Int
    let isVisible: Bool
    @ViewBuilder let content: () -> Content

    @State private var pointerX: CGFloat?
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        content()
            .onContinuousHover(coordinateSpace: .local) { phase in
                switch phase {
                case .active(let point): pointerX = isVisible ? point.x : nil
                case .ended: pointerX = nil
                }
            }
            .onChange(of: isVisible) { if !isVisible { pointerX = nil } }
            .overlay {
                if let pointerX, isVisible {
                    Canvas { context, size in
                        draw(at: pointerX, context: context, size: size)
                    }
                    .allowsHitTesting(false)
                    .accessibilityHidden(true)
                }
            }
    }

    private func draw(at x: CGFloat, context: GraphicsContext, size: CGSize) {
        guard let time = HistoryChartCoordinates.time(at: x, width: size.width, in: viewport) else { return }
        let background = Color(nsColor: .windowBackgroundColor)
        let line = Path {
            $0.move(to: CGPoint(x: x, y: 1))
            $0.addLine(to: CGPoint(x: x, y: size.height - 1))
        }
        context.stroke(line, with: .color(background), lineWidth: 3)
        context.stroke(line, with: .color(.primary.opacity(contrast == .increased ? 1 : 0.74)), lineWidth: 1)

        let calendar = Calendar.current
        let timestamp = HistoryFormat.timestamp(time, seconds: resolution == 1 && viewport.duration <= 3_600,
                                                withDate: !calendar.isDate(viewport.start, inSameDayAs: viewport.end),
                                                withYear: !calendar.isDate(viewport.start, equalTo: viewport.end, toGranularity: .year))
        let label = context.resolve(Text(verbatim: timestamp)
            .font(.caption.monospacedDigit().weight(.semibold)))
        let textSize = label.measure(in: size)
        let labelWidth = textSize.width + 12
        guard labelWidth + 8 <= size.width else { return }
        let left = min(max(4, x - labelWidth / 2), size.width - labelWidth - 4)
        let frame = CGRect(x: left, y: 4, width: labelWidth, height: textSize.height + 6)
        let badge = Path(roundedRect: frame, cornerRadius: 4)
        context.fill(badge, with: .color(background))
        context.stroke(badge, with: .color(.primary.opacity(contrast == .increased ? 0.6 : 0.22)), lineWidth: 1)
        context.draw(label, at: CGPoint(x: frame.midX, y: frame.midY))
    }
}

/// Listens only within the plot and lets vertical scrolling reach the workspace.
private struct HistoryHorizontalWheel: NSViewRepresentable {
    let onScroll: (CGFloat, CGFloat) -> Void

    func makeNSView(context: Context) -> Listener { Listener() }
    func updateNSView(_ listener: Listener, context: Context) { listener.onScroll = onScroll }
    static func dismantleNSView(_ listener: Listener, coordinator: ()) { listener.stop() }

    final class Listener: NSView {
        var onScroll: ((CGFloat, CGFloat) -> Void)?
        private var monitor: Any?

        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            stop()
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .scrollWheel) { [weak self] event in
                guard let self, let window = self.window, event.window === window,
                      !self.isHiddenOrHasHiddenAncestor,
                      abs(event.scrollingDeltaX) > abs(event.scrollingDeltaY),
                      self.visibleRect.contains(self.convert(event.locationInWindow, from: nil)),
                      let onScroll = self.onScroll else { return event }
                onScroll(event.scrollingDeltaX, self.bounds.width)
                return nil
            }
        }

        func stop() {
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
        }
    }
}

private struct HistoryViewportRenderer<Content: View>: View, Animatable {
    nonisolated private var start: TimeInterval
    nonisolated private var duration: TimeInterval
    private let content: (DateInterval) -> Content

    init(_ range: DateInterval, @ViewBuilder content: @escaping (DateInterval) -> Content) {
        start = range.start.timeIntervalSince1970
        duration = range.duration
        self.content = content
    }

    nonisolated var animatableData: AnimatablePair<Double, Double> {
        get { AnimatablePair(start, duration) }
        set { start = newValue.first; duration = newValue.second }
    }

    var body: some View {
        content(DateInterval(start: Date(timeIntervalSince1970: start), duration: duration))
    }
}

struct HistoryChartView: View {
    let report: HistoryReport
    let metric: HistoryChartMetric
    let selection: DateInterval?
    let resolvedSelection: DateInterval?
    let compact: Bool
    let isVisible: Bool
    let currentSummary: String
    let onSelect: (DateInterval) -> Void
    let onClear: () -> Void
    let zoomViewport: DateInterval?
    let zoomRevision: Int
    let onZoom: (DateInterval) -> Void
    let onViewportPreview: (Bool) -> Void

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @GestureState private var pinch: Pinch?
    @FocusState private var focused: Bool
    @State private var dragStart: Int?
    @State private var dragEnd: Int?
    @State private var keyboardAnchor: Int?
    @State private var keyboardCursor: Int?
    @State private var panViewport: DateInterval?

    private struct Pinch {
        let start: DateInterval
        let limits: DateInterval
        let resolution: Int
        let anchor: Double
        var scale: Double

        func range(snap: Bool, scale: Double? = nil) -> DateInterval {
            HistoryZoom.range(from: start, scale: HistoryZoom.trackpadScale(scale ?? self.scale), anchor: anchor,
                              within: limits, resolution: resolution, snap: snap)
        }
    }

    private let scaleWidth: CGFloat = 75
    private var chartHeight: CGFloat { compact ? 98 : 136 }
    private var duration: TimeInterval { report.range.duration }
    private var bucketDuration: TimeInterval { Double(max(1, report.binWidth)) }
    private var bucketCount: Int { max(1, Int(ceil(duration / bucketDuration))) }
    private var viewport: DateInterval { pinch?.range(snap: false) ?? panViewport ?? zoomViewport ?? report.range }
    private var manipulating: Bool { pinch != nil || panViewport != nil }
    private var isPreviewingDifferentRange: Bool {
        guard manipulating, isVisible else { return false }
        let committed = zoomViewport ?? report.range
        return abs(viewport.start.timeIntervalSince(committed.start)) > 0.001
            || abs(viewport.end.timeIntervalSince(committed.end)) > 0.001
    }
    private var visibleSelection: DateInterval? { HistoryChartCoordinates.visibleSelection(selection, in: report.range) }

    var body: some View {
        let scale = HistoryChartScale(report: report, metric: metric)
        VStack(alignment: .leading, spacing: 6) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) { directions; Spacer(minLength: 4); resolutionLabel }
                VStack(alignment: .leading, spacing: 4) { directions; resolutionLabel }
            }
            HistoryViewportRenderer(viewport) { visible in
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        scaleLabels(scale)
                        plot(scale, viewport: visible)
                    }
                    HStack(spacing: 4) {
                        Text(axisTime(visible.start, duration: visible.duration))
                        Spacer(minLength: 0)
                        if !compact {
                            Text(axisTime(visible.start.addingTimeInterval(visible.duration / 2), duration: visible.duration))
                            Spacer(minLength: 0)
                        }
                        Text(axisTime(visible.end, duration: visible.duration))
                    }
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .padding(.leading, scaleWidth + 6)
                    .accessibilityHidden(true)
                }
            }
            .animation(reduceMotion || manipulating ? nil : .easeOut(duration: 0.09), value: viewport)
        }
        .onChange(of: report.range) {
            keyboardAnchor = nil
            keyboardCursor = nil
        }
        .onChange(of: isPreviewingDifferentRange) { _, preview in onViewportPreview(preview) }
        .onDisappear { onViewportPreview(false) }
        .task(id: panViewport) {
            guard let range = panViewport else { return }
            do { try await Task.sleep(for: .milliseconds(90)) }
            catch { return }
            guard !Task.isCancelled else { return }
            panViewport = nil
            onZoom(HistoryZoom.shifted(range, by: 0, within: HistoryZoom.limits(for: range), resolution: report.resolution))
        }
    }

    private var directions: some View {
        HStack(spacing: 12) {
            Label { Text(tr("Приём")) } icon: { Image(systemName: "arrow.down").foregroundStyle(.teal) }
            Label { Text(tr("Отдача")) } icon: { Image(systemName: "arrow.up").foregroundStyle(.indigo) }
            if !report.gaps.isEmpty {
                Label(tr("Пропуск"), systemImage: "line.diagonal").foregroundStyle(.secondary)
            }
            if report.points.contains(where: isPartial) {
                Label(tr("Частичные данные"), systemImage: "ellipsis").foregroundStyle(.secondary)
            }
        }
        .font(.caption.weight(.medium))
        .fixedSize()
    }

    private var resolutionLabel: some View {
        HStack(spacing: 6) {
            Text(tr("Столбец · \(HistoryFormat.elapsed(bucketDuration))"))
            Text("·").accessibilityHidden(true)
            Text(report.resolution == 1 ? tr("Детализация 1 с") : tr("Архив по минутам"))
        }
        .font(.caption).foregroundStyle(.secondary)
        .fixedSize()
    }

    private func scaleLabels(_ scale: HistoryChartScale) -> some View {
        VStack(alignment: .trailing, spacing: 0) {
            Text(HistoryFormat.bytes(scale.maximum, perSecond: metric.perSecond))
            Spacer(minLength: 0)
            Text(HistoryFormat.bytes(scale.maximum / 2, perSecond: metric.perSecond))
            Spacer(minLength: 0)
            Text("0")
            Spacer(minLength: 0)
            Text(HistoryFormat.bytes(scale.maximum / 2, perSecond: metric.perSecond))
            Spacer(minLength: 0)
            Text(HistoryFormat.bytes(scale.maximum, perSecond: metric.perSecond))
        }
        .font(.caption2.monospacedDigit())
        .foregroundStyle(.secondary)
        .lineLimit(1)
        .minimumScaleFactor(0.8)
        .frame(width: scaleWidth, height: chartHeight, alignment: .trailing)
        .accessibilityHidden(true)
    }

    private func plot(_ scale: HistoryChartScale, viewport: DateInterval) -> some View {
        GeometryReader { proxy in
            let interactive = HistoryPlotCursor(viewport: viewport, resolution: report.resolution, isVisible: isVisible) {
                plotSurface(scale, viewport: viewport)
            }
                .background { wheelListener }
                .gesture(rangeDrag(width: proxy.size.width))
                .simultaneousGesture(rangeTap(width: proxy.size.width))
                .simultaneousGesture(pinchGesture)
            interactive
                .focusable(true, interactions: .automatic)
                .focused($focused)
                .onKeyPress(keys: [.leftArrow, .rightArrow], phases: [.down, .repeat]) { press in
                    guard press.modifiers.intersection([.command, .control, .option]).isEmpty else { return .ignored }
                    moveInterval(press.key == .rightArrow ? 1 : -1, extending: press.modifiers.contains(.shift))
                    return .handled
                }
                .onKeyPress(.escape) {
                    guard selection != nil else { return .ignored }
                    keyboardAnchor = nil
                    keyboardCursor = nil
                    onClear()
                    return .handled
                }
                .flowHoverHelp(tr("Разведите пальцы для приближения. Прокрутите влево или вправо, чтобы переместить график."))
                .accessibilityRepresentation { accessibleChart }
        }
        .frame(height: chartHeight)
    }

    private func plotSurface(_ scale: HistoryChartScale, viewport: DateInterval) -> some View {
        ZStack {
            ZStack {
                Canvas { context, size in draw(context: context, size: size, scale: scale, viewport: viewport) }
                    .id(report.range)
                    .transition(.opacity)
            }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.09), value: zoomRevision)
            .allowsHitTesting(false)
            Rectangle().fill(.clear).contentShape(Rectangle())
        }
        .background(.primary.opacity(0.035), in: .rect(cornerRadius: 6))
        .clipShape(.rect(cornerRadius: 6))
        .contentShape(.rect)
        .overlay {
            RoundedRectangle(cornerRadius: 6)
                .strokeBorder(focused ? Color.accentColor : Color.primary.opacity(contrast == .increased ? 0.25 : 0.09),
                              lineWidth: focused ? 2 : 1)
                .allowsHitTesting(false)
        }
    }

    @ViewBuilder private var wheelListener: some View {
        if isVisible {
            HistoryHorizontalWheel { delta, width in panHorizontally(delta, width) }
                .accessibilityHidden(true)
        }
    }

    private func rangeDrag(width: CGFloat) -> some Gesture {
        DragGesture(minimumDistance: 5)
            .onChanged { value in
                guard width > 0, !manipulating, zoomViewport == nil else { return }
                dragStart = bucket(at: value.startLocation.x, width: width)
                dragEnd = bucket(at: value.location.x, width: width)
            }
            .onEnded { value in
                defer { dragStart = nil; dragEnd = nil }
                guard width > 0, !manipulating, zoomViewport == nil else { return }
                selectBuckets(bucket(at: value.startLocation.x, width: width), bucket(at: value.location.x, width: width))
            }
    }

    private func rangeTap(width: CGFloat) -> some Gesture {
        SpatialTapGesture().onEnded { value in
            guard width > 0, !manipulating, zoomViewport == nil else { return }
            let index = bucket(at: value.location.x, width: width)
            selectBuckets(index, index)
        }
    }

    private var pinchGesture: some Gesture {
        MagnifyGesture()
            .updating($pinch) { value, state, transaction in
                transaction.disablesAnimations = true
                var gesture = state ?? startPinch(anchor: Double(value.startAnchor.x))
                gesture.scale = Double(value.magnification)
                state = gesture
            }
            .onEnded { value in
                let gesture = pinch ?? startPinch(anchor: Double(value.startAnchor.x))
                panViewport = nil
                onZoom(gesture.range(snap: true, scale: Double(value.magnification)))
            }
    }

    private var accessibleChart: some View {
        let chart = tr("График входящего и исходящего трафика. Выбрать интервал также можно кнопкой «Выбрать даты».")
        let directions = tr("Приём выше нуля, отдача ниже.")
        return Slider(value: accessibilityPosition, in: 0...Double(bucketCount), step: 1) {
            Text(chart + " " + directions)
        }
        .accessibilityHint(tr("Стрелки перемещают выбранный интервал. Shift со стрелкой расширяет его."))
        .accessibilityValue(currentSummary)
    }

    private func startPinch(anchor: Double) -> Pinch {
        let start = panViewport ?? zoomViewport ?? report.range
        return Pinch(start: start, limits: HistoryZoom.limits(for: start), resolution: report.resolution,
                     anchor: anchor, scale: 1)
    }

    private func panHorizontally(_ deltaX: CGFloat, _ width: CGFloat) {
        guard width > 0, pinch == nil else { return }
        let current = panViewport ?? zoomViewport ?? report.range
        let delta = -Double(deltaX / width) * current.duration
        let next = HistoryZoom.shifted(current, by: delta, within: HistoryZoom.limits(for: current),
                                       resolution: report.resolution, snap: false)
        guard next != current else { return }
        panViewport = next
    }

    private func selectBuckets(_ first: Int, _ last: Int) {
        focused = true
        keyboardAnchor = first
        keyboardCursor = last
        onSelect(interval(first, last))
    }

    private func draw(context: GraphicsContext, size: CGSize, scale: HistoryChartScale, viewport: DateInterval) {
        guard size.width > 1, size.height > 4, viewport.duration > 0 else { return }
        let zero = size.height / 2
        let band = zero - 7
        let origin = viewport.start.timeIntervalSince1970
        let reportEnd = report.range.end.timeIntervalSince1970
        let pixelsPerSecond = size.width / viewport.duration
        let gridStyle = StrokeStyle(lineWidth: contrast == .increased ? 1 : 0.6)
        var grid = Path()
        for factor in [-1.0, -0.5, 0.5, 1.0] {
            let y = zero + factor * band
            grid.move(to: CGPoint(x: 0, y: y))
            grid.addLine(to: CGPoint(x: size.width, y: y))
        }
        context.stroke(grid, with: .color(.primary.opacity(contrast == .increased ? 0.25 : 0.12)), style: gridStyle)
        context.stroke(horizontalLine(y: zero, width: size.width),
                       with: .color(.primary.opacity(contrast == .increased ? 0.65 : 0.38)), lineWidth: 1)

        var received = Path()
        var sent = Path()
        var recordedZero = Path()
        var partial = Path()
        for point in report.points where point.covered > 0 || !metric.perSecond {
            let seconds = min(bucketDuration, reportEnd - point.time)
            let start = point.time - origin
            guard seconds > 0, start < viewport.duration, start + seconds > 0 else { continue }
            let width = seconds * pixelsPerSecond
            let inset = width >= 4 ? 0.75 : 0
            let x = start * pixelsPerSecond + inset
            let visibleWidth = width - 2 * inset
            let amount = metric.perSecond ? point.measuredAmount : point.amount
            let down = metric.value(amount.received, covered: point.covered) / scale.maximum * band
            let up = metric.value(amount.sent, covered: point.covered) / scale.maximum * band
            if down > 0 { received.addRect(CGRect(x: x, y: zero - down, width: visibleWidth, height: down)) }
            if up > 0 { sent.addRect(CGRect(x: x, y: zero, width: visibleWidth, height: up)) }
            if down == 0 && up == 0 && point.covered > 0 {
                recordedZero.move(to: CGPoint(x: x, y: zero))
                recordedZero.addLine(to: CGPoint(x: x + visibleWidth, y: zero))
            }
            if isPartial(point) {
                partial.move(to: CGPoint(x: x, y: 4))
                partial.addLine(to: CGPoint(x: x + visibleWidth, y: 4))
            }
        }
        for gap in report.gaps {
            guard let visible = gap.intersection(with: viewport), visible.duration > 0 else { continue }
            let x = visible.start.timeIntervalSince(viewport.start) * pixelsPerSecond
            let width = visible.duration * pixelsPerSecond
            let area = CGRect(x: x, y: 0, width: width, height: size.height)
            var gapContext = context
            gapContext.clip(to: Path(area))
            gapContext.fill(Path(area), with: .color(Color(nsColor: .windowBackgroundColor)))
            gapContext.fill(Path(area), with: .color(.secondary.opacity(0.08)))
            var hatch = Path()
            for offset in stride(from: area.minX - area.height, through: area.maxX, by: 7) {
                hatch.move(to: CGPoint(x: offset, y: area.maxY))
                hatch.addLine(to: CGPoint(x: offset + area.height, y: area.minY))
            }
            gapContext.stroke(hatch, with: .color(.secondary.opacity(contrast == .increased ? 0.7 : 0.38)), lineWidth: 0.75)
        }

        // A bar sums the observations within its whole bin, including bins with an internal gap.
        context.fill(received, with: .color(.teal))
        context.fill(sent, with: .color(.indigo))
        context.stroke(recordedZero, with: .color(.primary.opacity(0.60)), lineWidth: 2)
        context.stroke(partial, with: .color(.secondary), style: StrokeStyle(lineWidth: 1.5, dash: [2, 2]))

        let highlighted: DateInterval? = if let dragStart, let dragEnd {
            interval(dragStart, dragEnd)
        } else if manipulating || zoomViewport != nil {
            selection
        } else {
            resolvedSelection ?? selection
        }
        if let area = HistoryChartCoordinates.visibleSelection(highlighted, in: viewport) {
            let x = area.start.timeIntervalSince(viewport.start) * pixelsPerSecond
            let width = max(1.5, area.duration * pixelsPerSecond)
            let selectionRect = CGRect(x: x, y: 1, width: width, height: size.height - 2)
            context.fill(Path(selectionRect), with: .color(.accentColor.opacity(reduceTransparency ? 0.23 : 0.12)))
            context.stroke(Path(selectionRect), with: .color(.accentColor), lineWidth: 1)
        }
    }

    private func horizontalLine(y: CGFloat, width: CGFloat) -> Path {
        Path {
            $0.move(to: CGPoint(x: 0, y: y))
            $0.addLine(to: CGPoint(x: width, y: y))
        }
    }

    private func axisTime(_ date: Date, duration: TimeInterval) -> String {
        let locale = FlowLocalization.shared.language.locale
        if duration >= 86400 {
            return date.formatted(Date.FormatStyle().month(.abbreviated).day().locale(locale))
        }
        return HistoryFormat.timestamp(date, seconds: duration <= 300)
    }

    private func isPartial(_ point: HistoryPoint) -> Bool {
        let length = min(bucketDuration, report.range.end.timeIntervalSince1970 - point.time)
        return point.covered > 0 && point.covered < length - 0.05
    }

    private func bucket(at x: CGFloat, width: CGFloat) -> Int {
        let elapsed = min(1, max(0, x / width)) * duration
        return min(bucketCount - 1, Int(elapsed / bucketDuration))
    }

    private func interval(_ first: Int, _ last: Int) -> DateInterval {
        let start = report.range.start.addingTimeInterval(Double(min(first, last)) * bucketDuration)
        let end = min(report.range.end, report.range.start.addingTimeInterval(Double(max(first, last) + 1) * bucketDuration))
        return DateInterval(start: start, end: end)
    }

    // Zero represents the whole chart. Each following value identifies one visible bar.
    private var accessibilityPosition: Binding<Double> {
        Binding(get: {
            guard let selection = visibleSelection else { return 0 }
            let index = floor(selection.start.timeIntervalSince(report.range.start) / bucketDuration)
            return min(Double(bucketCount), max(1, index + 1))
        }, set: { position in
            guard position >= 1 else { onClear(); return }
            let index = min(bucketCount - 1, Int(position) - 1)
            keyboardAnchor = index
            keyboardCursor = index
            onSelect(interval(index, index))
        })
    }

    private func moveInterval(_ delta: Int, extending: Bool) {
        let selectedBucket = visibleSelection.map { Int(floor($0.start.timeIntervalSince(report.range.start) / bucketDuration)) }
        let previous = selectedBucket.map { keyboardCursor ?? $0 }
        let next = min(bucketCount - 1, max(0, previous.map { $0 + delta } ?? (delta > 0 ? 0 : bucketCount - 1)))
        let anchor = extending ? (keyboardAnchor ?? previous ?? next) : next
        keyboardAnchor = anchor
        keyboardCursor = next
        onSelect(interval(anchor, next))
    }
}
