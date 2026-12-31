import Foundation

@MainActor
final class FlowMonitor {
    private let model: FlowPanelModel
    private let archive: HistoryModel
    private let applicationTrafficSource: @MainActor () -> TrafficSource
    private let sampleAdapters: @Sendable (inout HistoryAdapterCounter) -> HistoryFrame?
    private let startedAt = Date()
    private var ledger = TrafficLedger()
    private var history: [FlowPanelPoint] = []
    private var status: FlowPanelStatus
    private var ratesKnown = false
    private var panelIsVisible = false
    private var liveTrafficIsVisible = false
    private var isRunning = false
    private var monitorsApplicationTraffic: Bool
    private var reader: Task<Void, Never>?
    private var adapterReader: Task<Void, Never>?

    init(model: FlowPanelModel, archive: HistoryModel, monitorsApplicationTraffic: Bool = true,
         monitorsAdapterTraffic: Bool = true,
         applicationTrafficSource: @escaping @MainActor () -> TrafficSource = TrafficSource.netTop,
         sampleAdapters: @escaping @Sendable (inout HistoryAdapterCounter) -> HistoryFrame? = { $0.sample() }) {
        self.model = model
        self.archive = archive
        self.monitorsApplicationTraffic = monitorsApplicationTraffic
        self.applicationTrafficSource = applicationTrafficSource
        self.sampleAdapters = sampleAdapters
        status = monitorsApplicationTraffic ? .starting : .paused
        archive.setApplicationSamplingEnabled(monitorsApplicationTraffic)
        archive.setAdapterSamplingEnabled(monitorsAdapterTraffic)
        archive.setApplicationSourceAvailable(false)
    }

    deinit {
        reader?.cancel()
        adapterReader?.cancel()
    }

    func start() {
        guard !isRunning else { return }
        isRunning = true
        if archive.monitorsAdapterTraffic { startAdapterReader() }
        if monitorsApplicationTraffic { startApplicationReader() }
    }

    func setAdapterTrafficMonitoring(_ enabled: Bool) {
        guard enabled != archive.monitorsAdapterTraffic else { return }
        archive.setAdapterSamplingEnabled(enabled)
        guard isRunning else { return }
        if enabled { startAdapterReader() } else { stopAdapterReader() }
    }

    private func startAdapterReader() {
        archive.setAdapterSampling(true)
        adapterReader = Task.detached(priority: .utility) { [weak archive, sampleAdapters] in
            var counter = HistoryAdapterCounter()
            while !Task.isCancelled {
                if let sample = sampleAdapters(&counter) { await archive?.recordAdapters(sample) }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }

    private func stopAdapterReader() {
        adapterReader?.cancel()
        adapterReader = nil
    }

    func suspend() {
        isRunning = false
        stopApplicationReader()
        stopAdapterReader()
        archive.setAdapterSampling(false)
        archive.setApplicationSourceAvailable(false)
        archive.gap()
        clearRates(status: monitorsApplicationTraffic ? .starting : .paused)
        publishIfVisible()
    }

    func setApplicationTrafficMonitoring(_ enabled: Bool) {
        guard enabled != monitorsApplicationTraffic else { return }
        monitorsApplicationTraffic = enabled
        archive.setApplicationSamplingEnabled(enabled)
        if enabled {
            clearRates(status: .starting)
            if isRunning { startApplicationReader() }
        } else {
            stopApplicationReader()
            clearRates(status: .paused)
        }
        publishIfVisible()
    }

    private func startApplicationReader() {
        archive.setApplicationSourceAvailable(true)
        reader = Task { [weak self, applicationTrafficSource] in
            guard !Task.isCancelled else { return }
            let source = applicationTrafficSource()
            await withTaskCancellationHandler {
                for await event in source.events {
                    guard !Task.isCancelled, let self else { return }
                    self.receive(event)
                }
            } onCancel: {
                source.stop()
            }
        }
    }

    private func stopApplicationReader() {
        reader?.cancel()
        reader = nil
    }

    func setPanelVisible(_ visible: Bool) {
        guard visible != panelIsVisible else { return }
        panelIsVisible = visible
        publishIfVisible()
    }

    // Both surfaces consume the same sample. Opening the workspace must
    // neither restart nettop nor reset the counters in the menu bar.
    func setLiveTrafficVisible(_ visible: Bool) {
        guard visible != liveTrafficIsVisible else { return }
        liveTrafficIsVisible = visible
        publishIfVisible()
    }

    func receive(_ event: TrafficSourceEvent) {
        guard monitorsApplicationTraffic else { return }
        switch event {
        case .sample(let sample):
            let deltas = ledger.ingest(sample)
            archive.record(sample, deltas: deltas)
            let cutoff = sample.date.addingTimeInterval(-60)
            history.removeAll { $0.time < cutoff || $0.time > sample.date }
            let previouslyMeasured = ratesKnown
            ratesKnown = sample.interval.isFinite && sample.interval > 0
            if ratesKnown {
                history.append(FlowPanelPoint(time: sample.date, receiveRate: ledger.receiveRate, sendRate: ledger.sendRate,
                                              startsNewRun: !previouslyMeasured))
            }
            status = .live
        case .unavailable(let reason):
            archive.setApplicationSourceAvailable(false)
            clearRates(status: .unavailable(reason))
        }
        publishIfVisible()
    }

    private func clearRates(status: FlowPanelStatus) {
        ledger.clearRates()
        history.removeAll()
        ratesKnown = false
        self.status = status
    }

    private func publishIfVisible() {
        guard panelIsVisible || liveTrafficIsVisible else { return }
        model.snapshot = FlowPanelSnapshot(
            sessionStart: startedAt, status: status, rows: ledger.entries, history: history, ratesKnown: ratesKnown
        )
    }
}
