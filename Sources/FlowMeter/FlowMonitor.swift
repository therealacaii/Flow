import Foundation

@MainActor
final class FlowMonitor {
    private let model: FlowPanelModel
    private let archive: HistoryModel
    private let startedAt = Date()
    private var ledger = TrafficLedger()
    private var history: [FlowPanelPoint] = []
    private var status: FlowPanelStatus = .starting
    private var ratesKnown = false
    private var panelIsVisible = false
    private var reader: Task<Void, Never>?
    private var adapterReader: Task<Void, Never>?

    init(model: FlowPanelModel, archive: HistoryModel) {
        self.model = model
        self.archive = archive
    }

    func start() {
        guard reader == nil else { return }
        archive.setAdapterSampling(true)
        adapterReader = Task.detached(priority: .utility) { [weak archive] in
            var counter = HistoryAdapterCounter()
            while !Task.isCancelled {
                if let sample = counter.sample() { await archive?.recordAdapters(sample) }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
        reader = Task { [weak self] in
            for await event in TrafficSource.events() {
                guard !Task.isCancelled, let self else { return }
                receive(event)
            }
        }
    }

    func suspend() {
        reader?.cancel()
        reader = nil
        adapterReader?.cancel()
        adapterReader = nil
        archive.setAdapterSampling(false)
        clearRates(status: .starting)
        publishIfVisible()
    }

    func setPanelVisible(_ visible: Bool) {
        guard visible != panelIsVisible else { return }
        panelIsVisible = visible
        publishIfVisible()
    }

    func receive(_ event: TrafficSourceEvent) {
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
            clearRates(status: .unavailable(reason))
        }
        publishIfVisible()
    }

    private func clearRates(status: FlowPanelStatus) {
        archive.gap()
        ledger.clearRates()
        history.removeAll()
        ratesKnown = false
        self.status = status
    }

    private func publishIfVisible() {
        guard panelIsVisible else { return }
        model.snapshot = FlowPanelSnapshot(
            sessionStart: startedAt, status: status, rows: ledger.entries, history: history, ratesKnown: ratesKnown
        )
    }
}
