import Foundation

struct ProxyRetryPolicy: Sendable {
    let wait: @MainActor @Sendable (Duration) async throws -> Void

    static let bounded = ProxyRetryPolicy { delay in
        try await Task.sleep(for: delay)
    }
}

/// One budget per explicit start. A short-lived READY must not restart the backoff.
struct ProxyRetry {
    private var confirmedAt: ContinuousClock.Instant?
    private var attempts = 0

    mutating func confirmed(at now: ContinuousClock.Instant = .now) {
        if confirmedAt == nil { confirmedAt = now }
    }

    enum Decision: Equatable {
        case unconfirmed, retry(Duration), exhausted
    }

    mutating func unexpectedExit(at now: ContinuousClock.Instant = .now) -> Decision {
        if let confirmedAt {
            if now - confirmedAt >= .seconds(60) { attempts = 0 }
            self.confirmedAt = nil
        } else if attempts == 0 {
            return .unconfirmed
        }
        let delays: [Duration] = [.seconds(2), .seconds(4), .seconds(8)]
        guard attempts < delays.count else { return .exhausted }
        defer { attempts += 1 }
        return .retry(delays[attempts])
    }
}
