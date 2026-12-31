/// One process in one protected session. The monitor keeps polling even while
/// automatic restarts are throttled; no delayed task can outlive the session.
struct GuardedRetry {
    private static let seconds = [2, 4, 8, 16, 30]
    private var step = 0
    private var nextAttempt: ContinuousClock.Instant?
    private var readySince: ContinuousClock.Instant?
    private var lastReady: ContinuousClock.Instant?

    mutating func observe(ready: Bool, at now: ContinuousClock.Instant = .now) {
        guard ready, nextAttempt != nil else {
            readySince = nil
            lastReady = nil
            return
        }
        // Normal polls are 0.25–1.5 s apart. Don't count sleep or a suspended
        // monitor as evidence that the process stayed ready.
        if let lastReady, now - lastReady > .seconds(10) { readySince = nil }
        lastReady = now
        if let readySince {
            if now - readySince >= .seconds(60) { self = Self() }
        } else {
            readySince = now
        }
    }

    mutating func allowRestart(at now: ContinuousClock.Instant = .now,
                               jitter: (ClosedRange<Int>) -> Int = { Int.random(in: $0) }) -> Bool {
        observe(ready: false, at: now)
        if let nextAttempt, now < nextAttempt { return false }
        let seconds = Self.seconds[step]
        let extra = jitter(0...(seconds * 100))
        nextAttempt = now + .seconds(seconds) + .milliseconds(extra)
        step = min(step + 1, Self.seconds.count - 1)
        return true
    }
}
