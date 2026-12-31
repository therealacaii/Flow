import Testing
@testable import FlowMeter

struct GuardedRetryTests {
    @Test(arguments: [false, true])
    func increasingIntervalsAndJitterBounds(maximum: Bool) {
        var retry = GuardedRetry()
        var now = ContinuousClock.now
        func attempt() -> Bool {
            retry.allowRestart(at: now) { maximum ? $0.upperBound : $0.lowerBound }
        }
        #expect(attempt())
        for seconds in [2, 4, 8, 16, 30, 30, 30] {
            now = now + .milliseconds(seconds * (maximum ? 1100 : 1000) - 1)
            #expect(!attempt())
            now = now + .milliseconds(1)
            #expect(attempt())
        }
    }

    @Test(arguments: [59, 60])
    func resetRequiresContinuousReadiness(seconds: Int) {
        var retry = GuardedRetry()
        let start = ContinuousClock.now
        func attempt(_ t: Int) -> Bool {
            retry.allowRestart(at: start + .seconds(t)) { _ in 0 }
        }
        #expect(attempt(0))
        #expect(attempt(2))
        for t in 3...62 { retry.observe(ready: true, at: start + .seconds(t)) }
        retry.observe(ready: false, at: start + .seconds(63))
        for t in 64...123 { retry.observe(ready: true, at: start + .seconds(t)) }
        // A pause in supervision must also break the streak.
        for t in 0...seconds { retry.observe(ready: true, at: start + .seconds(200 + t)) }
        #expect(attempt(261))
        let allowed = attempt(263)
        #expect(allowed == (seconds == 60))
        if !allowed { #expect(attempt(269)) }
    }

    @Test func processesAndNewConnectionsHaveIndependentDeadlines() {
        var xray = GuardedRetry()
        var primary = GuardedRetry()
        let now = ContinuousClock.now
        let first = xray.allowRestart(at: now)
        let second = primary.allowRestart(at: now + .seconds(1))
        let xrayDue = xray.allowRestart(at: now + .milliseconds(2200))
        let primaryDue = primary.allowRestart(at: now + .milliseconds(2200))
        #expect(first && second && xrayDue && !primaryDue)
        var nextConnection = GuardedRetry()
        let fresh = nextConnection.allowRestart(at: now + .milliseconds(2200))
        #expect(fresh)
    }
}
