import Testing
@testable import FlowMeter

@MainActor
struct ApplicationTerminationTests {
    @Test func stalledStopCancelsQuit() async {
        let released = await waitForFlowStop(timeout: .milliseconds(5)) { [.stopped, .stopping] }
        #expect(!released)
    }

    @Test func quitRequiresConfirmationFromEveryOperation() async {
        #expect(await waitForFlowStop { [.stopped, .stopped, .stopped, .stopped] })
        #expect(await !waitForFlowStop { [.stopped, .stopped, .unconfirmed, .stopped] })
        #expect(await !waitForFlowStop(timeout: .milliseconds(5)) { [.stopped, .stopped, .stopped, .stopping] })
    }
}
