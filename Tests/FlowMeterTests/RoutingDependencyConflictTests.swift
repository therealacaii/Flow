import Foundation
import Testing
@testable import FlowMeter

struct RoutingDependencyConflictTests {
    private func conflicts(_ rules: VPNRouteRule...) -> [UUID: [RoutingRulePreview.Conflict]] {
        RoutingRulePreview.conflicts(rules: rules, serverExists: { _ in true })
    }

    @Test func differentSitesSharingAnExactAPIHaveAnIntersection() {
        let timeweb = VPNRouteRule(field: .domainSuffix, value: "timeweb.com", action: .server, serverID: "exit-A")
        let second = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: "exit-B",
                                  additionalHosts: ["ipinfo.io"])
        #expect(conflicts(timeweb, second)[second.id] == [.intersection(1)])
        #expect(RoutingRulePreview.evaluate(rules: [timeweb, second], flow: .init(domain: "ipinfo.io")) == .matched(timeweb))
        let separate = VPNRouteRule(field: .domainSuffix, value: "other.test", action: .direct,
                                    additionalHosts: ["sub.ipinfo.io", "notipinfo.io"])
        #expect(conflicts(timeweb, separate)[separate.id] == nil)
    }

    @Test func matchingParentWithDistinctDependenciesIsNeitherIdenticalNorFullyCovered() {
        let earlier = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: "exit-A",
                                   additionalHosts: ["a.api.test"])
        var later = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: "exit-A",
                                 additionalHosts: ["a.api.test", "b.api.test"])
        #expect(conflicts(earlier, later)[later.id] == nil)

        later.serverID = "exit-B"
        #expect(conflicts(earlier, later)[later.id] == [.intersection(1)])
        #expect(conflicts(later, earlier)[earlier.id] == [.shadowed(1)])
        #expect(RoutingRulePreview.evaluate(rules: [earlier, later], flow: .init(domain: "b.api.test")) == .matched(later))

        later.serverID = earlier.serverID
        later.additionalHosts = earlier.additionalHosts
        #expect(conflicts(earlier, later)[later.id] == [.duplicate(1)])
    }

    @Test func explicitExceptionRemainsReachableWithinACompoundRule() {
        let earlier = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: "exit-A",
                                   appPath: "/Applications/Safari.app", ports: "443-446", network: .tcp,
                                   additionalHosts: ["api.test"])
        let later = VPNRouteRule(field: .domainSuffix, value: "api.test", action: .direct, domainIsExact: true,
                                 appPath: "/Applications/Safari.app", ports: "445-447", network: .tcp)
        #expect(conflicts(earlier, later)[later.id] == nil)
        let flow = RoutingRuleInput(domain: "api.test", appPath: "/Applications/Safari.app", port: 445, network: .tcp)
        #expect(RoutingRulePreview.evaluate(rules: [earlier, later], flow: flow) == .matched(later))

        var mainDomainMatch = earlier
        mainDomainMatch.value = "api.test"
        mainDomainMatch.additionalHosts = nil
        #expect(conflicts(mainDomainMatch, later)[later.id] == [.intersection(1)])
    }

    @Test func sharedHostRequiresOverlapOfTheOtherConditions() {
        let tcp = VPNRouteRule(field: .domainSuffix, value: "site.test", action: .server, serverID: "exit-A",
                               ports: "443", network: .tcp, additionalHosts: ["api.test"])
        let udp = VPNRouteRule(field: .domainSuffix, value: "other.test", action: .direct,
                               ports: "443", network: .udp, additionalHosts: ["api.test"])
        #expect(conflicts(tcp, udp)[udp.id] == nil)
    }
}
