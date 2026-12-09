import Combine
import Foundation

extension VPNRouteRule {
    var supportsWebsiteLookup: Bool {
        isEnabled && action == .server && field == .domainSuffix && domainIsExact != true &&
            routingCIDR == nil && serviceDomain == nil && VPNDomainBatch.domain(value) != nil
    }

    func sameWebsiteLookup(as other: Self) -> Bool {
        id == other.id && supportsWebsiteLookup && other.supportsWebsiteLookup &&
            VPNDomainBatch.domain(value) == VPNDomainBatch.domain(other.value) && serverID == other.serverID &&
            routingApp == other.routingApp && network == other.network && ports == other.ports
    }

    func includingDiscoveredHosts(_ hosts: [String]) -> Self {
        var result = self
        result.discoveredHosts = nil
        guard let domain = routingDomain.flatMap(VPNDomainBatch.domain), domainIsExact != true, routingCIDR == nil else {
            return result
        }
        let existing = result.relatedMembers
        let available = max(0, Self.additionalHostLimit - (additionalHosts?.count ?? 0))
        // A timed-out script or a different public landing page can hide an existing dependency.
        // Only the editor removes one. Previously covered addresses also keep their place at the limit.
        var addresses = Set<String>()
        for value in (discoveredHosts ?? []) + hosts {
            guard addresses.count < available else { break }
            if let host = RouteProbe.domain(value), !VPNServiceDomains.covers(domain, host),
               !existing.contains(where: { $0.matches(host) }) { addresses.insert(host) }
        }
        result.discoveredHosts = addresses.isEmpty ? nil : addresses.sorted()
        return result
    }
}

@MainActor
final class WebsiteRuleLookup: ObservableObject {
    typealias Scan = @MainActor (URL, VPNNode, VPNServerDNS) async throws -> [String]
    typealias Receiver = @MainActor (VPNRouteRule, [String]) -> Void

    @Published private(set) var isBusy = false

    private struct Job {
        let token = UUID()
        let rule: VPNRouteRule
        let page: URL
        let nodes: [VPNNode]
        let group: String?
        let receive: Receiver

        func matches(_ other: Job) -> Bool {
            rule.sameWebsiteLookup(as: other.rule) && page == other.page && nodes == other.nodes
        }
    }

    private let scan: Scan
    private var queue: [Job] = []
    private var current: Job?
    private var task: Task<Void, Never>?

    init(scan: @escaping Scan = { try await WebsiteDependencyScan.scan($0, node: $1, dns: $2) }) {
        self.scan = scan
    }

    func enqueue(_ rule: VPNRouteRule, page: URL?, model: VPNModel, receive: @escaping Receiver) {
        guard rule.supportsWebsiteLookup, let domain = VPNDomainBatch.domain(rule.value),
              let root = VPNDomainBatch.page(for: rule.value) else { return }
        let entered = page.flatMap { VPNDomainBatch.page(for: $0.absoluteString) }.flatMap { $0.host == domain ? $0 : nil }
        let saved = rule.lookupPage.flatMap { VPNDomainBatch.page(for: $0.absoluteString) }.flatMap { $0.host == domain ? $0 : nil }
        let url = entered.flatMap { $0.path.count > 1 ? $0 : nil } ?? saved ?? entered ?? root
        let nodes: [VPNNode]
        var groupID: String?
        if let id = rule.serverID {
            let group = model.serverGroups.first { $0.id == id }
            // A group member is a VPN exit even when the group allows a direct fallback.
            let candidates = group?.members ?? [id]
            groupID = group?.id
            nodes = candidates.compactMap { candidate in
                model.profiles.lazy.compactMap { $0.nodes.first { $0.id == candidate && !$0.usesHapp } }.first
            }
        } else {
            nodes = [model.observedPrimaryNode ?? model.selectedNode].compactMap { $0 }
        }
        let job = Job(rule: rule, page: url, nodes: nodes, group: groupID, receive: receive)
        if current?.matches(job) == true && task?.isCancelled == false || queue.contains(where: { $0.matches(job) }) { return }
        queue.removeAll { $0.rule.id == rule.id }
        if current?.rule.id == rule.id {
            // Retire this job before cancelling it. Group lookup or a scanner
            // may be slow to honour cancellation, so it cannot own the queue.
            current = nil
            task?.cancel()
            task = nil
        }
        queue.append(job)
        startNext(model: model)
    }

    func cancel() {
        current = nil
        queue.removeAll()
        task?.cancel()
        task = nil
        isBusy = false
    }

    private func startNext(model: VPNModel) {
        guard current == nil, !queue.isEmpty else { return }
        let job = queue.removeFirst()
        current = job
        isBusy = true
        let scan = self.scan
        task = Task { [weak self] in
            var hosts: [String]?
            var nodes = job.nodes
            if let group = job.group, let selected = await model.currentGroupStatus(group)?.selected,
               let index = nodes.firstIndex(where: { node in
                   VPNRuleDestinations.tag(node.id) == selected ||
                       (selected == "selected" && node.id == model.observedPrimaryNode?.id)
               }) {
                let active = nodes.remove(at: index)
                nodes.insert(active, at: 0)
            }
            for node in nodes {
                if Task.isCancelled { break }
                let usable = node.usesHapp ? await model.ownsHappPort(node) : true
                guard usable else { continue }
                let owner = model.selectedProfile?.nodes.contains(where: { $0.id == node.id }) == true ?
                    model.selectedProfileID : model.profiles.first(where: { $0.nodes.contains(where: { $0.id == node.id }) })?.id
                let dns = model.serverSettings(for: node.id, in: owner).dns
                if let result = try? await scan(job.page, node, dns) {
                    hosts = result
                    break
                }
            }
            guard let self, self.current?.token == job.token else { return }
            if !Task.isCancelled, let hosts { job.receive(job.rule, hosts) }
            guard self.current?.token == job.token else { return }
            self.current = nil
            self.task = nil
            if self.queue.isEmpty {
                self.isBusy = false
            } else { self.startNext(model: model) }
        }
    }

    deinit { task?.cancel() }
}
