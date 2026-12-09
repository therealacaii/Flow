import Foundation

enum VPNServiceDomains {
    struct Member: Hashable {
        let host: String
        let includesSubdomains: Bool

        func matches(_ candidate: String) -> Bool {
            candidate == host || (includesSubdomains && candidate.hasSuffix("." + host))
        }
    }

    private struct Service {
        let entrances: [Member]
        let resources: [Member]
        // A shared third-party API cannot identify which site initiated a request.
        let resourcesIdentifyService: Bool

        var members: [Member] { entrances + resources }
    }

    private static func suffix(_ host: String) -> Member { Member(host: host, includesSubdomains: true) }
    private static func exact(_ host: String) -> Member { Member(host: host, includesSubdomains: false) }

    private static let services = [
        Service(entrances: ["youtube.com", "youtu.be", "youtube-nocookie.com"].map(suffix),
                resources: ["googlevideo.com", "ytimg.com", "youtube.googleapis.com", "youtubei.googleapis.com"].map(suffix),
                resourcesIdentifyService: true),
        // The IP widget at timeweb.com/check-ip/ reads its displayed IP, city and ISP from ipinfo.io/json.
        Service(entrances: ["timeweb.com", "www.timeweb.com"].map(exact), resources: [exact("ipinfo.io")],
                resourcesIdentifyService: false)
    ]

    private static func service(for host: String, requireEntrance: Bool) -> Service? {
        services.first { service in
            let members = requireEntrance || !service.resourcesIdentifyService ? service.entrances : service.members
            return members.contains { $0.matches(host) }
        }
    }

    static func automaticMembers(for host: String) -> [Member] {
        guard let domain = VPNDomainBatch.domain(host), let service = service(for: domain, requireEntrance: true) else { return [] }
        return service.members.filter { !covers(domain, $0.host) }
    }

    static func automaticDependencies(for host: String) -> [String] {
        automaticMembers(for: host).map(\.host)
    }

    static func related(to host: String) -> [String] {
        guard let domain = VPNDomainBatch.domain(host), let service = service(for: domain, requireEntrance: false) else { return [] }
        return service.members.filter { !covers(domain, $0.host) }.map(\.host)
    }

    static func contains(_ candidate: String, inServiceOf seed: String) -> Bool {
        guard let candidate = VPNDomainBatch.domain(candidate), let domain = VPNDomainBatch.domain(seed),
              let service = service(for: domain, requireEntrance: false) else { return false }
        return service.members.contains { $0.matches(candidate) }
    }

    static func covers(_ root: String, _ host: String) -> Bool {
        host == root || host.hasSuffix("." + root)
    }
}
