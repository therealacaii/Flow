import Foundation
import SystemConfiguration

enum PhysicalNetworkInterface {
    /// Select a hardware network service with an active address.
    static func current() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "Flow Physical Network" as CFString, nil, nil),
              let interfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return nil }
        let physical = Set(interfaces.compactMap { interface -> String? in
            let type = SCNetworkInterfaceGetInterfaceType(interface) as String?
            guard type == kSCNetworkInterfaceTypeEthernet as String || type == kSCNetworkInterfaceTypeIEEE80211 as String else { return nil }
            return SCNetworkInterfaceGetBSDName(interface) as String?
        })
        func values(_ key: String) -> [String: Any] {
            SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any] ?? [:]
        }
        let families = ["IPv4", "IPv6"]
        for family in families {
            if let primary = values("State:/Network/Global/" + family)["PrimaryInterface"] as? String,
               physical.contains(primary) { return primary }
        }
        for family in families {
            let order = values("Setup:/Network/Global/" + family)["ServiceOrder"] as? [String] ?? []
            for service in order {
                let info = values("State:/Network/Service/\(service)/\(family)")
                if let name = info["InterfaceName"] as? String, physical.contains(name), info["Router"] != nil {
                    return name
                }
            }
        }
        return nil
    }
}
