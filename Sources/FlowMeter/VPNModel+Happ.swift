import Foundation

extension VPNModel {
    func startThroughHapp(_ node: VPNNode) {
        let profileID = selectedProfileID
        let requestedPort = port
        let requestedRoutes = routes
        runProxyLaunch { [weak self, ownsHappPort, probe, happPorts] _ in
            let owned = await ownsHappPort(node)
            guard let self else { return }
            @MainActor func stillRequested() -> Bool {
                !Task.isCancelled && selectedProfileID == profileID && selectedNode == node && selectedUsesLocalProxy &&
                    port == requestedPort && routes == requestedRoutes
            }
            guard stillRequested() else { return }
            var relay = node
            if !owned {
                if activeNode == node { stopRunningProxy() }
                do {
                    // A restart of Happ can move its SOCKS listener. Only accept
                    // a replacement from the signed app that passes the live probe.
                    relay = try await HappRelay.verifiedNode(excluding: requestedPort, probe: probe) {
                        try await happPorts().filter { $0 != node.port }
                    }
                    guard stillRequested() else { return }
                    guard await ownsHappPort(relay) else { throw VPNIssue("Порт Happ изменился во время проверки.") }
                } catch {
                    guard stillRequested() else { return }
                    let reason = (error as? VPNIssue)?.message ?? tr("Проверьте подключение в Happ и нажмите «Подключить» ещё раз.")
                    problem = tr("Подключение Happ недоступно. ") + reason
                    return
                }
                guard stillRequested(), await replaceHappPort(node, with: relay),
                       !Task.isCancelled, selectedProfileID == profileID, selectedNode == relay, selectedUsesLocalProxy,
                      port == requestedPort, routes == requestedRoutes else { return }
            }
            guard relay.port != requestedPort else {
                problem = tr("Выберите для Flow локальный порт, отличный от порта Happ.")
                return
            }
            guard !savingVault, !busy, pending == nil else { return }
            startProxy(relay)
            happWatch = Task { [weak self, relay] in
                while !Task.isCancelled {
                    do { try await Task.sleep(for: .seconds(3)) } catch { return }
                    guard let self, engine.state == .starting || engine.state == .connected else { return }
                    let owned = await ownsHappPort(relay)
                    guard !Task.isCancelled else { return }
                    if !owned {
                        // A manual reconnect may already be validating the new
                        // listener. Stop this stale data path without cancelling it.
                        stopRunningProxy()
                        problem = tr("Локальный прокси остановлен. Happ больше не обслуживает этот порт.")
                        return
                    }
                }
            }
        }
    }
}
