import Foundation
import Security

@objc(FlowVPNServiceProtocol)
public protocol FlowVPNServiceProtocol {
    func runTunnel(controlPath: String, configurationHash: String, hostHash: String, coreHash: String,
                   reply: @escaping @Sendable (Int32) -> Void)
}

public enum FlowVPNIPC {
    public static let appID = "io.github.therealacaii.Flow"
    public static let serviceID = "io.github.therealacaii.Flow.VPNService"
    public static let plistName = serviceID + ".plist"
    public static let socketPrefix = "/private/tmp/flow-vpn-"
    public static let socketSuffix = "/control"
    public static let strictGuardSocket = "/private/var/run/io.github.therealacaii.Flow.guard"
    public static let strictGuardRelease = "releaseGuard"

    public static func validControlPath(_ path: String) -> Bool {
        guard path.utf8.count == socketPrefix.utf8.count + 36 + socketSuffix.utf8.count,
              path.hasPrefix(socketPrefix), path.hasSuffix(socketSuffix) else { return false }
        let id = String(path.dropFirst(socketPrefix.count).dropLast(socketSuffix.count))
        return UUID(uuidString: id)?.uuidString == id
    }

    public static func validDigest(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    public static func signingRequirement(identifier: String, team: String) -> String? {
        guard team.utf8.count == 10,
              team.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
              [appID, serviceID].contains(identifier) else { return nil }
        return "identifier \"\(identifier)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\"" +
               " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    }

    public static func signingTeam(identifier: String) -> String? {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        var requirement: SecRequirement?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String,
              let expression = signingRequirement(identifier: identifier, team: team),
              SecRequirementCreateWithString(expression as CFString, [], &requirement) == errSecSuccess,
              let requirement, SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return nil }
        return team
    }

    public static let cleanEnvironment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]

    // Stage files in a private, root-owned directory before testing or executing them.
    // A request from the persistent service also supplies its verified signing team.
    public static let stageAndRun = #"""
    set -eu
    umask 077
    dir=$(/usr/bin/mktemp -d /private/tmp/flow-vpn-root.XXXXXXXX)
    clean_stage() {
        # A strict session's independent guard reuses the staged core after a
        # host crash and removes it when the session is explicitly released.
        if [ ! -e "$dir/.guard-owner" ]; then
            /bin/rm -f "$dir/host" "$dir/core" "$dir/flow-fakeip.db"
            [ ! -d "$dir" ] || /bin/rmdir "$dir"
        fi
    }
    trap clean_stage EXIT
    trap 'exit 24' HUP INT TERM
    [ -f "$1" ] && [ -f "$2" ] || exit 25
    /bin/cp "$1" "$dir/host" && /bin/cp "$2" "$dir/core" || exit 25
    host_hash=$(/usr/bin/shasum -a 256 "$dir/host")
    core_hash=$(/usr/bin/shasum -a 256 "$dir/core")
    [ "${host_hash%% *}" = "$3" ] && [ "${core_hash%% *}" = "$4" ] || exit 25
    if [ "$#" -eq 8 ]; then
        signing="anchor apple generic and certificate leaf[subject.OU] = \"$8\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        /usr/bin/codesign --verify --strict -R="identifier \"io.github.therealacaii.Flow.VPNHost\" and $signing" "$dir/host" || exit 25
        /usr/bin/codesign --verify --strict -R="identifier \"io.github.therealacaii.Flow.VPNCore\" and $signing" "$dir/core" || exit 25
    fi
    cd "$dir"
    run_host() {
        HOME="$dir" TMPDIR="$dir" FLOW_VPN_ROOT_STAGING="$dir" "$dir/host" "$dir/core" tunnel "$5" "$6" "$7"
    }
    if [ "$#" -eq 7 ]; then
        # Release the interactive authorization process. Only this worker owns
        # the staged binaries after handoff, including during relay restarts.
        (
            # Keep the cleanup waiter alive if Authorization Services stops
            # its process group. The host installs its own stop handlers.
            trap '' HUP INT TERM
            trap clean_stage EXIT
            export FLOW_VPN_TEMPORARY=1
            run_host "$@"
        ) </dev/null >/dev/null 2>&1 &
        trap - EXIT
    else
        run_host "$@"
    fi
    """#
}
