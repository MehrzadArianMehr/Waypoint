import Foundation

/// The Mac's own route to the internet, without any VPN.
public struct LocalRoute: Equatable, Sendable {
    /// The network card, such as en0.
    public let interface: String
    /// The modem or router.
    public let gateway: String
    /// A VPN's interface when one currently carries the Mac's traffic.
    public let activeTunnel: String?

    public static func current() async -> LocalRoute? {
        parse(await Command.run("/usr/sbin/netstat", ["-rn", "-f", "inet"]).output)
    }

    /// Reads the routing table. A VPN either replaces the default route or
    /// covers it with two half-internet routes, so both forms count.
    static func parse(_ table: String) -> LocalRoute? {
        var physical: (gateway: String, interface: String)?
        var tunnel: String?
        for line in table.split(whereSeparator: \.isNewline) {
            let fields = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard fields.count >= 4, ["default", "0/1", "128.0/1"].contains(fields[0]) else { continue }
            let interface = fields[3]
            if ["utun", "ppp", "ipsec", "tun", "tap", "wg"].contains(where: interface.hasPrefix) {
                // An I flag marks a route that only sockets bound to the
                // interface use. iCloud and idle tunnels leave those behind.
                if !fields[2].contains("I") { tunnel = tunnel ?? interface }
            } else if fields[0] == "default", physical == nil, fields[1].first?.isNumber == true {
                physical = (fields[1], interface)
            }
        }
        return physical.map { LocalRoute(interface: $0.interface, gateway: $0.gateway, activeTunnel: tunnel) }
    }
}

/// The first two checks: the modem, then Google, both outside any VPN.
public struct ConnectionCheck: Equatable, Sendable {
    public enum Verdict: Equatable, Sendable { case noNetwork, modemUnreachable, noInternet, unstable, good
        /// A VPN is on and blocks everything outside it, as ExpressVPN's
        /// Network Lock does, so nothing can be measured without it.
        case blockedByActiveVPN
    }
    public let route: LocalRoute?
    public let modem: Ping?
    public let google: Ping?

    public static let googleHost = "www.google.com"

    /// Reports each step as it finishes, so the window can tick them off.
    public static func run(progress: @Sendable (ConnectionCheck) async -> Void = { _ in }) async -> ConnectionCheck {
        guard let route = await LocalRoute.current() else { return ConnectionCheck(route: nil, modem: nil, google: nil) }
        await progress(ConnectionCheck(route: route, modem: nil, google: nil))
        let modem = await Pinger.icmp(route.gateway, interface: route.interface)
        await progress(ConnectionCheck(route: route, modem: modem, google: nil))
        // Some networks drop ping but allow the web, so a silent Google is
        // tried again with a normal web connection.
        var google = await Pinger.icmp(googleHost, interface: route.interface)
        if !google.isReachable { google = await Pinger.tcp(googleHost, port: 443, interface: route.interface) }
        let result = ConnectionCheck(route: route, modem: modem, google: google)
        await progress(result)
        return result
    }

    public var verdict: Verdict {
        guard let route else { return .noNetwork }
        // Many modems ignore ping. An answer from Google proves the modem works.
        guard let google, google.isReachable else {
            if route.activeTunnel != nil { return .blockedByActiveVPN }
            return modem?.isReachable == true ? .noInternet : .modemUnreachable
        }
        return google.loss >= 0.3 || (modem?.isReachable == true && modem!.loss >= 0.3) ? .unstable : .good
    }
}
