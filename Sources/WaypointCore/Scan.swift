import Foundation

/// What a scan learned about one server.
public struct ScanResult: Codable, Equatable, Sendable {
    public let serverID: String
    public let date: Date
    /// The road to the server itself.
    public let ping: Ping
    /// Milliseconds for a web request through the server. Nil when it wasn't
    /// tried or didn't get through.
    public let throughServer: Double?
    /// Whether the web request was tried at all.
    public let wasTried: Bool

    public init(serverID: String, date: Date, ping: Ping, throughServer: Double?, wasTried: Bool) {
        self.serverID = serverID
        self.date = date
        self.ping = ping
        self.throughServer = throughServer
        self.wasTried = wasTried
    }

    /// A request that got through beats any ping. When it was tried and
    /// failed, the server is unusable however quickly its port answers.
    public var works: Bool { wasTried ? throughServer != nil : ping.isReachable }

    /// Lower is better. Every 1% of lost packets costs as much as 15 ms, since
    /// a lossy server feels worse than a distant one.
    public var score: Double {
        guard works, let time = throughServer ?? ping.median else { return .infinity }
        // The port can stay silent to pings while the server works fine, so
        // loss only counts when some probes were answered.
        let loss = ping.isReachable ? ping.loss * 1500 : 0
        return time + loss + ping.jitter
    }

    public enum Quality: String, Sendable { case excellent, good, fair, poor, dead }
    public var quality: Quality {
        switch score {
        case ..<250: .excellent
        case ..<500: .good
        case ..<1000: .fair
        case .infinity: .dead
        default: .poor
        }
    }
}

public enum ScanMode: String, Codable, Sendable, CaseIterable {
    /// Checks only the best servers of the last scan again.
    case quick
    /// Checks every server.
    case advanced
}

public enum Scanner {
    public static let quickCount = 10

    /// Best first. Servers without a result come last, in their own order.
    public static func ranked(_ servers: [Server], by results: [String: ScanResult]) -> [Server] {
        servers.enumerated().sorted { a, b in
            let left = results[a.element.id]?.score ?? .infinity, right = results[b.element.id]?.score ?? .infinity
            if left != right { return left < right }
            let leftKnown = results[a.element.id] != nil, rightKnown = results[b.element.id] != nil
            // Untested servers are more promising than dead ones.
            if leftKnown != rightKnown { return !leftKnown }
            return a.offset < b.offset
        }.map(\.element)
    }

    /// The servers a scan covers. Quick needs an earlier result to choose
    /// from, and covers everything when there is none.
    public static func targets(_ mode: ScanMode, servers: [Server], results: [String: ScanResult]) -> [Server] {
        guard mode == .quick else { return servers }
        let working = ranked(servers, by: results).filter { results[$0.id]?.works == true }
        return working.isEmpty ? servers : Array(working.prefix(quickCount))
    }

    /// Pings `servers`, a few at a time, and then asks `tryRequest` for a real
    /// web request through each one. `tryRequest` is nil when no engine runs.
    public static func run(_ servers: [Server], interface: String?, atOnce: Int = 16,
                           tryRequest: (@Sendable (Server) async -> Double?)?,
                           onResult: @escaping @Sendable (ScanResult) async -> Void) async {
        await withTaskGroup(of: Void.self) { group in
            var waiting = servers.makeIterator()
            func startNext() -> Bool {
                guard !Task.isCancelled, let server = waiting.next() else { return false }
                group.addTask {
                    let result = await measure(server, interface: interface, tryRequest: tryRequest)
                    if !Task.isCancelled { await onResult(result) }
                }
                return true
            }
            for _ in 0..<atOnce where !startNext() { break }
            while await group.next() != nil { _ = startNext() }
        }
    }

    static func measure(_ server: Server, interface: String?, tryRequest: (@Sendable (Server) async -> Double?)?) async -> ScanResult {
        // A UDP server has no TCP port to knock on, so ping the machine.
        let ping = server.usesUDP ? await Pinger.icmp(server.host, interface: interface)
            : await Pinger.tcp(server.host, port: server.port, interface: interface)
        // A closed TCP port is final. A silent UDP server may still work.
        guard let tryRequest, ping.isReachable || server.usesUDP else {
            return ScanResult(serverID: server.id, date: .now, ping: ping, throughServer: nil, wasTried: false)
        }
        // On a lossy network one request can vanish on its way through a good
        // server, so only a second failure counts.
        var time = await tryRequest(server)
        if time == nil, !Task.isCancelled { time = await tryRequest(server) }
        return ScanResult(serverID: server.id, date: .now, ping: ping, throughServer: time, wasTried: true)
    }
}
