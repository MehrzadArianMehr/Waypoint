import Foundation
import Network

public enum Transport: String, Sendable, CaseIterable {
    case direct, http, https, socks5, vless, vmess, trojan, shadowsocks, hysteria2, tuic, wireguard
    public var usable: Bool { [.direct, .http, .https, .socks5].contains(self) }
}

public struct Route: Equatable, Sendable, Identifiable {
    public let id: UUID
    public let name: String
    public let transport: Transport
    public let host: String
    public let port: UInt16?
    let username: String?
    let password: String?

    public static let direct = Route(id: UUID(), name: "Direct", transport: .direct, host: "", port: nil,
                                    username: nil, password: nil)

    public var endpoint: String {
        guard let port else { return host }
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }
}

public enum RouteError: LocalizedError {
    case invalidProfile, oversizedSubscription, invalidDestination, unsupportedProbe, proxyNotUsed, badResponse(Int)

    public var errorDescription: String? {
        switch self {
        case .invalidProfile: "Enter a supported profile with a valid server and port."
        case .oversizedSubscription: "Paste at most 200 profiles and no more than 1 MB of subscription text."
        case .invalidDestination: "Enter an HTTP or HTTPS URL without embedded credentials."
        case .unsupportedProbe: "This profile needs a tunnel core. It can't be tested in this build."
        case .proxyNotUsed: "macOS did not report using the requested proxy for this destination."
        case let .badResponse(status): "The probe returned HTTP \(status)."
        }
    }
}

public enum ProfileImport {
    public struct Batch: Sendable {
        public let routes: [Route]
        /// Original line numbers, without echoing credentials back to the UI.
        public let rejectedLines: [Int]
    }

    /// Parses an already obtained subscription body. Imports never fetch URLs.
    public static func readBatch(_ input: String) throws -> Batch {
        guard input.utf8.count <= 1_000_000 else { throw RouteError.oversizedSubscription }
        let clean = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.hasPrefix("[Interface]") {
            return Batch(routes: [try read(clean)], rejectedLines: [])
        }
        let text: String
        if !clean.contains("://"),
           let bytes = decode64(clean.filter { !$0.isWhitespace }),
           let decoded = String(data: bytes, encoding: .utf8), decoded.contains("://") {
            text = decoded
        } else {
            text = clean
        }
        let entries = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
            .enumerated().compactMap { index, raw -> (Int, String)? in
                let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                return line.isEmpty || line.hasPrefix("#") ? nil : (index + 1, line)
            }
        guard entries.count <= 200 else { throw RouteError.oversizedSubscription }
        var routes: [Route] = []
        var rejected: [Int] = []
        var seen = Set<String>()
        for (index, line) in entries where seen.insert(line).inserted {
            do { routes.append(try read(line)) }
            catch { rejected.append(index) }
        }
        guard !routes.isEmpty else { throw RouteError.invalidProfile }
        return Batch(routes: routes, rejectedLines: rejected)
    }

    public static func read(_ input: String) throws -> Route {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("[Interface]") { return try wireGuard(text) }
        if text.lowercased().hasPrefix("vmess://"),
           let route = try? vmess(String(text.dropFirst("vmess://".count))) { return route }
        // SIP002 Shadowsocks links may encode the entire authority or only
        // their userinfo. Neither form is shown or stored in the profile list.
        if text.lowercased().hasPrefix("ss://") {
            let value = String(text.dropFirst(5))
            let body = value.split(separator: "#", maxSplits: 1).first.map(String.init) ?? ""
            if !body.contains("@"), let decoded = decode64(body), let authority = String(data: decoded, encoding: .utf8),
               let endpoint = authority.split(separator: "@").last,
               let route = try? fromComponents(URLComponents(string: "ss://\(endpoint)"), transport: .shadowsocks) {
                return route
            }
        }
        let components = URLComponents(string: text)
        let scheme = components?.scheme?.lowercased() ?? ""
        let aliases: [String: Transport] = ["ss": .shadowsocks, "socks": .socks5, "hy2": .hysteria2]
        guard let transport = aliases[scheme] ?? Transport(rawValue: scheme), transport != .direct else {
            throw RouteError.invalidProfile
        }
        return try fromComponents(components, transport: transport)
    }

    private static func fromComponents(_ components: URLComponents?, transport: Transport) throws -> Route {
        guard let components, let host = components.host, !host.isEmpty else { throw RouteError.invalidProfile }
        let defaultPort = transport == .http ? 80 : transport == .https ? 443 : transport == .socks5 ? 1080 : 0
        guard let port = UInt16(exactly: components.port ?? defaultPort), port > 0 else { throw RouteError.invalidProfile }
        return route(transport, host: host, port: port, label: components.fragment,
                     username: transport.usable ? components.user : nil, password: transport.usable ? components.password : nil)
    }

    private static func wireGuard(_ text: String) throws -> Route {
        var peer = false
        for line in text.split(whereSeparator: \.isNewline) {
            let clean = line.trimmingCharacters(in: .whitespaces)
            if clean.hasPrefix("[") { peer = clean.lowercased() == "[peer]" }
            let pair = clean.split(separator: "=", maxSplits: 1)
            if peer, pair.count == 2, pair[0].trimmingCharacters(in: .whitespaces).lowercased() == "endpoint" {
                return try fromComponents(URLComponents(string: "wireguard://" + pair[1].trimmingCharacters(in: .whitespaces)),
                                          transport: .wireguard)
            }
        }
        throw RouteError.invalidProfile
    }

    private struct VMess: Decodable {
        let add: String
        let ps: String?
        let port: UInt16
        enum CodingKeys: String, CodingKey { case add, ps, port }
        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            add = try fields.decode(String.self, forKey: .add)
            ps = try fields.decodeIfPresent(String.self, forKey: .ps)
            if let number = try? fields.decode(UInt16.self, forKey: .port) { port = number }
            else if let number = UInt16(try fields.decode(String.self, forKey: .port)) { port = number }
            else { throw RouteError.invalidProfile }
        }
    }

    private static func vmess(_ data: String) throws -> Route {
        guard let bytes = decode64(data) else { throw RouteError.invalidProfile }
        let profile = try JSONDecoder().decode(VMess.self, from: bytes)
        guard !profile.add.isEmpty, profile.port > 0 else { throw RouteError.invalidProfile }
        return route(.vmess, host: profile.add, port: profile.port, label: profile.ps)
    }

    private static func decode64(_ value: String) -> Data? {
        var normalized = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        normalized += String(repeating: "=", count: (4 - normalized.count % 4) % 4)
        return Data(base64Encoded: normalized)
    }

    private static func route(_ transport: Transport, host: String, port: UInt16, label: String?,
                              username: String? = nil, password: String? = nil) -> Route {
        let cleaned = label?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let name = String((cleaned.isEmpty ? host : cleaned).prefix(80))
        return Route(id: UUID(), name: name, transport: transport, host: host, port: port,
                     username: username, password: password)
    }
}

public struct Health: Equatable, Sendable {
    public let latency: Double?
    public let message: String

    public init(latency: Double?, message: String) {
        self.latency = latency
        self.message = message
    }
}

public struct Decision: Sendable {
    public let route: Route?
    public let reason: String
}

public enum Policy {
    public static func host(_ input: String) -> String? {
        let clean = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let string = clean.contains("://") ? clean : "https://\(clean)"
        guard let url = URLComponents(string: string), url.user == nil, url.password == nil,
              let host = url.host?.lowercased(), !host.isEmpty else { return nil }
        return host.hasSuffix(".") ? String(host.dropLast()) : host
    }

    public static func choose(host: String, routes: [Route], health: [UUID: Health], overrides: [String: UUID],
                              previous: UUID? = nil) -> Decision {
        let matches = overrides.keys.filter { host == $0 || host.hasSuffix("." + $0) }
        if let rule = matches.max(by: { $0.count < $1.count }),
           let route = routes.first(where: { $0.id == overrides[rule] }) {
            return Decision(route: route, reason: "Your rule for \(rule)")
        }
        if host == "ir" || host.hasSuffix(".ir") || host == "localhost" || host.hasSuffix(".local") {
            return Decision(route: .direct, reason: "Local or .ir domain")
        }
        let eligible = routes.filter { $0.transport.usable && $0.transport != .direct && health[$0.id]?.latency != nil }
        if let best = eligible.min(by: { health[$0.id]!.latency! < health[$1.id]!.latency! }),
           let latency = health[best.id]?.latency {
            if let previous, let current = eligible.first(where: { $0.id == previous }),
               let existing = health[current.id]?.latency, existing - latency < 80 {
                return Decision(route: current, reason: "Current proxy is within 80 ms of the fastest")
            }
            return Decision(route: best, reason: "Fastest healthy proxy from the last probe")
        }
        return Decision(route: nil, reason: "No healthy proxy has been measured; there's no automatic direct fallback")
    }
}
