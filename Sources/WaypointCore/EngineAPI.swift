import Foundation

/// Talks to a running engine over its local control port.
public struct EngineAPI: Sendable {
    public let port: Int
    let secret: String

    public init(port: Int, secret: String) {
        self.port = port
        self.secret = secret
    }

    /// Control requests must not travel through the proxy they control.
    private static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]
        configuration.httpMaximumConnectionsPerHost = 40
        return URLSession(configuration: configuration)
    }()

    private func request(_ method: String = "GET", _ path: [String], query: [String: String] = [:], body: JSON? = nil, timeout: Double = 5) async -> Data? {
        var parts = URLComponents()
        parts.scheme = "http"
        parts.host = "127.0.0.1"
        parts.port = port
        parts.path = "/" + path.joined(separator: "/")
        if !query.isEmpty { parts.queryItems = query.map { URLQueryItem(name: $0.key, value: $0.value) } }
        guard let url = parts.url else { return nil }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = method
        request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        request.httpBody = try? body?.encoded(pretty: false)
        guard let (data, response) = try? await Self.session.data(for: request),
              let status = (response as? HTTPURLResponse)?.statusCode, (200..<300).contains(status) else { return nil }
        return data
    }

    private func decode<T: Decodable>(_ type: T.Type, _ path: [String], query: [String: String] = [:], timeout: Double = 5) async -> T? {
        await request("GET", path, query: query, timeout: timeout).flatMap { try? JSONDecoder().decode(type, from: $0) }
    }

    public func isUp() async -> Bool { await request("GET", ["version"], timeout: 1) != nil }

    /// Milliseconds for a small web request through one server, or nil.
    public func delay(of tag: String, timeout: Double = 6) async -> Double? {
        struct Delay: Decodable { let delay: Double }
        return await decode(Delay.self, ["proxies", tag, "delay"], query: ["url": Config.testURL, "timeout": "\(Int(timeout * 1000))"], timeout: timeout + 2)?.delay
    }

    /// Measures the whole automatic group again, so it leaves a dead server now
    /// instead of at its next check.
    public func refreshBest() async {
        _ = await request("GET", ["group", Config.bestGroup, "delay"], query: ["url": Config.testURL, "timeout": "5000"], timeout: 15)
    }

    /// Whether a web request gets all the way through the chosen route. Some
    /// protocols need a few seconds after the engine starts, so this keeps
    /// trying for a while.
    public func opensTheWeb(within seconds: Double = 20) async -> Bool {
        let end = ContinuousClock.now + .seconds(seconds)
        repeat {
            if await delay(of: Config.vpnGroup) != nil { return true }
            try? await Task.sleep(for: .milliseconds(500))
        } while ContinuousClock.now < end && !Task.isCancelled
        return false
    }

    public func select(_ tag: String) async -> Bool {
        await request("PUT", ["proxies", Config.vpnGroup], body: ["name": .string(tag)]) != nil
    }

    /// The tag in use, following the automatic group to the server it picked.
    public func current() async -> String? {
        struct Group: Decodable { let now: String? }
        guard let now = await decode(Group.self, ["proxies", Config.vpnGroup])?.now else { return nil }
        guard now == Config.bestGroup else { return now }
        return await decode(Group.self, ["proxies", Config.bestGroup])?.now ?? now
    }

    // MARK: - Traffic

    public struct Traffic: Decodable, Sendable {
        public struct Connection: Decodable, Sendable, Identifiable {
            struct Metadata: Decodable { let host: String?; let destinationIP: String?; let destinationPort: String?; let processPath: String? }
            enum CodingKeys: String, CodingKey { case id, metadata, chains, upload, download }

            public let id: String
            public let site: String
            /// The app that opened it, when macOS tells.
            public let app: String?
            /// True when it bypasses the VPN.
            public let isDirect: Bool
            public let bytes: Int64

            public init(from decoder: Decoder) throws {
                let c = try decoder.container(keyedBy: CodingKeys.self)
                let metadata = try c.decode(Metadata.self, forKey: .metadata)
                id = try c.decode(String.self, forKey: .id)
                site = [metadata.host, metadata.destinationIP].compactMap(\.self).first { !$0.isEmpty } ?? "unknown"
                app = metadata.processPath.flatMap { path in
                    guard !path.isEmpty else { return nil }
                    // /Applications/Telegram.app/Contents/MacOS/Telegram is Telegram.
                    let parts = path.split(separator: "/").map(String.init)
                    return parts.first { $0.hasSuffix(".app") }.map { String($0.dropLast(4)) } ?? parts.last
                }
                isDirect = try c.decodeIfPresent([String].self, forKey: .chains)?.contains("direct") ?? false
                bytes = try c.decode(Int64.self, forKey: .upload) + c.decode(Int64.self, forKey: .download)
            }
        }

        public let uploadTotal: Int64
        public let downloadTotal: Int64
        public let connections: [Connection]

        enum CodingKeys: String, CodingKey { case uploadTotal, downloadTotal, connections }
        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            uploadTotal = try c.decode(Int64.self, forKey: .uploadTotal)
            downloadTotal = try c.decode(Int64.self, forKey: .downloadTotal)
            connections = try c.decodeIfPresent([Connection].self, forKey: .connections) ?? []
        }
    }

    public func traffic() async -> Traffic? { await decode(Traffic.self, ["connections"]) }

    /// Closes open connections, so a changed rule applies to them at once.
    public func closeConnections() async { _ = await request("DELETE", ["connections"]) }
}
