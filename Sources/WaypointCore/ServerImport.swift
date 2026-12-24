import Foundation

/// Finds servers in whatever text people paste or a subscription returns.
public enum ServerImport {
    public struct Result: Sendable, Equatable {
        public var servers: [Server] = []
        /// Entries that looked like servers but can't be used, with the reason.
        public var skipped: [String] = []

        mutating func add(_ server: Server) {
            if !servers.contains(where: { $0.id == server.id }) { servers.append(server) }
        }

        mutating func read(_ parse: () throws -> Server) {
            do { add(try parse()) } catch {
                let reason = error.localizedDescription
                skipped.append(reason)
            }
        }

        mutating func merge(_ other: Result) {
            other.servers.forEach { add($0) }
            skipped += other.skipped
        }
    }

    static let sizeLimit = 5_000_000

    /// Reads links, Base64 lists, WireGuard and OpenVPN files, and Xray or
    /// sing-box JSON. `name` labels files that don't name their server.
    public static func read(_ text: String, name: String = "", username: String = "", password: String = "") -> Result {
        var result = Result()
        let clean = text.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}")))
        guard !clean.isEmpty, clean.utf8.count <= sizeLimit else { return result }
        if clean.lowercased().hasPrefix("[interface]") {
            result.read { var server = try ShareLink.parse(clean); if !name.isEmpty { server.name = name }; return server }
            return result
        }
        if OpenVPNFile.looksLikeOne(clean) {
            result.read { try OpenVPNFile.parse(clean, name: name.isEmpty ? "OpenVPN" : name, username: username, password: password) }
            return result
        }
        if clean.hasPrefix("{") || clean.hasPrefix("["), let json = try? JSONDecoder().decode(JSON.self, from: Data(clean.utf8)) {
            return self.json(json)
        }
        if !clean.contains("://"), let data = ShareLink.base64(clean), let decoded = String(data: data, encoding: .utf8), decoded.contains("://") || decoded.hasPrefix("{") {
            return read(decoded, name: name)
        }
        for line in clean.split(whereSeparator: \.isNewline) {
            let entry = line.trimmingCharacters(in: .whitespaces)
            guard let scheme = entry.range(of: "://").map({ entry[..<$0.lowerBound].lowercased() }), !scheme.contains(" ") else { continue }
            // Web addresses in a list are notes or subscriptions, not proxies.
            if ["http", "https"].contains(scheme), !entry.contains("@") { continue }
            result.read { try ShareLink.parse(entry) }
        }
        return result
    }

    // MARK: - JSON

    static func json(_ json: JSON) -> Result {
        var result = Result()
        switch json {
        case let .array(items):
            // A list of complete configurations, one per server.
            for item in items { result.merge(self.json(item)) }
        case let .object(fields):
            let title = fields["remarks"]?.stringValue
            for entry in [fields["outbounds"], fields["endpoints"]].compactMap({ $0?.items }).joined() {
                if entry["protocol"] != nil { if let read = xray(entry, title: title) { result.merge(read) } }
                else if entry["type"] != nil { if let read = singBox(entry) { result.merge(read) } }
            }
            if fields["protocol"] != nil, let read = xray(json, title: title) { result.merge(read) }
        default: break
        }
        return result
    }

    /// Nil for entries that aren't servers, such as "direct".
    static func xray(_ outbound: JSON, title: String?) -> Result? {
        guard let kind = outbound["protocol"]?.stringValue, ["vless", "vmess", "trojan", "shadowsocks", "socks", "http"].contains(kind) else { return nil }
        // Xray nests the server as vnext or servers, and newer files don't nest.
        let settings = outbound["settings"] ?? [:]
        let node = (settings["vnext"] ?? settings["servers"])?.items.first ?? settings
        let user = node["users"]?.items.first ?? node
        guard let host = node["address"]?.stringValue, let port = node["port"]?.intValue else { return nil }
        var result = Result()
        let name = title ?? outbound["tag"]?.stringValue ?? ""
        let secret = user["id"]?.stringValue ?? node["password"]?.stringValue ?? user["pass"]?.stringValue ?? ""
        let stream = outbound["streamSettings"] ?? [:]
        var query: [String: String] = [:]
        query["flow"] = user["flow"]?.stringValue
        query["encryption"] = kind == "vmess" ? user["security"]?.stringValue : user["encryption"]?.stringValue
        query["security"] = stream["security"]?.stringValue ?? "none"
        let network = stream["network"]?.stringValue ?? "tcp"
        query["type"] = network
        let tls = stream["realitySettings"] ?? stream["tlsSettings"] ?? [:]
        query["sni"] = tls["serverName"]?.stringValue
        query["fp"] = tls["fingerprint"]?.stringValue
        query["alpn"] = tls["alpn"]?.items.compactMap(\.stringValue).joined(separator: ",")
        query["pbk"] = tls["publicKey"]?.stringValue ?? tls["password"]?.stringValue
        query["sid"] = tls["shortId"]?.stringValue
        if tls["allowInsecure"] == true { query["insecure"] = "1" }
        let options = stream[network + "Settings"] ?? stream["httpSettings"] ?? stream["rawSettings"] ?? [:]
        query["path"] = options["path"]?.stringValue ?? options["header"]?["request"]?["path"]?.items.first?.stringValue
        query["host"] = options["host"]?.stringValue ?? options["headers"]?["Host"]?.stringValue
            ?? options["host"]?.items.compactMap(\.stringValue).joined(separator: ",")
            ?? options["header"]?["request"]?["headers"]?["Host"]?.items.first?.stringValue
        query["servicename"] = options["serviceName"]?.stringValue
        query["headertype"] = options["header"]?["type"]?.stringValue
        result.read {
            switch kind {
            case "shadowsocks":
                return try build("ss", "\(node["method"]?.stringValue ?? ""):\(secret)", host, port, query.filter { ["type", "security"].contains($0.key) }, name)
            case "socks", "http":
                let login = user["user"]?.stringValue.map { "\($0):\(secret)" } ?? ""
                return try build(kind, login, host, port, [:], name)
            default:
                return try build(kind, secret, host, port, query, name)
            }
        }
        return result
    }

    /// Writes the parts as a link and reads it, so every format goes through
    /// the same checks.
    static func build(_ scheme: String, _ user: String, _ host: String, _ port: Int, _ query: [String: String], _ name: String) throws -> Server {
        func escape(_ text: String) -> String { text.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "" }
        let items = query.filter { !$0.value.isEmpty }.sorted { $0.key < $1.key }.map { "\($0.key)=\(escape($0.value))" }.joined(separator: "&")
        let address = host.contains(":") ? "[\(host)]" : host
        return try ShareLink.parse("\(scheme)://\(user.isEmpty ? "" : escape(user) + "@")\(address):\(port)?\(items)#\(escape(name))")
    }

    /// Fields a sing-box entry may keep. Everything else is dropped: a config
    /// from the internet must not name files on this Mac, bind interfaces or
    /// route through other entries.
    private static let allowed: Set = [
        "type", "server", "server_port", "server_ports", "uuid", "password", "username", "method", "flow", "security", "alter_id", "version",
        "packet_encoding", "transport", "tls", "obfs", "up_mbps", "down_mbps", "congestion_control", "udp_relay_mode", "plugin", "plugin_opts",
        "multiplex", "address", "private_key", "peers", "mtu", "path", "headers",
    ]
    private static let allowedTLS: Set = ["enabled", "server_name", "insecure", "alpn", "utls", "reality", "disable_sni", "min_version", "max_version", "certificate_public_key_sha256"]

    static func singBox(_ entry: JSON) -> Result? {
        let kinds = ["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "socks", "http", "wireguard"]
        guard let type = entry["type"]?.stringValue, kinds.contains(type) else { return nil }
        var fields = entry.fields.filter { allowed.contains($0.key) }
        if let tls = fields["tls"] { fields["tls"] = .object(tls.fields.filter { allowedTLS.contains($0.key) }) }
        let peer = fields["peers"]?.items.first
        guard let host = (fields["server"] ?? peer?["address"])?.stringValue, ShareLink.isUsableHost(host),
              let port = (fields["server_port"] ?? peer?["port"])?.intValue ?? fields["server_ports"]?.items.first?.stringValue.flatMap({ Int($0.prefix { $0.isNumber }) }),
              (1...65535).contains(port) else { return nil }
        var result = Result()
        if let plugin = fields["plugin"]?.stringValue, !["", "obfs-local", "v2ray-plugin"].contains(plugin) {
            result.skipped.append(LinkError.unsupported("The \(plugin) plugin").localizedDescription)
            return result
        }
        result.add(Server(name: entry["tag"]?.stringValue ?? "", type: type, host: host, port: port, settings: .object(fields)))
        return result
    }
}

extension JSON {
    var items: [JSON] { if case let .array(items) = self { items } else { [] } }
    var intValue: Int? {
        switch self {
        case let .number(value): Int(exactly: value)
        case let .string(value): Int(value)
        default: nil
        }
    }
}

/// A list of servers behind a web address that the provider keeps current.
public struct Subscription: Codable, Identifiable, Equatable, Sendable {
    public var id: String { url }
    public let url: String
    public var name: String
    public var lastUpdate: Date?
    /// Bytes used and allowed, and the end date, when the provider tells.
    public var used: Int64?
    public var total: Int64?
    public var expires: Date?

    public init(url: String, name: String = "") {
        self.url = url
        self.name = name.isEmpty ? URL(string: url)?.host() ?? "Subscription" : name
    }

    public static func isAddress(_ text: String) -> Bool {
        let clean = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.contains(where: \.isWhitespace), let parts = URLComponents(string: clean) else { return false }
        return ["http", "https"].contains(parts.scheme?.lowercased()) && parts.user == nil && !(parts.host ?? "").isEmpty
            && (parts.path.count > 1 || parts.query != nil)
    }

    public enum Failure: LocalizedError {
        case unreachable(String), empty
        public var errorDescription: String? {
            switch self {
            case let .unreachable(why): "The subscription couldn't be loaded: \(why)"
            case .empty: "The subscription has no servers Waypoint can use."
            }
        }
    }

    /// Loads the list, through the running VPN's local port when there is one,
    /// because providers are often filtered themselves.
    public func load(throughPort port: Int? = nil) async throws -> (Subscription, ServerImport.Result) {
        guard let address = URL(string: url) else { throw Failure.empty }
        var failure: any Error = Failure.empty
        for proxy in port == nil ? [nil] : [port, nil] {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.timeoutIntervalForResource = 40
            if let proxy {
                configuration.connectionProxyDictionary = [
                    "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": proxy, "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": proxy,
                ]
            }
            var request = URLRequest(url: address, timeoutInterval: 20)
            // Panels choose the format by app name. This one gets plain links.
            request.setValue("v2rayN/7.0 Waypoint", forHTTPHeaderField: "User-Agent")
            do {
                let (data, response) = try await URLSession(configuration: configuration).data(for: request)
                guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                    throw Failure.unreachable("the provider answered \((response as? HTTPURLResponse)?.statusCode ?? 0)")
                }
                var result = ServerImport.read(String(decoding: data.prefix(ServerImport.sizeLimit), as: UTF8.self))
                guard !result.servers.isEmpty else { throw Failure.empty }
                var updated = self
                updated.lastUpdate = .now
                updated.read(http)
                result.servers = result.servers.map { var server = $0; server.source = updated.name; return server }
                return (updated, result)
            } catch let error as Failure { failure = error } catch { failure = Failure.unreachable(error.localizedDescription) }
        }
        throw failure
    }

    mutating func read(_ response: HTTPURLResponse) {
        if let title = response.value(forHTTPHeaderField: "profile-title"), name == URL(string: url)?.host() {
            let plain = title.hasPrefix("base64:") ? ShareLink.base64(String(title.dropFirst(7))).flatMap { String(data: $0, encoding: .utf8) } : title
            if let plain, !plain.isEmpty { name = String(plain.prefix(60)) }
        }
        guard let info = response.value(forHTTPHeaderField: "subscription-userinfo") else { return }
        var values: [String: Int64] = [:]
        for part in info.split(separator: ";") {
            let pair = part.split(separator: "=").map { $0.trimmingCharacters(in: .whitespaces) }
            if pair.count == 2 { values[pair[0].lowercased()] = Double(pair[1]).flatMap { Int64(exactly: $0.rounded()) } }
        }
        if let up = values["upload"], let down = values["download"] { used = up + down }
        total = values["total"].flatMap { $0 > 0 ? $0 : nil }
        expires = values["expire"].flatMap { $0 > 0 ? Date(timeIntervalSince1970: Double($0)) : nil }
    }
}
