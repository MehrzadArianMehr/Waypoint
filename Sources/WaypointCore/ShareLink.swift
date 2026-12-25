import Foundation

public enum LinkError: LocalizedError, Equatable {
    case notALink, malformed, unsupported(String)

    public var errorDescription: String? {
        switch self {
        case .notALink: "This isn't a server link Waypoint knows."
        case .malformed: "This link is incomplete or damaged."
        case let .unsupported(what): "\(what) isn't supported by the engine."
        }
    }
}

/// Turns share links and WireGuard files into sing-box settings.
public enum ShareLink {
    public static let schemes = ["vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "anytls",
                                 "wireguard", "wg", "socks", "socks5", "http", "https"]

    public static func parse(_ input: String) throws -> Server {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.lowercased().hasPrefix("[interface]") { return try wireGuardFile(text) }
        guard let range = text.range(of: "://") else { throw LinkError.notALink }
        let scheme = text[..<range.lowerBound].lowercased()
        guard schemes.contains(scheme) else { throw LinkError.notALink }
        let body = String(text[range.upperBound...])
        if scheme == "vmess", let server = try vmessJSON(body) { return server }
        if scheme == "ss" { return try shadowsocks(body) }
        if ["vless", "vmess"].contains(scheme), let server = try shadowrocket(scheme, body) { return server }

        let link = try Link(body)
        switch scheme {
        case "vless": return try vless(link)
        case "vmess": return try vmessURL(link)
        case "trojan": return try trojan(link)
        case "hysteria2", "hy2": return try hysteria2(link)
        case "tuic": return try tuic(link)
        case "anytls": return try anyTLS(link)
        case "wireguard", "wg": return try wireGuardURL(link)
        default: return try plainProxy(link, scheme: scheme)
        }
    }

    // MARK: - The parts of a link

    /// `user@host:port/path?query#name`, split by hand because links in the
    /// wild carry unescaped spaces, emoji and brackets that URL parsers reject.
    struct Link {
        var user = ""
        var host = ""
        var port: String?
        var name = ""
        var query: [String: String] = [:]

        init(_ body: String) throws {
            var rest = Substring(body)
            if let hash = rest.firstIndex(of: "#") {
                name = decoded(rest[rest.index(after: hash)...])
                rest = rest[..<hash]
            }
            if let mark = rest.firstIndex(of: "?") {
                for pair in rest[rest.index(after: mark)...].split(separator: "&") {
                    let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                    let value = parts.count == 2 ? decoded(parts[1]) : ""
                    if !value.isEmpty { query[parts[0].lowercased()] = value }
                }
                rest = rest[..<mark]
            }
            if let at = rest.lastIndex(of: "@") {
                user = decoded(rest[..<at])
                rest = rest[rest.index(after: at)...]
            }
            if let slash = rest.firstIndex(of: "/") { rest = rest[..<slash] }
            if rest.hasPrefix("[") {
                guard let close = rest.firstIndex(of: "]") else { throw LinkError.malformed }
                host = String(rest[rest.index(after: rest.startIndex)..<close])
                rest = rest[rest.index(after: close)...]
                if rest.hasPrefix(":") { port = String(rest.dropFirst()) }
            } else if let colon = rest.lastIndex(of: ":") {
                host = String(rest[..<colon])
                port = String(rest[rest.index(after: colon)...])
            } else {
                host = String(rest)
            }
            guard isUsableHost(host) else { throw LinkError.malformed }
        }

        func portNumber(default fallback: Int? = nil) throws -> Int {
            guard let port else {
                if let fallback { return fallback }
                throw LinkError.malformed
            }
            guard let number = Int(port), (1...65535).contains(number) else { throw LinkError.malformed }
            return number
        }

        func first(_ keys: String...) -> String? { keys.lazy.compactMap { query[$0] }.first }
        func flag(_ keys: String...) -> Bool { keys.contains { ["1", "true"].contains(query[$0]?.lowercased()) } }
    }

    private static func decoded(_ text: Substring) -> String { text.removingPercentEncoding ?? String(text) }

    /// Subscriptions carry notes such as "12 days left" as servers at 0.0.0.0.
    static func isUsableHost(_ host: String) -> Bool {
        !host.isEmpty && host != "0.0.0.0" && host != "::" && !host.contains { $0.isWhitespace || "/\\\"'<>".contains($0) }
    }

    static func base64(_ text: String) -> Data? {
        var clean = text.filter { !$0.isWhitespace }.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while clean.hasSuffix("=") { clean.removeLast() }
        guard clean.count % 4 != 1 else { return nil }
        clean += String(repeating: "=", count: (4 - clean.count % 4) % 4)
        return Data(base64Encoded: clean)
    }

    private static func base64Text(_ text: String) -> String? { base64(text).flatMap { String(data: $0, encoding: .utf8) } }

    static func uuid(_ text: String) throws -> String {
        guard UUID(uuidString: text) != nil else { throw LinkError.malformed }
        return text.lowercased()
    }

    /// VLESS and VMess users can also have a UUID without dashes or a short
    /// name of their own, which the engine turns into a UUID as Xray does.
    static func userID(_ text: String) throws -> String {
        if UUID(uuidString: text) != nil { return text.lowercased() }
        if text.count == 32, text.allSatisfy(\.isHexDigit) {
            let t = Array(text.lowercased())
            return [0..<8, 8..<12, 12..<16, 16..<20, 20..<32].map { String(t[$0]) }.joined(separator: "-")
        }
        guard (1...30).contains(text.utf8.count), text.allSatisfy({ !$0.isWhitespace && !$0.isNewline }) else { throw LinkError.malformed }
        return text
    }

    // MARK: - TLS and transports, shared by VLESS, VMess and Trojan

    private static let fingerprints: Set = ["chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"]

    static func tls(kind: String, link: Link, host: String, transport: String) throws -> JSON? {
        var tls: JSON = ["enabled": true]
        let isWebSocket = ["ws", "httpupgrade"].contains(transport)
        tls["server_name"] = .string(link.first("sni", "peer", "servername") ?? (isWebSocket ? link.first("host") : nil) ?? host)
        if link.flag("allowinsecure", "insecure", "allow_insecure") { tls["insecure"] = true }
        // WebSocket needs HTTP/1.1 and gRPC needs HTTP/2, whatever the link
        // offers. The engine picks the right one when alpn is absent.
        if ["", "tcp", "raw"].contains(transport), let alpn = link.first("alpn") {
            tls["alpn"] = .strings(alpn.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) })
        }
        let fingerprint = link.first("fp").map { fingerprints.contains($0.lowercased()) ? $0.lowercased() : "chrome" }
        switch kind {
        case "tls":
            if let fingerprint { tls["utls"] = ["enabled": true, "fingerprint": .string(fingerprint)] }
        case "reality":
            guard let key = link.first("pbk"), base64(key)?.count == 32 else { throw LinkError.malformed }
            var reality: JSON = ["enabled": true, "public_key": .string(key)]
            if let short = link.first("sid") {
                guard short.count <= 16, short.count % 2 == 0, short.allSatisfy(\.isHexDigit) else { throw LinkError.malformed }
                reality["short_id"] = .string(short)
            }
            tls["reality"] = reality
            tls["utls"] = ["enabled": true, "fingerprint": .string(fingerprint ?? "chrome")]
        case "", "none":
            return nil
        default:
            throw LinkError.unsupported("\(kind.uppercased()) security")
        }
        return tls
    }

    static func transport(_ kind: String, host: String?, path: String?, service: String?, header: String?, hasTLS: Bool) throws -> JSON? {
        switch kind {
        case "", "tcp", "raw":
            guard header == "http" else { return nil }
            // Plain HTTP camouflage is HTTP/1.1. With TLS the engine would
            // speak HTTP/2, which the server doesn't expect.
            guard !hasTLS else { throw LinkError.unsupported("HTTP camouflage inside TLS") }
            var http: JSON = ["type": "http", "method": "GET", "path": .string(path ?? "/")]
            if let host { http["host"] = .strings(list(host)) }
            return http
        case "ws", "websocket":
            var ws: JSON = ["type": "ws"]
            var path = path ?? "/"
            // Xray writes early data into the path as ?ed=2048.
            if let mark = path.range(of: "?ed=") ?? path.range(of: "&ed=") {
                let digits = path[mark.upperBound...].prefix { $0.isNumber }
                if let size = Int(digits), size > 0 {
                    ws["max_early_data"] = .number(Double(min(size, 8192)))
                    ws["early_data_header_name"] = "Sec-WebSocket-Protocol"
                }
                path.removeSubrange(mark.lowerBound..<digits.endIndex)
            }
            ws["path"] = .string(path.isEmpty ? "/" : path)
            if let host { ws["headers"] = ["Host": .string(host)] }
            return ws
        case "grpc":
            return ["type": "grpc", "service_name": .string(service ?? "")]
        case "http", "h2":
            var http: JSON = ["type": "http", "path": .string(path ?? "/")]
            if let host { http["host"] = .strings(list(host)) }
            return http
        case "httpupgrade":
            var upgrade: JSON = ["type": "httpupgrade", "path": .string(path ?? "/")]
            if let host { upgrade["host"] = .string(host) }
            return upgrade
        default:
            throw LinkError.unsupported("The \(kind) transport")
        }
    }

    private static func list(_ text: String) -> [String] {
        text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    }

    private static func addStream(_ link: Link, to settings: inout JSON, defaultSecurity: String) throws {
        let kind = (link.first("type", "net") ?? "tcp").lowercased()
        if let tls = try tls(kind: (link.first("security") ?? defaultSecurity).lowercased(), link: link, host: link.host, transport: kind) {
            settings["tls"] = tls
        }
        if let transport = try transport(kind, host: link.first("host"), path: link.first("path"),
                                         service: link.first("servicename"), header: link.first("headertype"),
                                         hasTLS: settings["tls"] != nil) {
            settings["transport"] = transport
        }
    }

    // MARK: - Protocols

    /// Shadowrocket's form: Base64 of `cipher:id@host:port`, then its own
    /// names for the options. Nil when the link has a different form.
    private static func shadowrocket(_ scheme: String, _ body: String) throws -> Server? {
        let head = body.prefix { $0 != "?" && $0 != "#" }
        guard !head.contains("@"), let plain = base64Text(decoded(head)), let at = plain.lastIndex(of: "@") else { return nil }
        var link = try Link("x" + plain[at...] + body[head.endIndex...])
        let user = plain[..<at].split(separator: ":", maxSplits: 1).map(String.init)
        link.user = user.last ?? ""
        if user.count == 2 { link.query["encryption"] = scheme == "vmess" ? user[0] : "none" }
        link.name = link.first("remarks", "remark") ?? link.name
        switch link.first("obfs") {
        case "websocket", "ws": link.query["type"] = "ws"
        case "grpc": link.query["type"] = "grpc"; link.query["servicename"] = link.first("path")
        case "http": link.query["headertype"] = "http"
        default: break
        }
        if let host = link.first("obfsparam") {
            link.query["host"] = (try? JSONDecoder().decode(JSON.self, from: Data(host.utf8)))?["Host"]?.stringValue ?? host
        }
        if link.flag("tls") { link.query["security"] = link.first("pbk") == nil ? "tls" : "reality" }
        if link.first("xtls") == "2" { link.query["flow"] = "xtls-rprx-vision" }
        return scheme == "vmess" ? try vmessURL(link) : try vless(link)
    }

    private static func base(_ type: String, _ host: String, _ port: Int) -> JSON {
        ["type": .string(type), "server": .string(host), "server_port": .number(Double(port))]
    }

    private static func vless(_ link: Link) throws -> Server {
        let port = try link.portNumber(default: 443)
        var settings = base("vless", link.host, port)
        settings["uuid"] = .string(try userID(link.user))
        if let encryption = link.first("encryption"), encryption != "none" { throw LinkError.unsupported("VLESS encryption") }
        try addStream(link, to: &settings, defaultSecurity: "none")
        if let flow = link.first("flow") {
            guard flow.hasPrefix("xtls-rprx-vision") else { throw LinkError.unsupported("The \(flow) flow") }
            // Vision only exists on raw TCP with TLS.
            if settings["transport"] == nil, settings["tls"] != nil { settings["flow"] = "xtls-rprx-vision" }
        }
        return Server(name: link.name, type: "vless", host: link.host, port: port, settings: settings)
    }

    private static func trojan(_ link: Link) throws -> Server {
        let port = try link.portNumber(default: 443)
        guard !link.user.isEmpty else { throw LinkError.malformed }
        var settings = base("trojan", link.host, port)
        settings["password"] = .string(link.user)
        try addStream(link, to: &settings, defaultSecurity: "tls")
        return Server(name: link.name, type: "trojan", host: link.host, port: port, settings: settings)
    }

    private static func vmessURL(_ link: Link) throws -> Server {
        let port = try link.portNumber()
        var settings = base("vmess", link.host, port)
        settings["uuid"] = .string(try userID(link.user))
        settings["security"] = .string(vmessCipher(link.first("encryption")))
        try addStream(link, to: &settings, defaultSecurity: "none")
        return Server(name: link.name, type: "vmess", host: link.host, port: port, settings: settings)
    }

    private static func vmessCipher(_ name: String?) -> String {
        let known: Set = ["auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr"]
        return name.map { known.contains($0) ? $0 : "auto" } ?? "auto"
    }

    /// v2rayN's `vmess://` + Base64 JSON. Nil when the body isn't Base64 JSON.
    private static func vmessJSON(_ body: String) throws -> Server? {
        let encoded = body.split(separator: "#", maxSplits: 1).first.map(String.init) ?? body
        guard let data = base64(encoded), let json = try? JSONDecoder().decode(JSON.self, from: data), case .object = json else { return nil }
        // Numbers arrive as strings from some apps and as numbers from others.
        func text(_ key: String) -> String? {
            switch json[key] {
            case let .string(value): value.isEmpty ? nil : value
            case let .number(value): Int(exactly: value).map(String.init)
            default: nil
            }
        }
        guard let host = text("add"), isUsableHost(host), let port = text("port").flatMap(Int.init), (1...65535).contains(port),
              let id = text("id") else { throw LinkError.malformed }
        var settings = base("vmess", host, port)
        settings["uuid"] = .string(try userID(id))
        settings["security"] = .string(vmessCipher(text("scy")))
        if let alter = text("aid").flatMap(Int.init), alter > 0 { settings["alter_id"] = .number(Double(alter)) }
        var link = try Link("x@\(host.contains(":") ? "[\(host)]" : host):\(port)")
        for (key, name) in [("sni", "sni"), ("host", "host"), ("alpn", "alpn"), ("fp", "fp")] { link.query[name] = text(key) }
        let kind = (text("net") ?? "tcp").lowercased()
        if let tls = try tls(kind: (text("tls") ?? "none").lowercased(), link: link, host: host, transport: kind) { settings["tls"] = tls }
        if let transport = try transport(kind, host: text("host"), path: text("path"), service: text("path"),
                                         header: text("type"), hasTLS: settings["tls"] != nil) { settings["transport"] = transport }
        return Server(name: text("ps") ?? "", type: "vmess", host: host, port: port, settings: settings)
    }

    static let shadowsocksCiphers: Set = [
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "none", "aes-128-gcm", "aes-192-gcm",
        "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
        "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20",
    ]

    private static func shadowsocks(_ body: String) throws -> Server {
        var body = body
        // The oldest form encodes everything before the name.
        let head = body.prefix { $0 != "#" && $0 != "?" }
        if !head.contains("@"), let plain = base64Text(decoded(head)), plain.contains("@") {
            // The password may hold characters that split a link.
            let at = plain.lastIndex(of: "@")!
            let user = plain[..<at].addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
            body = user + plain[at...] + body[head.endIndex...]
        }
        let link = try Link(body)
        let port = try link.portNumber()
        var user = link.user
        if !shadowsocksCiphers.contains(where: { user.lowercased().hasPrefix($0 + ":") }) { user = base64Text(user) ?? user }
        guard let colon = user.firstIndex(of: ":") else { throw LinkError.malformed }
        var method = user[..<colon].lowercased()
        if method == "chacha20-poly1305" { method = "chacha20-ietf-poly1305" }
        if method == "plain" { method = "none" }
        guard shadowsocksCiphers.contains(method) else { throw LinkError.unsupported("The \(method) cipher") }
        if let kind = link.first("type"), !["tcp", "raw"].contains(kind) { throw LinkError.unsupported("Shadowsocks over \(kind)") }
        if let security = link.first("security"), security != "none" { throw LinkError.unsupported("Shadowsocks over \(security)") }
        var settings = base("shadowsocks", link.host, port)
        settings["method"] = .string(method)
        settings["password"] = .string(String(user[user.index(after: colon)...]))
        if let plugin = link.first("plugin") {
            let parts = plugin.split(separator: ";", maxSplits: 1).map(String.init)
            let name = ["obfs-local", "simple-obfs"].contains(parts[0]) ? "obfs-local" : parts[0]
            guard ["obfs-local", "v2ray-plugin"].contains(name) else { throw LinkError.unsupported("The \(parts[0]) plugin") }
            settings["plugin"] = .string(name)
            if parts.count == 2 { settings["plugin_opts"] = .string(SafeSettings.pluginOptions(parts[1])) }
        }
        return Server(name: link.name, type: "shadowsocks", host: link.host, port: port, settings: settings)
    }

    /// TLS for the QUIC protocols and AnyTLS, which always use it.
    private static func plainTLS(_ link: Link, alpn: [String]? = nil) -> JSON {
        var tls: JSON = ["enabled": true, "server_name": .string(link.first("sni", "peer") ?? link.host)]
        if link.flag("insecure", "allowinsecure", "allow_insecure") { tls["insecure"] = true }
        if let alpn = link.first("alpn").map({ list($0) }) ?? alpn { tls["alpn"] = .strings(alpn) }
        return tls
    }

    private static func hysteria2(_ link: Link) throws -> Server {
        guard !link.user.isEmpty || link.first("auth") != nil else { throw LinkError.malformed }
        // Port hopping: "443,5000-6000" in the port, or in mport.
        let ports = (link.port ?? "443").split(separator: ",").map(String.init)
        let hopping = (ports + (link.first("mport")?.split(separator: ",").map(String.init) ?? []))
        guard let first = hopping.first?.split(separator: "-").first.flatMap({ Int($0) }), (1...65535).contains(first) else { throw LinkError.malformed }
        var settings = base("hysteria2", link.host, first)
        if hopping.count > 1 || hopping[0].contains("-") {
            settings["server_ports"] = .strings(try hopping.map { range in
                let ends = range.split(separator: "-").compactMap { Int($0) }
                guard (1...2).contains(ends.count), ends.allSatisfy({ (1...65535).contains($0) }), ends[0] <= ends.last! else { throw LinkError.malformed }
                return "\(ends[0]):\(ends.last!)"
            })
        }
        settings["password"] = .string(link.user.isEmpty ? link.first("auth")! : link.user)
        settings["tls"] = plainTLS(link)
        if let obfs = link.first("obfs"), obfs != "none" {
            guard obfs == "salamander", let password = link.first("obfs-password") else { throw LinkError.unsupported("The \(obfs) obfuscation") }
            settings["obfs"] = ["type": "salamander", "password": .string(password)]
        }
        return Server(name: link.name, type: "hysteria2", host: link.host, port: first, settings: settings)
    }

    private static func tuic(_ link: Link) throws -> Server {
        let port = try link.portNumber(default: 443)
        let parts = link.user.split(separator: ":", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { throw LinkError.malformed }
        var settings = base("tuic", link.host, port)
        settings["uuid"] = .string(try uuid(parts[0]))
        settings["password"] = .string(parts[1])
        if let control = link.first("congestion_control"), ["cubic", "new_reno", "bbr"].contains(control) { settings["congestion_control"] = .string(control) }
        if let relay = link.first("udp_relay_mode"), ["native", "quic"].contains(relay) { settings["udp_relay_mode"] = .string(relay) }
        settings["tls"] = plainTLS(link, alpn: ["h3"])
        return Server(name: link.name, type: "tuic", host: link.host, port: port, settings: settings)
    }

    private static func anyTLS(_ link: Link) throws -> Server {
        let port = try link.portNumber(default: 443)
        guard !link.user.isEmpty else { throw LinkError.malformed }
        var settings = base("anytls", link.host, port)
        settings["password"] = .string(link.user)
        settings["tls"] = plainTLS(link)
        return Server(name: link.name, type: "anytls", host: link.host, port: port, settings: settings)
    }

    private static func plainProxy(_ link: Link, scheme: String) throws -> Server {
        let isSOCKS = scheme.hasPrefix("socks")
        let port = try link.portNumber(default: isSOCKS ? 1080 : scheme == "https" ? 443 : 80)
        var settings = base(isSOCKS ? "socks" : "http", link.host, port)
        if isSOCKS { settings["version"] = "5" }
        var user = link.user
        if !user.contains(":"), let plain = base64Text(user), plain.contains(":") { user = plain }
        if !user.isEmpty {
            let parts = user.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            settings["username"] = .string(parts[0])
            if parts.count == 2 { settings["password"] = .string(parts[1]) }
        }
        if scheme == "https" { settings["tls"] = plainTLS(link) }
        return Server(name: link.name, type: isSOCKS ? "socks" : "http", host: link.host, port: port, settings: settings)
    }

    // MARK: - WireGuard

    private static func wireGuard(name: String, host: String, port: Int, privateKey: String, publicKey: String, addresses: [String],
                                  preShared: String?, allowed: [String], mtu: Int?, reserved: [Int]?, keepalive: Int?) throws -> Server {
        guard base64(privateKey)?.count == 32, base64(publicKey)?.count == 32, !addresses.isEmpty else { throw LinkError.malformed }
        var peer: JSON = ["address": .string(host), "port": .number(Double(port)), "public_key": .string(publicKey),
                          "allowed_ips": .strings(allowed.isEmpty ? ["0.0.0.0/0", "::/0"] : allowed)]
        if let preShared { peer["pre_shared_key"] = .string(preShared) }
        if let reserved, reserved.count == 3 { peer["reserved"] = .array(reserved.map { .number(Double($0)) }) }
        if let keepalive, keepalive > 0 { peer["persistent_keepalive_interval"] = .number(Double(keepalive)) }
        var settings: JSON = ["type": "wireguard", "private_key": .string(privateKey), "peers": .array([peer]),
                              "address": .strings(addresses.map { $0.contains("/") ? $0 : $0 + ($0.contains(":") ? "/128" : "/32") })]
        if let mtu, (576...9000).contains(mtu) { settings["mtu"] = .number(Double(mtu)) }
        return Server(name: name, type: "wireguard", host: host, port: port, settings: settings)
    }

    private static func wireGuardURL(_ link: Link) throws -> Server {
        guard let publicKey = link.first("publickey", "public_key", "peer_public_key"),
              let address = link.first("address", "ip", "local_address") else { throw LinkError.malformed }
        return try wireGuard(name: link.name, host: link.host, port: link.portNumber(default: 51820), privateKey: link.user,
                             publicKey: publicKey, addresses: list(address), preShared: link.first("presharedkey", "pre_shared_key"),
                             allowed: [], mtu: link.first("mtu").flatMap(Int.init),
                             reserved: link.first("reserved").map { list($0).compactMap(Int.init) }, keepalive: nil)
    }

    private static func wireGuardFile(_ text: String) throws -> Server {
        var sections: [[String: String]] = []
        var names: [String] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0].trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") { sections.append([:]); names.append(line.lowercased()); continue }
            let pair = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard pair.count == 2, !sections.isEmpty else { continue }
            let key = pair[0].lowercased(), old = sections[sections.count - 1][key]
            sections[sections.count - 1][key] = old.map { $0 + "," + pair[1] } ?? pair[1]
        }
        guard let interface = zip(names, sections).first(where: { $0.0 == "[interface]" })?.1,
              let peer = zip(names, sections).first(where: { $0.0 == "[peer]" && $0.1["endpoint"] != nil })?.1,
              let privateKey = interface["privatekey"], let address = interface["address"], let publicKey = peer["publickey"]
        else { throw LinkError.malformed }
        // AmneziaWG adds junk packets that a plain WireGuard client can't send.
        if ["jc", "s1", "h1"].contains(where: { (interface[$0].flatMap(Int.init) ?? 0) > ($0 == "h1" ? 4 : 0) }) {
            throw LinkError.unsupported("AmneziaWG obfuscation")
        }
        let endpoint = try Link("x@" + peer["endpoint"]!)
        return try wireGuard(name: "", host: endpoint.host, port: endpoint.portNumber(default: 51820), privateKey: privateKey,
                             publicKey: publicKey, addresses: list(address), preShared: peer["presharedkey"],
                             allowed: list(peer["allowedips"] ?? ""), mtu: interface["mtu"].flatMap(Int.init), reserved: nil,
                             keepalive: peer["persistentkeepalive"].flatMap(Int.init))
    }
}
