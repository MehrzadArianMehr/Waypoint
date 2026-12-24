import Foundation

/// A choice the user made for one site and everything under it.
public struct SiteRule: Codable, Equatable, Sendable, Identifiable {
    public enum Action: String, Codable, Sendable, CaseIterable {
        case direct, vpn, smartDNS, block

        public var label: String {
            switch self {
            case .direct: "Without VPN"
            case .vpn: "Through VPN"
            case .smartDNS: "Smart DNS"
            case .block: "Block"
            }
        }
    }

    public var id: String { site }
    public let site: String
    public var action: Action

    public init?(site input: String, action: Action) {
        guard let site = Self.clean(input) else { return nil }
        self.site = site
        self.action = action
    }

    /// `https://www.Example.com/page` becomes `example.com`.
    public static func clean(_ input: String) -> String? {
        var text = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let scheme = text.range(of: "://") { text = String(text[scheme.upperBound...]) }
        text = String(text.prefix { !"/?#:".contains($0) })
        while text.hasPrefix(".") { text.removeFirst() }
        while text.hasSuffix(".") { text.removeLast() }
        if text.hasPrefix("www."), text.split(separator: ".").count > 2 { text.removeFirst(4) }
        // Punycode for names in Persian and other scripts.
        if !text.allSatisfy(\.isASCII) { text = URL(string: "https://\(text)")?.host() ?? "" }
        let labels = text.split(separator: ".", omittingEmptySubsequences: false)
        guard !text.isEmpty, text.count <= 253, labels.allSatisfy({ label in
            !label.isEmpty && label.count <= 63 && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        }) else { return nil }
        return text
    }
}

public struct Preferences: Codable, Equatable, Sendable {
    public enum Coverage: String, Codable, Sendable, CaseIterable {
        /// Every app, through a network tunnel. Asks for the Mac's password.
        case wholeMac
        /// Apps that follow the system proxy, such as browsers.
        case systemProxy
        /// Only apps the user points at the local port.
        case manual
    }
    public enum Policy: String, Codable, Sendable, CaseIterable {
        /// Iranian sites go direct and the rest goes through the VPN.
        case smart
        case everything
    }

    public var coverage = Coverage.wholeMac
    public var policy = Policy.smart
    /// Server IDs in travel order. Two or more turn on multi-hop.
    public var hops: [String] = []
    /// The chosen server. Nil picks the best one automatically.
    public var selected: String?
    public var rules: [SiteRule] = []
    /// Resolves names for sites that turn Iranian visitors away.
    public var smartDNS = "https://free.shecan.ir/dns-query"
    public var blockQUIC = true
    public var port = 17890

    public init() {}

    public init(from decoder: Decoder) throws {
        // Settings from an older version may miss newer fields.
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = Preferences()
        coverage = try c.decodeIfPresent(Coverage.self, forKey: .coverage) ?? d.coverage
        policy = try c.decodeIfPresent(Policy.self, forKey: .policy) ?? d.policy
        hops = try c.decodeIfPresent([String].self, forKey: .hops) ?? d.hops
        selected = try c.decodeIfPresent(String.self, forKey: .selected)
        rules = try c.decodeIfPresent([SiteRule].self, forKey: .rules) ?? d.rules
        smartDNS = try c.decodeIfPresent(String.self, forKey: .smartDNS) ?? d.smartDNS
        blockQUIC = try c.decodeIfPresent(Bool.self, forKey: .blockQUIC) ?? d.blockQUIC
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? d.port
    }
}

public enum ConfigError: LocalizedError, Equatable {
    case noServers, badDNS(String), hopMissing, hopRepeated, hopNeedsUDP(first: String, next: String)

    public var errorDescription: String? {
        switch self {
        case .noServers: "Add at least one server first."
        case let .badDNS(text): "\(text) isn't a DNS server address."
        case .hopMissing: "One of the servers in your route no longer exists."
        case .hopRepeated: "Each stop on the route has to be a different server."
        case let .hopNeedsUDP(first, next): "\(next) can't run behind \(first), because its kind of traffic doesn't fit through. Put a different server before it."
        }
    }
}

/// Writes the sing-box 1.14 configuration.
public enum Config {
    /// Names of the groups and files the config refers to.
    public static let vpnGroup = "vpn"
    public static let bestGroup = "best"
    public static let iranRuleSets = ["geosite-category-ir", "geoip-ir"]
    public static let testURL = "https://www.gstatic.com/generate_204"

    public struct Runtime: Sendable {
        public var apiPort: Int
        public var secret: String
        /// Where the user's rule files live. The engine rereads them on change.
        public var rulesFolder: URL
        /// Whether the Iran lists are in the engine's folder.
        public var hasIranLists: Bool
        /// The tunnel of another VPN that is already on. Its app often blocks
        /// everything outside it, so Waypoint travels through it.
        public var outerTunnel: String?

        public init(apiPort: Int, secret: String, rulesFolder: URL, hasIranLists: Bool, outerTunnel: String? = nil) {
            self.apiPort = apiPort
            self.secret = secret
            self.rulesFolder = rulesFolder
            self.hasIranLists = hasIranLists
            self.outerTunnel = outerTunnel
        }
    }

    // MARK: - Servers

    private static func tagged(_ server: Server, _ tag: String, through previous: String? = nil) -> JSON {
        var settings = server.settings
        settings["tag"] = .string(tag)
        if let previous { settings["detour"] = .string(previous) }
        return settings
    }

    /// Outbounds and endpoints for `servers`, plus one copy per later stop of
    /// the chain that dials through the stop before it.
    static func dialers(_ servers: [Server], hops: [Server]) throws -> (outbounds: [JSON], endpoints: [JSON], last: String?) {
        var outbounds: [JSON] = [], endpoints: [JSON] = []
        func add(_ server: Server, _ json: JSON) { if server.isEndpoint { endpoints.append(json) } else { outbounds.append(json) } }
        for server in servers { add(server, tagged(server, server.id)) }
        guard hops.count > 1 else { return (outbounds, endpoints, nil) }
        guard Set(hops.map(\.id)).count == hops.count else { throw ConfigError.hopRepeated }
        var previous = hops[0].id
        for (index, hop) in hops.enumerated().dropFirst() {
            // HTTP proxies carry no UDP at all, and the engine's Shadowsocks
            // loses the large packets that QUIC protocols answer with.
            let before = hops[index - 1]
            if (hop.usesUDP && before.type == "http") || (["hysteria2", "tuic"].contains(hop.type) && before.type == "shadowsocks") {
                throw ConfigError.hopNeedsUDP(first: before.name, next: hop.name)
            }
            let tag = "hop\(index + 1)"
            add(hop, tagged(hop, tag, through: previous))
            previous = tag
        }
        return (outbounds, endpoints, previous)
    }

    public static func hops(_ preferences: Preferences, in servers: [Server]) throws -> [Server] {
        guard preferences.hops.count > 1 else { return [] }
        return try preferences.hops.map { id in
            guard let server = servers.first(where: { $0.id == id }) else { throw ConfigError.hopMissing }
            return server
        }
    }

    // MARK: - DNS

    /// Accepts `178.22.122.100`, `178.22.122.100:5353`, `https://host/path` and `tls://host`.
    static func dnsServer(_ address: String, tag: String) throws -> JSON {
        let text = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parts = URLComponents(string: text.contains("://") ? text : "udp://" + text), let host = parts.host,
              ShareLink.isUsableHost(host), parts.user == nil, let type = ["https": "https", "tls": "tls", "udp": "udp", "tcp": "tcp"][parts.scheme ?? ""]
        else { throw ConfigError.badDNS(text) }
        let isAddress = host.allSatisfy { $0.isNumber || $0 == "." } || host.contains(":")
        guard isAddress || ["https", "tls"].contains(type) else { throw ConfigError.badDNS(text) }
        var server: JSON = ["type": .string(type), "tag": .string(tag), "server": .string(host)]
        if let port = parts.port { server["server_port"] = .number(Double(port)) }
        if type == "https", !parts.path.isEmpty, parts.path != "/" { server["path"] = .string(parts.path) }
        if !isAddress { server["domain_resolver"] = "dns-local" }
        return server
    }

    // MARK: - The main configuration

    public static func connection(servers: [Server], preferences: Preferences, runtime: Runtime) throws -> JSON {
        guard !servers.isEmpty else { throw ConfigError.noServers }
        let chain = try hops(preferences, in: servers)
        // With a chain, only its first stop may be contacted directly. Any
        // other direct contact, even a health check, would show a later stop
        // the user's own address.
        let (dialOutbounds, endpoints, lastHop) = try dialers(chain.isEmpty ? servers : [chain[0]], hops: chain)
        // A chain exists to hide the user's address, so nothing leaves without
        // it except sites the user picked by hand.
        let isSmart = preferences.policy == .smart && lastHop == nil

        // The chain is the group's only member, so nothing can switch past it.
        let groups: [JSON]
        if let lastHop {
            groups = [["type": "selector", "tag": .string(vpnGroup), "outbounds": .strings([lastHop])]]
        } else {
            let selected = preferences.selected.flatMap { id in servers.contains { $0.id == id } ? id : nil } ?? bestGroup
            groups = [
                ["type": "selector", "tag": .string(vpnGroup), "outbounds": .strings([bestGroup] + servers.map(\.id)), "default": .string(selected),
                 "interrupt_exist_connections": true],
                ["type": "urltest", "tag": .string(bestGroup), "outbounds": .strings(servers.map(\.id)), "url": .string(testURL),
                 "interval": "2m", "tolerance": 100, "interrupt_exist_connections": false],
            ]
        }

        func file(_ action: SiteRule.Action) -> String { "sites-\(action.rawValue)" }
        var ruleSets: [JSON] = SiteRule.Action.allCases.map {
            ["type": "local", "tag": .string(file($0)), "format": "source", "path": .string(runtime.rulesFolder.appending(path: file($0) + ".json").path)]
        }
        var iran: [String: JSON] = ["domain_suffix": [".ir", ".xn--mgba3a4f16a"]]
        if isSmart, runtime.hasIranLists {
            iran["rule_set"] = .strings(iranRuleSets)
            for name in iranRuleSets {
                ruleSets.append(["type": "remote", "tag": .string(name), "format": "binary", "initial_path": .string(name + ".srs"),
                                 "url": .string("https://raw.githubusercontent.com/SagerNet/\(name.hasPrefix("geoip") ? "sing-geoip" : "sing-geosite")/rule-set/\(name).srs"),
                                 "http_client": "updates", "update_interval": "3d"])
            }
        }

        var dnsRules: [JSON] = [
            ["rule_set": .string(file(.block)), "action": "reject"],
            ["rule_set": .string(file(.vpn)), "server": "dns-vpn"],
            ["rule_set": .string(file(.smartDNS)), "server": "dns-smart"],
            ["rule_set": .string(file(.direct)), "server": "dns-local"],
        ]
        var routeRules: [JSON] = [
            ["action": "sniff"],
            ["type": "logical", "mode": "or", "rules": [["protocol": "dns"], ["port": 53]], "action": "hijack-dns"],
            ["rule_set": .string(file(.block)), "action": "reject"],
        ]
        let quic: JSON = ["network": "udp", "port": 443, "action": "reject"]
        if preferences.blockQUIC { routeRules.append(.object(["rule_set": .string(file(.vpn))].merging(quic.fields) { a, _ in a })) }
        routeRules += [
            ["rule_set": .string(file(.vpn)), "outbound": .string(vpnGroup)],
            // An app that sent a name, not an address, still needs Smart DNS.
            ["rule_set": .string(file(.smartDNS)), "action": "resolve", "server": "dns-smart"],
            ["rule_set": .string(file(.smartDNS)), "outbound": "direct"],
            ["rule_set": .string(file(.direct)), "outbound": "direct"],
            ["ip_is_private": true, "outbound": "direct"],
        ]
        if isSmart {
            // The address list can't be part of a DNS rule, which only knows names.
            var names = iran
            if runtime.hasIranLists { names["rule_set"] = .string(iranRuleSets[0]) }
            dnsRules.append(.object(names.merging(["server": "dns-local"]) { a, _ in a }))
            routeRules.append(.object(iran.merging(["outbound": "direct"]) { a, _ in a }))
        }
        // Web pages fall back to TCP, which every kind of server carries.
        if preferences.blockQUIC { routeRules.append(quic) }

        var mixed: JSON = ["type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": .number(Double(preferences.port))]
        if preferences.coverage == .systemProxy { mixed["set_system_proxy"] = true }
        var inbounds = [mixed]
        if preferences.coverage == .wholeMac {
            inbounds.append(["type": "tun", "tag": "tunnel", "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": true, "stack": "mixed"])
        }

        return [
            "log": ["level": "warn", "timestamp": true],
            "dns": [
                "servers": .array([
                    // The Mac's own resolver, asked on the real network card,
                    // so it follows Wi-Fi changes and never loops.
                    ["type": "local", "tag": "dns-local"],
                    ["type": "https", "tag": "dns-vpn", "server": "8.8.8.8", "detour": .string(vpnGroup)],
                    try dnsServer(preferences.smartDNS, tag: "dns-smart"),
                ]),
                "rules": .array(dnsRules), "final": "dns-vpn", "strategy": "ipv4_only",
            ],
            "inbounds": .array(inbounds),
            "outbounds": .array(groups + [["type": "direct", "tag": "direct"]] + dialOutbounds),
            "endpoints": .array(endpoints),
            "http_clients": [["tag": "updates", "detour": .string(vpnGroup)]],
            "route": [
                "rules": .array(routeRules), "rule_set": .array(ruleSets), "final": .string(vpnGroup), road(runtime).0: road(runtime).1,
                "find_process": true, "default_domain_resolver": "dns-local", "default_http_client": "updates",
            ],
            // No cache file: with one, the engine brings back the server chosen
            // in an earlier run and ignores the one chosen here.
            "experimental": [
                "clash_api": ["external_controller": .string("127.0.0.1:\(runtime.apiPort)"), "secret": .string(runtime.secret)],
            ],
        ]
    }

    /// An engine that only answers "how fast is this server?" and touches no
    /// other traffic on the Mac.
    public static func scan(servers: [Server], runtime: Runtime) throws -> JSON {
        guard !servers.isEmpty else { throw ConfigError.noServers }
        let (outbounds, endpoints, _) = try dialers(servers, hops: [])
        return [
            "log": ["level": "error"],
            "dns": ["servers": [["type": "local", "tag": "dns-local"]], "strategy": "ipv4_only"],
            "outbounds": .array([["type": "direct", "tag": "direct"]] + outbounds),
            "endpoints": .array(endpoints),
            "route": ["final": "direct", road(runtime).0: road(runtime).1, "default_domain_resolver": "dns-local"],
            "experimental": ["clash_api": ["external_controller": .string("127.0.0.1:\(runtime.apiPort)"), "secret": .string(runtime.secret)]],
        ]
    }

    /// The interface the engine's own traffic leaves by.
    private static func road(_ runtime: Runtime) -> (String, JSON) {
        runtime.outerTunnel.map { ("default_interface", .string($0)) } ?? ("auto_detect_interface", true)
    }

    // MARK: - The user's rules

    /// One rule file per action. When one site sits under another with a
    /// different action, the longer name wins.
    public static func ruleFile(_ action: SiteRule.Action, rules: [SiteRule]) -> JSON {
        let entries: [JSON] = rules.filter { $0.action == action }.map { rule in
            let exceptions = rules.filter { $0.action != action && $0.site.hasSuffix("." + rule.site) }.map(\.site)
            let match: JSON = ["domain_suffix": .strings([rule.site])]
            guard !exceptions.isEmpty else { return match }
            return ["type": "logical", "mode": "and", "rules": .array([match, ["domain_suffix": .strings(exceptions), "invert": true]])]
        }
        return ["version": 3, "rules": .array(entries)]
    }

    /// Writes every rule file. A running engine picks the change up by itself.
    public static func writeRules(_ rules: [SiteRule], to folder: URL) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        for action in SiteRule.Action.allCases {
            try ruleFile(action, rules: rules).encoded().write(to: folder.appending(path: "sites-\(action.rawValue).json"), options: .atomic)
        }
    }
}

extension JSON {
    var fields: [String: JSON] { if case let .object(fields) = self { fields } else { [:] } }
}
