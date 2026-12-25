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
    /// Addresses such as `149.154.167.51` and `2a02:4780::1` are kept as they are.
    public static func clean(_ input: String) -> String? {
        var text = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let scheme = text.range(of: "://") { text = String(text[scheme.upperBound...]) }
        if text.hasPrefix("["), let close = text.firstIndex(of: "]") { text = String(text[text.index(after: text.startIndex)..<close]) }
        if isAddress(text) { return text }
        text = String(text.prefix { !"/?#:".contains($0) })
        while text.hasPrefix(".") { text.removeFirst() }
        while text.hasSuffix(".") { text.removeLast() }
        if text.hasPrefix("www."), text.split(separator: ".").count > 2 { text.removeFirst(4) }
        // Punycode for names in Persian and other scripts.
        if !text.allSatisfy(\.isASCII) { text = URL(string: "https://\(text)")?.host() ?? "" }
        if isAddress(text) { return text }
        let labels = text.split(separator: ".", omittingEmptySubsequences: false)
        guard !text.isEmpty, text.count <= 253, labels.allSatisfy({ label in
            !label.isEmpty && label.count <= 63 && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        }) else { return nil }
        return text
    }
}

extension SiteRule {
    static func isAddress(_ text: String) -> Bool {
        var four = in_addr(), six = in6_addr()
        return inet_pton(AF_INET, text, &four) == 1 || inet_pton(AF_INET6, text, &six) == 1
    }
    var isAddress: Bool { Self.isAddress(site) }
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
    case noServers, badDNS(String), hopMissing, unsupportedServer(String), hopRepeated, hopNeedsUDP(first: String, next: String)

    public var errorDescription: String? {
        switch self {
        case .noServers: "Add at least one server first."
        case let .badDNS(text): "\(text) isn't a DNS server address."
        case .hopMissing: "One of the servers in your route no longer exists. Replace it under Multi-hop."
        case let .unsupportedServer(name): "\(name) uses settings Waypoint doesn't allow."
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
    /// Where the tunnel answers name lookups.
    public static let tunnelDNS = "172.18.0.2"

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
        /// A made-up name only the engine can answer. Looking it up shows
        /// whether the Mac's lookups reach the engine.
        public var checkName = "\(UUID().uuidString.lowercased().prefix(13)).waypoint.internal"

        public init(apiPort: Int, secret: String, rulesFolder: URL, hasIranLists: Bool, outerTunnel: String? = nil) {
            self.apiPort = apiPort
            self.secret = secret
            self.rulesFolder = rulesFolder
            self.hasIranLists = hasIranLists
            self.outerTunnel = outerTunnel
        }
    }

    // MARK: - Servers

    private static func tagged(_ server: Server, _ tag: String, through previous: String? = nil) throws -> JSON {
        guard var settings = SafeSettings.clean(server.settings) else { throw ConfigError.unsupportedServer(server.name) }
        settings["tag"] = .string(tag)
        if let previous {
            settings["detour"] = .string(previous)
            // The engine looks up these two kinds itself. Asked the usual way,
            // the internet provider would learn where the route ends.
            if server.isEndpoint { settings["domain_resolver"] = .string("dns-" + tag) }
        }
        return settings
    }

    private struct Dialers {
        var outbounds: [JSON] = []
        var endpoints: [JSON] = []
        /// Name servers for later stops, each asked through the stop before.
        var resolvers: [JSON] = []
        /// The last stop of the chain.
        var last: String?

        /// WireGuard and OpenVPN servers can open connections towards the Mac.
        /// Without this rule they would reach its local services and the
        /// home network.
        var refuseIncoming: [JSON] {
            let tags = endpoints.compactMap { $0["tag"]?.stringValue }
            return tags.isEmpty ? [] : [["inbound": .strings(tags), "action": "reject"]]
        }
    }

    /// Outbounds and endpoints for `servers`, plus one copy per later stop of
    /// the chain that dials through the stop before it.
    private static func dialers(_ servers: [Server], hops: [Server]) throws -> Dialers {
        var result = Dialers()
        func add(_ server: Server, _ json: JSON) { if server.isEndpoint { result.endpoints.append(json) } else { result.outbounds.append(json) } }
        for server in servers { add(server, try tagged(server, server.id)) }
        guard hops.count > 1 else { return result }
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
            add(hop, try tagged(hop, tag, through: previous))
            if hop.isEndpoint { result.resolvers.append(["type": "https", "tag": .string("dns-" + tag), "server": "8.8.8.8", "detour": .string(previous)]) }
            previous = tag
        }
        result.last = previous
        return result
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

    /// The Mac's own resolver, asked on the real network card, so it follows
    /// Wi-Fi changes and never loops. It would bypass another VPN that is on,
    /// so then the engine asks a public server through that VPN instead.
    private static func localDNS(_ runtime: Runtime) -> JSON {
        runtime.outerTunnel == nil ? ["type": "local", "tag": "dns-local"] : ["type": "https", "tag": "dns-local", "server": "8.8.8.8"]
    }

    /// Names that only mean something at home or in the office.
    private static let localNames: [String: JSON] = [
        "domain_suffix": [".local", ".lan", ".home", ".home.arpa", ".internal", "localhost"], "domain_regex": ["^[^.]+$"],
    ]

    /// All addresses, in pieces small enough that none equals the two halves
    /// other VPNs use. The engine would take over an equal route and not give
    /// it back.
    private static let tunnelRoutes = [
        "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2",
        "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/2", "c000::/2",
    ]

    // MARK: - The main configuration

    public static func connection(servers: [Server], preferences: Preferences, runtime: Runtime) throws -> JSON {
        guard !servers.isEmpty else { throw ConfigError.noServers }
        let chain = try hops(preferences, in: servers)
        // With a chain, only its first stop may be contacted directly. Any
        // other direct contact, even a health check, would show a later stop
        // the user's own address.
        let dialers = try dialers(chain.isEmpty ? servers : [chain[0]], hops: chain)
        let lastHop = dialers.last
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

        // DNS rules only know names, so rules for addresses have own files.
        func names(_ action: SiteRule.Action) -> JSON { .string("sites-\(action.rawValue)") }
        func both(_ action: SiteRule.Action) -> JSON { .strings(["sites-\(action.rawValue)", "addresses-\(action.rawValue)"]) }
        var ruleSets: [JSON] = ruleFileNames.map {
            ["type": "local", "tag": .string($0), "format": "source", "path": .string(runtime.rulesFolder.appending(path: $0 + ".json").path)]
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
            ["domain_suffix": .string(runtime.checkName), "server": "dns-check"],
            ["rule_set": names(.block), "action": "reject"],
            ["rule_set": names(.vpn), "server": "dns-vpn"],
            ["rule_set": names(.smartDNS), "server": "dns-smart"],
            ["rule_set": names(.direct), "server": "dns-local"],
            .object(localNames.merging(["server": "dns-local"]) { a, _ in a }),
        ]
        var routeRules: [JSON] = dialers.refuseIncoming + [
            ["action": "sniff"],
            ["type": "logical", "mode": "or", "rules": [["protocol": "dns"], ["port": 53]], "action": "hijack-dns"],
            ["rule_set": both(.block), "action": "reject"],
        ]
        let quic: JSON = ["network": "udp", "port": 443, "action": "reject"]
        if preferences.blockQUIC { routeRules.append(.object(["rule_set": both(.vpn)].merging(quic.fields) { a, _ in a })) }
        routeRules += [
            ["rule_set": both(.vpn), "outbound": .string(vpnGroup)],
            // An app that sent a name, not an address, still needs Smart DNS.
            ["rule_set": names(.smartDNS), "action": "resolve", "server": "dns-smart"],
            ["rule_set": both(.smartDNS), "outbound": "direct"],
            ["rule_set": both(.direct), "outbound": "direct"],
            ["ip_is_private": true, "outbound": "direct"],
            .object(localNames.merging(["outbound": "direct"]) { a, _ in a }),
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
            inbounds.append(["type": "tun", "tag": "tunnel", "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": true,
                             "route_address": .strings(tunnelRoutes), "stack": "mixed"])
        }

        return [
            "log": ["level": "warn", "timestamp": true],
            "dns": [
                "servers": .array([
                    localDNS(runtime),
                    ["type": "https", "tag": "dns-vpn", "server": "8.8.8.8", "detour": .string(vpnGroup)],
                    try dnsServer(preferences.smartDNS, tag: "dns-smart"),
                    ["type": "hosts", "tag": "dns-check", "path": ["/dev/null"],
                     "predefined": .object(Dictionary(uniqueKeysWithValues: (0..<8).map { ("t\($0)." + runtime.checkName, .string(tunnelDNS)) }))],
                ] + dialers.resolvers),
                // Remembering which name an address came from lets site rules
                // cover mail and SSH, which never say the name themselves.
                "rules": .array(dnsRules), "final": "dns-vpn", "strategy": "ipv4_only", "reverse_mapping": true,
            ],
            "inbounds": .array(inbounds),
            "outbounds": .array(groups + [["type": "direct", "tag": "direct"]] + dialers.outbounds),
            "endpoints": .array(dialers.endpoints),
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
        let dialers = try dialers(servers, hops: [])
        return [
            "log": ["level": "error"],
            "dns": ["servers": .array([localDNS(runtime)]), "strategy": "ipv4_only"],
            "outbounds": .array([["type": "direct", "tag": "direct"]] + dialers.outbounds),
            "endpoints": .array(dialers.endpoints),
            "route": ["rules": .array(dialers.refuseIncoming), "final": "direct", road(runtime).0: road(runtime).1, "default_domain_resolver": "dns-local"],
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
    public static func ruleFile(_ action: SiteRule.Action, rules all: [SiteRule]) -> JSON {
        let rules = all.filter { !$0.isAddress }
        let entries: [JSON] = rules.filter { $0.action == action }.map { rule in
            let exceptions = rules.filter { $0.action != action && $0.site.hasSuffix("." + rule.site) }.map(\.site)
            let match: JSON = ["domain_suffix": .strings([rule.site])]
            guard !exceptions.isEmpty else { return match }
            return ["type": "logical", "mode": "and", "rules": .array([match, ["domain_suffix": .strings(exceptions), "invert": true]])]
        }
        return ["version": 3, "rules": .array(entries)]
    }

    static func addressFile(_ action: SiteRule.Action, rules: [SiteRule]) -> JSON {
        let addresses = rules.filter { $0.isAddress && $0.action == action }.map { $0.site + ($0.site.contains(":") ? "/128" : "/32") }
        return ["version": 3, "rules": addresses.isEmpty ? [] : [["ip_cidr": .strings(addresses)]]]
    }

    static let ruleFileNames = SiteRule.Action.allCases.flatMap { ["sites-\($0.rawValue)", "addresses-\($0.rawValue)"] }

    /// Writes every rule file. A running engine picks the change up by itself.
    public static func writeRules(_ rules: [SiteRule], to folder: URL) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        for action in SiteRule.Action.allCases {
            try ruleFile(action, rules: rules).encoded().write(to: folder.appending(path: "sites-\(action.rawValue).json"), options: .atomic)
            try addressFile(action, rules: rules).encoded().write(to: folder.appending(path: "addresses-\(action.rawValue).json"), options: .atomic)
        }
    }
}

extension JSON {
    var fields: [String: JSON] { if case let .object(fields) = self { fields } else { [:] } }
}
