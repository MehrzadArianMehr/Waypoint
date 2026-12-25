import Foundation

/// The engine options a server may use.
///
/// Servers come from strangers, and the saved file can be changed by any
/// program of the same user, while the engine may run with administrator
/// rights. So only known options reach it, checked every time a configuration
/// is written. Nothing here can name a file or a program on this Mac.
enum SafeSettings {
    static let types: Set = ["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "socks", "http", "wireguard", "openvpn-client"]

    /// Allowed options by the object they sit in. The empty name is the server
    /// itself. An option that holds an object needs its own entry.
    private static let allowed: [String: Set<String>] = [
        "": ["type", "server", "server_port", "server_ports", "uuid", "password", "username", "method", "flow", "security", "alter_id", "version",
             "packet_encoding", "transport", "tls", "obfs", "up_mbps", "down_mbps", "congestion_control", "udp_relay_mode", "plugin", "plugin_opts",
             "multiplex", "path", "headers", "address", "private_key", "peers", "mtu",
             "servers", "network", "remote_random", "data_ciphers", "data_ciphers_fallback", "auth", "fragment", "compression", "compression_lzo", "allow_compression"],
        "tls": ["enabled", "server_name", "server_name_type", "insecure", "alpn", "utls", "reality", "disable_sni", "min_version", "max_version",
                "certificate_public_key_sha256", "certificate", "client_certificate", "client_key", "control_wrap", "ns_certificate_type", "remote_certificate_tls"],
        "utls": ["enabled", "fingerprint"],
        "reality": ["enabled", "public_key", "short_id"],
        "control_wrap": ["type", "key", "direction"],
        "transport": ["type", "host", "path", "method", "headers", "service_name", "max_early_data", "early_data_header_name", "idle_timeout", "ping_timeout"],
        "obfs": ["type", "password"],
        "multiplex": ["enabled", "protocol", "max_connections", "min_streams", "max_streams", "padding"],
        "peers": ["address", "port", "public_key", "pre_shared_key", "allowed_ips", "persistent_keepalive_interval", "reserved"],
        "servers": ["server", "server_port", "network"],
    ]

    /// The safe part of `settings`, or nil for a kind of server Waypoint
    /// doesn't use.
    static func clean(_ settings: JSON) -> JSON? {
        guard let type = settings["type"]?.stringValue, types.contains(type) else { return nil }
        var result = filter(settings, in: "")
        if let plugin = result["plugin"]?.stringValue {
            guard ["obfs-local", "v2ray-plugin"].contains(plugin) else { return nil }
            if let options = result["plugin_opts"]?.stringValue { result["plugin_opts"] = .string(pluginOptions(options)) }
        }
        return result
    }

    private static func filter(_ json: JSON, in place: String) -> JSON {
        guard case let .object(fields) = json else { return json }
        var kept: [String: JSON] = [:]
        for (key, value) in fields where allowed[place]?.contains(key) == true {
            switch value {
            case let .object(inner):
                if key == "headers" { kept[key] = .object(inner.filter { $0.value.isPlain }) }
                else if allowed[key] != nil { kept[key] = filter(value, in: key) }
            case let .array(items):
                if items.allSatisfy({ $0.isScalar }) { kept[key] = value }
                else if allowed[key] != nil { kept[key] = .array(items.filter { !$0.isScalar }.map { filter($0, in: key) }) }
            default: kept[key] = value
            }
        }
        return .object(kept)
    }

    /// `tls;host=a.com;cert=/some/file` without the parts that name files.
    static func pluginOptions(_ text: String) -> String {
        let allowed: Set = ["tls", "host", "path", "mode", "mux", "obfs", "obfs-host", "obfs-uri"]
        return text.split(separator: ";").filter { allowed.contains(String($0.prefix { $0 != "=" })) }.joined(separator: ";")
    }
}

private extension JSON {
    var isScalar: Bool {
        switch self {
        case .object, .array: false
        default: true
        }
    }
    /// A value or a list of values.
    var isPlain: Bool { if case let .array(items) = self { items.allSatisfy(\.isScalar) } else { isScalar } }
}
