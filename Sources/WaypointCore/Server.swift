import CryptoKit
import Foundation

/// One server Waypoint can dial through sing-box.
public struct Server: Codable, Identifiable, Equatable, Sendable {
    /// Derived from the settings, so the same server found in two apps is one
    /// server, and scan history survives a new import. Also the sing-box tag.
    public let id: String
    public var name: String
    public let type: String
    public let host: String
    public let port: Int
    /// The sing-box outbound, or endpoint for WireGuard and OpenVPN, without
    /// its tag.
    /// Holds credentials: never log or display it.
    public let settings: JSON
    /// Where it came from: an app's name, a subscription's name or "Added by you".
    public var source: String
    /// The address of the subscription that lists it, if one does. Names can
    /// repeat, so this decides what an update may remove.
    public var subscription: String?

    public init(name: String, type: String, host: String, port: Int, settings: JSON, source: String = "Added by you") {
        let canonical = (try? settings.encoded(pretty: false)) ?? Data()
        id = "s" + SHA256.hash(data: canonical).prefix(8).map { String(format: "%02x", $0) }.joined()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        self.name = String((trimmed.isEmpty ? host : trimmed).prefix(120))
        self.type = type
        self.host = host
        self.port = port
        self.settings = settings
        self.source = source
    }

    public var isEndpoint: Bool { ["wireguard", "openvpn-client"].contains(type) }

    /// These run over UDP, so a TCP connection to the port proves nothing.
    public var usesUDP: Bool {
        ["hysteria2", "tuic", "wireguard"].contains(type) || (type == "openvpn-client" && settings["network"] == "udp")
    }

    /// The link told the client to skip certificate checks.
    public var skipsCertificateCheck: Bool { settings["tls"]?["insecure"] == true }

    public var protocolName: String {
        switch type {
        case "vless": settings["tls"]?["reality"] != nil ? "VLESS Reality" : "VLESS"
        case "vmess": "VMess"
        case "trojan": "Trojan"
        case "shadowsocks": "Shadowsocks"
        case "hysteria2": "Hysteria2"
        case "tuic": "TUIC"
        case "anytls": "AnyTLS"
        case "wireguard": "WireGuard"
        case "openvpn-client": "OpenVPN"
        case "socks": "SOCKS5"
        case "http": "HTTP"
        default: type.uppercased()
        }
    }

    public var endpoint: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
}
