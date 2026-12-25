import Foundation

/// Reads the .ovpn files that VPN services such as ExpressVPN offer for manual
/// setup. This is how a service with its own closed app joins a chain.
public enum OpenVPNFile {
    public static func looksLikeOne(_ text: String) -> Bool {
        text.contains("<ca>") && text.split(whereSeparator: \.isNewline).contains { $0.trimmingCharacters(in: .whitespaces).hasPrefix("remote ") }
    }

    /// Whether the file asks for the username and password the service gives
    /// for manual setup, which differ from the account's own.
    public static func needsLogin(_ text: String) -> Bool {
        text.split(whereSeparator: \.isNewline).contains { $0.trimmingCharacters(in: .whitespaces).hasPrefix("auth-user-pass") }
    }

    public static func parse(_ text: String, name: String, username: String = "", password: String = "") throws -> Server {
        var options: [String: [[String]]] = [:]
        var blocks: [String: [String]] = [:]
        var open: String?
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if let tag = open {
                if line == "</\(tag)>" { open = nil } else { blocks[tag, default: []].append(line) }
            } else if line.hasPrefix("<"), line.hasSuffix(">") {
                open = String(line.dropFirst().dropLast())
            } else if !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix(";") {
                let words = line.split(separator: " ").map(String.init)
                options[words[0], default: []].append(Array(words.dropFirst()))
            }
        }
        func value(_ key: String) -> String? { options[key]?.first?.first }

        // Files refer to other files on disk only when they come unpacked.
        // Reading those isn't Waypoint's business, so ask for the full file.
        guard open == nil, let ca = blocks["ca"], options["client"] != nil || options["tls-client"] != nil || blocks["ca"] != nil,
              value("ca") == nil, value("cert") == nil, value("key") == nil else { throw LinkError.malformed }
        if value("dev")?.hasPrefix("tap") == true { throw LinkError.unsupported("OpenVPN TAP mode") }

        let fallback = (value("proto") ?? "udp").hasPrefix("tcp") ? "tcp" : "udp"
        let remotes: [(host: String, port: Int, network: String)] = (options["remote"] ?? []).compactMap { words in
            guard let host = words.first, ShareLink.isUsableHost(host) else { return nil }
            let port = words.count > 1 ? Int(words[1]) : Int(value("port") ?? "1194")
            guard let port, (1...65535).contains(port) else { return nil }
            return (host, port, words.count > 2 ? (words[2].hasPrefix("tcp") ? "tcp" : "udp") : fallback)
        }
        guard let first = remotes.first else { throw LinkError.malformed }

        var tls: JSON = ["certificate": .strings(ca)]
        if let certificate = blocks["cert"], let key = blocks["key"] {
            tls["client_certificate"] = .strings(certificate)
            tls["client_key"] = .strings(key)
        }
        if let check = options["verify-x509-name"]?.first, let expected = check.first {
            tls["server_name"] = .string(expected.trimmingCharacters(in: CharacterSet(charactersIn: "\"'")))
            tls["server_name_type"] = .string(check.count > 1 && ["name", "name-prefix", "subject"].contains(check[1]) ? check[1] : "subject")
        }
        for (tag, type) in [("tls-auth", "tls_auth"), ("tls-crypt", "tls_crypt"), ("tls-crypt-v2", "tls_crypt_v2")] {
            guard let key = blocks[tag] else { continue }
            var wrap: JSON = ["type": .string(type), "key": .strings(key.filter { !$0.hasPrefix("#") })]
            // Some files give the direction as `tls-auth [inline] 1`.
            if type == "tls_auth", let direction = value("key-direction") ?? options["tls-auth"]?.first?.dropFirst().first { wrap["direction"] = direction == "1" ? "client" : "server" }
            tls["control_wrap"] = wrap
        }

        // Old servers mark their certificate in the Netscape way instead of the
        // one the engine checks by default.
        if let kind = value("ns-cert-type") {
            tls["ns_certificate_type"] = .string(kind)
            tls["remote_certificate_tls"] = "none"
        }

        var settings: JSON = ["type": "openvpn-client", "tls": tls, "network": .string(first.network)]
        settings["servers"] = .array(remotes.map {
            ["server": .string($0.host), "server_port": .number(Double($0.port)), "network": .string($0.network)]
        })
        if remotes.count > 1, options["remote-random"] != nil { settings["remote_random"] = true }
        let modern = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]
        var ciphers = (value("data-ciphers") ?? value("ncp-ciphers"))?.split(separator: ":").map { $0.uppercased() } ?? modern
        if let cipher = value("cipher")?.uppercased() {
            if !ciphers.contains(cipher) { ciphers.append(cipher) }
            // Older servers don't negotiate and use this one.
            settings["data_ciphers_fallback"] = .string(cipher)
        }
        settings["data_ciphers"] = .strings(ciphers)
        if let auth = value("auth") { settings["auth"] = .string(auth.uppercased()) }
        if first.network == "udp", let fragment = value("fragment").flatMap(Int.init), fragment >= 68 { settings["fragment"] = .number(Double(fragment)) }
        // Even "off" changes how packets are framed, so it can't be left out.
        if let words = options["comp-lzo"]?.first {
            let mode = words.first ?? "adaptive"
            settings["compression_lzo"] = .string(mode)
            if ["adaptive", "yes", "asym"].contains(mode) { settings["allow_compression"] = "asym" }
        }
        if let words = options["compress"]?.first {
            let mode = words.first ?? "stub"
            settings["compression"] = .string(mode)
            if mode.hasPrefix("lz4") { settings["allow_compression"] = "asym" }
        }
        if options["auth-user-pass"] != nil {
            settings["username"] = .string(username)
            settings["password"] = .string(password)
        }
        return Server(name: name, type: "openvpn-client", host: first.host, port: first.port, settings: settings)
    }
}
