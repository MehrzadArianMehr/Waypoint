import Foundation
import SQLite3

/// Reads the servers that other VPN apps on this Mac have saved.
///
/// Nothing is sent anywhere or changed. For sandboxed apps macOS asks the user
/// before Waypoint may look. nekoray's format is known. Every other app gets a
/// general search for share links, subscriptions and engine configurations.
public enum AppServers {
    public struct Found: Sendable {
        public var result = ServerImport.Result()
        public var subscriptions: [String] = []
        /// Folders that exist but that macOS wouldn't open.
        public var deniedFolders = 0
        public var hasData = false
    }

    public static func read(_ app: InstalledVPN, home: URL = FileManager.default.homeDirectoryForCurrentUser) async -> Found {
        await Pinger.background { search(folders(bundleID: app.bundleID, name: app.name, home: home)) }
    }

    /// Where an app may keep its data.
    static func folders(bundleID: String, name: String, home: URL) -> [URL] {
        let library = home.appending(path: "Library")
        let names = Set([bundleID, name, name.lowercased(), name.replacingOccurrences(of: " ", with: "")]).filter { $0.count > 2 }
        var folders = names.flatMap { name in
            [library.appending(path: "Application Support/\(name)"), library.appending(path: "Preferences/\(name)"),
             library.appending(path: "Preferences/\(name).plist"), home.appending(path: ".config/\(name)"), home.appending(path: ".\(name)")]
        }
        guard bundleID.count > 4 else { return existing(folders) }
        for parent in ["Containers", "Group Containers"] {
            let children = (try? FileManager.default.contentsOfDirectory(atPath: library.appending(path: parent).path)) ?? []
            folders += children.filter { child in
                // su.ffg.happ, su.ffg.happ.tunnel and group.su.ffg.happ.
                let padded = "." + child.lowercased() + "."
                return padded.contains("." + bundleID.lowercased() + ".")
            }.map { library.appending(path: "\(parent)/\($0)") }
        }
        return existing(folders)
    }

    /// Existing places, each once. The Mac's disk usually ignores case, so two
    /// spellings can name one folder.
    private static func existing(_ urls: [URL]) -> [URL] {
        var seen = Set<String>()
        return urls.filter { url in
            guard let values = try? url.resourceValues(forKeys: [.canonicalPathKey]), let path = values.canonicalPath else { return false }
            return seen.insert(path).inserted
        }
    }

    private static let skippedFolders: Set = ["caches", "webkit", "httpstorages", "cookies", "tmp", "logs", "log", "crashes", "crashpad", "gpucache", "code cache",
                                              "saved application state", "systemdata", "dawncache", "blob_storage", "cachestorage", "autoupdate"]
    private static let skippedTypes: Set = ["png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "icns", "ttf", "otf", "woff", "woff2", "mp4", "mov", "mp3",
                                            "dylib", "so", "dat", "mmdb", "srs", "mrs", "log", "zip", "gz", "app", "js", "css", "html", "car", "metallib"]
    static let fileLimit = 8_000_000

    static func search(_ folders: [URL]) -> Found {
        var found = Found()
        var filesLeft = 3000
        for folder in folders {
            found.hasData = true
            var isFolder: ObjCBool = false
            FileManager.default.fileExists(atPath: folder.path, isDirectory: &isFolder)
            guard isFolder.boolValue else { read(folder, into: &found); continue }
            guard (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) != nil else { found.deniedFolders += 1; continue }
            // Links in containers point at the whole home folder. Not
            // following them keeps the search inside the app's own data.
            let walker = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey, .fileSizeKey, .isSymbolicLinkKey])
            while let url = walker?.nextObject() as? URL, filesLeft > 0 {
                guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .fileSizeKey, .isSymbolicLinkKey]) else { continue }
                if values.isSymbolicLink == true { continue }
                if values.isDirectory == true {
                    if skippedFolders.contains(url.lastPathComponent.lowercased()) { walker?.skipDescendants() }
                    continue
                }
                guard values.isRegularFile == true, let size = values.fileSize, (8...fileLimit).contains(size),
                      !skippedTypes.contains(url.pathExtension.lowercased()) else { continue }
                filesLeft -= 1
                read(url, into: &found)
            }
        }
        found.subscriptions = Array(Set(found.subscriptions)).sorted()
        return found
    }

    static func read(_ file: URL, into found: inout Found) {
        guard let data = try? Data(contentsOf: file, options: .mappedIfSafe), !data.isEmpty else { return }
        if data.starts(with: Data("SQLite format 3".utf8)) {
            database(file, into: &found)
        } else if data.starts(with: Data("bplist".utf8)) || file.pathExtension == "plist" {
            if let list = try? PropertyListSerialization.propertyList(from: data, format: nil) { walk(list, into: &found) }
        } else {
            text(String(decoding: data, as: UTF8.self), into: &found)
        }
    }

    // MARK: - What to look for

    static func text(_ text: String, into found: inout Found) {
        let start = text.first { !$0.isWhitespace }
        if start == "{" || start == "[", let json = try? JSONDecoder().decode(JSON.self, from: Data(text.utf8)) {
            if let server = nekoray(json) { found.result.merge(server); return }
            if let url = nekoraySubscription(json) { found.subscriptions.append(url); return }
            let configured = ServerImport.json(json)
            found.result.merge(configured)
            // Values can hold links, or whole configurations as text.
            strings(json, into: &found, depth: 0)
            return
        }
        if ShareLink.base64(text) != nil, !text.contains("://") {
            found.result.merge(ServerImport.read(text))
            return
        }
        links(text, into: &found)
    }

    private static func strings(_ json: JSON, into found: inout Found, depth: Int) {
        guard depth < 12 else { return }
        switch json {
        case let .string(value) where value.count > 10:
            if value.hasPrefix("{") || value.hasPrefix("[") { text(value, into: &found) } else { links(value, into: &found) }
        case let .array(items): items.forEach { strings($0, into: &found, depth: depth + 1) }
        case let .object(fields): fields.values.forEach { strings($0, into: &found, depth: depth + 1) }
        default: break
        }
    }

    private static func walk(_ value: Any, into found: inout Found) {
        switch value {
        case let value as String where value.count > 10: text(value, into: &found)
        case let value as Data where value.count > 10 && value.count < fileLimit:
            if value.starts(with: Data("bplist".utf8)), let list = try? PropertyListSerialization.propertyList(from: value, format: nil) { walk(list, into: &found) }
            else { text(String(decoding: value, as: UTF8.self), into: &found) }
        case let value as [Any]: value.forEach { walk($0, into: &found) }
        case let value as [String: Any]: value.values.forEach { walk($0, into: &found) }
        default: break
        }
    }

    nonisolated(unsafe) private static let linkPattern = try! Regex(
        "(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls|wireguard|wg)://[^\\s\"'<>\\\\\\x{0}-\\x{1F}\\x{FFFD}]{12,4000}", as: Substring.self)
    nonisolated(unsafe) private static let subscriptionPattern = try! Regex(
        "https?://[^\\s\"'<>\\\\\\x{0}-\\x{1F}\\x{FFFD}]{4,500}", as: Substring.self).ignoresCase()

    static func links(_ raw: String, into found: inout Found) {
        guard raw.contains("://") || raw.contains(":\\/\\/") else { return }
        let text = raw.replacingOccurrences(of: "\\/", with: "/").replacingOccurrences(of: "\\u0026", with: "&").replacingOccurrences(of: "\\u003d", with: "=")
        for match in text.matches(of: linkPattern) { found.result.read { try ShareLink.parse(String(match.output)) } }
        for match in text.matches(of: subscriptionPattern) {
            let url = String(match.output)
            // Apps are full of web addresses. Only ones that look like a
            // provider's list are worth offering.
            let lower = url.lowercased()
            if ["/sub/", "/sub?", "subscribe", "subscription", "/api/v1/client", "token="].contains(where: lower.contains), Subscription.isAddress(url) {
                found.subscriptions.append(url)
            }
        }
    }

    private static func database(_ file: URL, into found: inout Found) {
        var handle: OpaquePointer?
        // Read-only and immutable, so the other app's file and locks stay untouched.
        var address = URLComponents()
        address.scheme = "file"
        address.path = file.path
        address.queryItems = [URLQueryItem(name: "mode", value: "ro"), URLQueryItem(name: "immutable", value: "1")]
        guard let uri = address.string, sqlite3_open_v2(uri, &handle, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nil) == SQLITE_OK else { sqlite3_close(handle); return }
        defer { sqlite3_close(handle) }
        for table in rows("SELECT name FROM sqlite_master WHERE type = 'table'", handle, limit: 200).flatMap({ $0 }) {
            let name = table.replacingOccurrences(of: "\"", with: "\"\"")
            for row in rows("SELECT * FROM \"\(name)\"", handle, limit: 5000) { for value in row where value.count > 10 { text(value, into: &found) } }
        }
    }

    private static func rows(_ query: String, _ handle: OpaquePointer?, limit: Int) -> [[String]] {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, query, -1, &statement, nil) == SQLITE_OK else { return [] }
        defer { sqlite3_finalize(statement) }
        var rows: [[String]] = []
        while rows.count < limit, sqlite3_step(statement) == SQLITE_ROW {
            rows.append((0..<sqlite3_column_count(statement)).compactMap { column in
                switch sqlite3_column_type(statement, column) {
                case SQLITE_TEXT, SQLITE_BLOB:
                    guard let bytes = sqlite3_column_blob(statement, column) else { return nil }
                    return String(decoding: UnsafeRawBufferPointer(start: bytes, count: Int(sqlite3_column_bytes(statement, column))), as: UTF8.self)
                default: return nil
                }
            })
        }
        return rows
    }

    // MARK: - nekoray

    /// config/profiles/N.json: `{"type": "vless", "bean": {"addr": …}}`.
    static func nekoray(_ json: JSON) -> ServerImport.Result? {
        guard let type = json["type"]?.stringValue, let bean = json["bean"], let host = bean["addr"]?.stringValue, let port = bean["port"]?.intValue else { return nil }
        func text(_ key: String, in json: JSON? = bean) -> String? { json?[key]?.stringValue.flatMap { $0.isEmpty ? nil : $0 } }
        let stream = bean["stream"] ?? [:]
        let name = text("name") ?? ""
        var query: [String: String] = [:]
        if stream != [:] {
            query["type"] = text("net", in: stream)
            query["security"] = text("pbk", in: stream) != nil ? "reality" : text("sec", in: stream) ?? "none"
            query["path"] = text("path", in: stream)
            query["host"] = text("host", in: stream)
            query["servicename"] = text("path", in: stream)
            query["headertype"] = text("h_type", in: stream)
            query["sni"] = text("sni", in: stream)
            query["alpn"] = text("alpn", in: stream)
            query["fp"] = text("utls", in: stream)
            query["pbk"] = text("pbk", in: stream)
            query["sid"] = text("sid", in: stream)
            if stream["insecure"] == true { query["insecure"] = "1" }
            if let size = stream["ed_len"]?.intValue, size > 0 { query["path"] = (query["path"] ?? "/") + "?ed=\(size)" }
        }
        let quic = ["sni": text("sni"), "alpn": text("alpn"), "insecure": bean["allowInsecure"] == true ? "1" : nil].compactMapValues { $0 }
        var result = ServerImport.Result()
        result.read {
            switch type {
            case "vless": query["flow"] = text("flow"); return try ServerImport.build("vless", text("pass") ?? "", host, port, query, name)
            case "trojan": return try ServerImport.build("trojan", text("pass") ?? "", host, port, query, name)
            case "vmess": query["encryption"] = text("sec"); return try ServerImport.build("vmess", text("id") ?? "", host, port, query, name)
            case "shadowsocks":
                return try ServerImport.build("ss", "\(text("method") ?? ""):\(text("pass") ?? "")", host, port, ["plugin": text("plugin") ?? ""], name)
            case "hysteria2":
                let extra = ["obfs": text("obfsPassword") == nil ? nil : "salamander", "obfs-password": text("obfsPassword"), "mport": text("hopPort")].compactMapValues { $0 }
                return try ServerImport.build("hysteria2", text("password") ?? "", host, port, quic.merging(extra) { a, _ in a }, name)
            case "tuic":
                let extra = ["congestion_control": text("congestionControl"), "udp_relay_mode": text("udpRelayMode")].compactMapValues { $0 }
                return try ServerImport.build("tuic", "\(text("uuid") ?? ""):\(text("password") ?? "")", host, port, quic.merging(extra) { a, _ in a }, name)
            case "socks", "http":
                let login = text("username").map { "\($0):\(text("password") ?? "")" } ?? ""
                return try ServerImport.build(type, login, host, port, [:], name)
            default: throw LinkError.unsupported("nekoray's \(type) entry")
            }
        }
        return result
    }

    /// config/groups/N.json holds the subscription's address.
    static func nekoraySubscription(_ json: JSON) -> String? {
        guard json["bean"] == nil, json["lastup"] != nil || json["order"] != nil, let url = json["url"]?.stringValue, Subscription.isAddress(url) else { return nil }
        return url
    }
}

/// ExpressVPN keeps its servers' addresses to itself, but its own command-line
/// tool can list locations and connect to them.
public struct ExpressVPN: Sendable {
    public struct Location: Identifiable, Sendable, Equatable {
        /// The tool's own name, such as usa-new-york.
        public let id: String
        public var name: String {
            guard id != "smart" else { return "Best location" }
            let short: Set = ["usa", "uk", "uae", "dc"]
            return id.split(separator: "-").map { short.contains(String($0)) ? $0.uppercased() : $0.capitalized }.joined(separator: " ")
        }
    }

    let tool: String

    public init?(_ apps: [InstalledVPN]) {
        guard let app = apps.first(where: { $0.bundleID == "com.express.vpn" }) else { return nil }
        tool = app.path + "/Contents/MacOS/expressvpnctl"
        guard FileManager.default.isExecutableFile(atPath: tool) else { return nil }
    }

    public func locations() async -> [Location] {
        Self.parse(await Command.run(tool, ["get", "regions"]).output)
    }

    static func parse(_ output: String) -> [Location] {
        output.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && $0.allSatisfy { $0.isLowercase || $0.isNumber || $0 == "-" } }.map(Location.init)
            .sorted { $0.id == "smart" || ($1.id != "smart" && $0.name.localizedStandardCompare($1.name) == .orderedAscending) }
    }

    public func isConnected() async -> Bool {
        await Command.run(tool, ["get", "connectionstate"]).output.trimmingCharacters(in: .whitespacesAndNewlines) == "Connected"
    }

    /// Nil on success, or what went wrong.
    public func connect(to location: Location) async -> String? {
        let result = await Command.run(tool, ["connect", location.id], timeout: 60)
        guard result.status == 0 else { return result.output.trimmingCharacters(in: .whitespacesAndNewlines) }
        for _ in 0..<60 {
            if await isConnected() { return nil }
            try? await Task.sleep(for: .milliseconds(500))
        }
        return "ExpressVPN didn't connect in time. Is its app open?"
    }

    public func disconnect() async { _ = await Command.run(tool, ["disconnect"], timeout: 30) }
}
