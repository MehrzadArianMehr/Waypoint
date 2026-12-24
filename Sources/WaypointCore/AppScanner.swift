import AppKit
import Foundation
import Security

/// The built-in list of VPN and proxy apps, Resources/vpn-catalog.json.
public struct Catalog: Codable, Sendable {
    public enum Kind: String, Codable, Sendable, CaseIterable {
        case service = "vpn-service", proxy = "proxy-client", client = "generic-vpn-client", mesh, corporate, dns
        case circumvention = "censorship-circumvention"

        public var label: String {
            switch self {
            case .service: "VPN service"
            case .proxy: "Proxy client"
            case .client: "VPN client"
            case .mesh: "Private network"
            case .corporate: "Work VPN"
            case .dns: "DNS service"
            case .circumvention: "Anti-filtering tool"
            }
        }
    }

    public struct App: Codable, Sendable, Equatable {
        public let name: String
        public let kind: Kind
        public let macBundleIDs: [String]
        public let macAppNames: [String]
        public let windowsExecutables: [String]
        public let protocols: [String]
        public let engine: String
    }

    /// A protocol VPN apps use, and whether Waypoint's engine speaks it.
    public struct VPNProtocol: Codable, Sendable, Equatable {
        public let name: String
        public let family: String
        public let ports: [Int]
        public let canConnect: Bool
    }

    public let apps: [App]
    public let protocols: [VPNProtocol]

    public init(apps: [App], protocols: [VPNProtocol] = []) {
        self.apps = apps
        self.protocols = protocols
    }

    public static func load(from url: URL? = Bundle.main.url(forResource: "vpn-catalog", withExtension: "json")) -> Catalog {
        guard let url, let data = try? Data(contentsOf: url), let catalog = try? JSONDecoder().decode(Catalog.self, from: data) else {
            return Catalog(apps: [])
        }
        return catalog
    }

    /// The bundle ID decides. The file name is only trusted when the catalog
    /// has no ID for that app, because names are easy to share.
    public func match(bundleID: String, fileName: String) -> App? {
        let id = bundleID.lowercased(), name = fileName.lowercased()
        return apps.first { $0.macBundleIDs.contains { $0.lowercased() == id } }
            ?? apps.first { $0.macBundleIDs.isEmpty && $0.macAppNames.contains { $0.lowercased() == name } }
    }
}

/// A VPN or proxy app on this Mac.
public struct InstalledVPN: Identifiable, Equatable, Sendable {
    public enum Evidence: Equatable, Sendable {
        case catalog
        /// macOS lets this app run a VPN tunnel.
        case tunnelPermission
        /// The app carries a known engine, such as xray.
        case engine(String)
    }

    public var id: String { path }
    public let name: String
    public let bundleID: String
    public let version: String
    public let path: String
    public let kind: Catalog.Kind
    public let protocols: [String]
    public let evidence: Evidence
    public let isRunning: Bool
}

public enum AppScanner {
    public static func scan(catalog: Catalog, ownBundleID: String? = Bundle.main.bundleIdentifier) async -> [InstalledVPN] {
        let paths = await applicationPaths()
        let running = Set(NSWorkspace.shared.runningApplications.compactMap { $0.bundleURL?.resolvingSymlinksInPath().path })
        return await Pinger.background {
            var seen = Set<String>()
            return paths.compactMap { inspect($0, catalog: catalog, running: running) }
                .filter { $0.bundleID != ownBundleID && seen.insert($0.bundleID.isEmpty ? $0.path : $0.bundleID).inserted }
                .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        }
    }

    /// The Applications folders, read directly, and everything Spotlight
    /// knows about, for apps kept elsewhere.
    static func applicationPaths() async -> [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var paths: [String] = []
        for folder in ["/Applications", "/Applications/Utilities", "/Applications/Setapp", home + "/Applications"] {
            for name in (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? [] {
                let path = folder + "/" + name
                if name.hasSuffix(".app") { paths.append(path); continue }
                // Suites keep their apps one folder down.
                guard folder == "/Applications", !name.hasPrefix("."), !["Utilities", "Setapp"].contains(name) else { continue }
                paths += ((try? FileManager.default.contentsOfDirectory(atPath: path)) ?? []).filter { $0.hasSuffix(".app") }.map { path + "/" + $0 }
            }
        }
        let query = "kMDItemContentType == 'com.apple.application-bundle'"
        let spotlight = await Command.run("/usr/bin/mdfind", [query], timeout: 8).output.split(whereSeparator: \.isNewline).map(String.init)
        let excluded = ["/System/", "/Library/Developer/", "/.Trash/", "/DerivedData/", "/Backups.backupdb/", "/Library/Caches/"]
        paths += spotlight.filter { path in
            path.hasPrefix("/") && path.components(separatedBy: ".app").count == 2 && !excluded.contains { path.contains($0) }
        }
        var seen = Set<String>()
        return paths.map { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path }.filter { seen.insert($0).inserted }
    }

    static func inspect(_ path: String, catalog: Catalog, running: Set<String>) -> InstalledVPN? {
        let url = URL(fileURLWithPath: path)
        // iPhone apps on Apple Silicon keep their bundle inside Wrapper.
        let wrapped = (try? FileManager.default.contentsOfDirectory(atPath: path + "/Wrapper"))?.first { $0.hasSuffix(".app") }
        let infoURL = wrapped.map { url.appending(path: "Wrapper/\($0)/Info.plist") } ?? url.appending(path: "Contents/Info.plist")
        guard let data = try? Data(contentsOf: infoURL),
              let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { return nil }
        let bundleID = info["CFBundleIdentifier"] as? String ?? ""
        let fileName = url.lastPathComponent
        let displayName = String(fileName.dropLast(4))
        let known = catalog.match(bundleID: bundleID, fileName: fileName)
        let evidence: InstalledVPN.Evidence
        if known != nil { evidence = .catalog }
        else if bundleID.hasPrefix("com.apple.") { return nil }
        else if hasTunnelPermission(url) { evidence = .tunnelPermission }
        else if let engine = embeddedEngine(path) { evidence = .engine(engine) }
        else { return nil }
        return InstalledVPN(
            name: known?.name ?? displayName, bundleID: bundleID, version: info["CFBundleShortVersionString"] as? String ?? "",
            path: path, kind: known?.kind ?? .client, protocols: known?.protocols ?? [], evidence: evidence, isRunning: running.contains(path)
        )
    }

    /// Apple only lets an app run a tunnel when it is signed with one of these
    /// rights. Firewalls such as Little Snitch have a different one, the
    /// content filter, and aren't VPNs.
    static func hasTunnelPermission(_ url: URL) -> Bool {
        // The tunnel itself lives in an extension. Reading a signature is slow,
        // so apps without any extension are skipped.
        let files = FileManager.default
        guard ["Contents/PlugIns", "Contents/Library/SystemExtensions", "Wrapper"].contains(where: {
            files.fileExists(atPath: url.appending(path: $0).path)
        }) else { return false }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return false }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let entitlements = (information as? [String: Any])?[kSecCodeInfoEntitlementsDict as String] as? [String: Any] else { return false }
        let providers = entitlements["com.apple.developer.networking.networkextension"] as? [String] ?? []
        return providers.contains { $0.hasPrefix("packet-tunnel-provider") || $0.hasPrefix("app-proxy-provider") }
            || entitlements["com.apple.developer.networking.vpn.api"] != nil
    }

    private static let engines = ["xray", "v2ray", "sing-box", "nekobox_core", "nekoray_core", "mihomo", "clash", "clash-meta", "openvpn",
                                  "wireguard-go", "amneziawg-go", "ss-local", "sslocal", "hysteria", "trojan", "trojan-go", "tun2socks",
                                  "naive", "tuic-client", "juicity-client", "mieru", "psiphon-tunnel-core", "warp-svc", "lightway"]

    static func embeddedEngine(_ path: String) -> String? {
        for folder in ["MacOS", "Resources", "Helpers", "Library/LoginItems", "Resources/bin", "Resources/core", "Resources/static", "Resources/extra"] {
            for name in (try? FileManager.default.contentsOfDirectory(atPath: "\(path)/Contents/\(folder)")) ?? [] {
                let lower = name.lowercased()
                // xray, xray-darwin-arm64 and expressvpn-openvpn count. xray.png doesn't.
                let padded = "-" + lower.replacingOccurrences(of: "_", with: "-") + "-"
                guard !lower.contains("."), let engine = engines.first(where: { padded.contains("-" + $0.replacingOccurrences(of: "_", with: "-") + "-") }),
                      FileManager.default.isExecutableFile(atPath: "\(path)/Contents/\(folder)/\(name)") else { continue }
                var isFolder: ObjCBool = false
                FileManager.default.fileExists(atPath: "\(path)/Contents/\(folder)/\(name)", isDirectory: &isFolder)
                if !isFolder.boolValue { return engine }
            }
        }
        return nil
    }
}
