import CryptoKit
import Foundation

public enum EngineError: LocalizedError, Equatable {
    case missing, cancelled, portBusy(Int), failed(String)

    public var errorDescription: String? {
        switch self {
        case .missing: "The connection engine is missing from this copy of Waypoint. Download the app again."
        case .cancelled: "Cancelled. The Mac's password is needed to route every app."
        case let .portBusy(port): "Port \(port) is used by another app. Close it, or choose a different port in Settings."
        case let .failed(why): why
        }
    }
}

/// Starts and stops one sing-box process.
///
/// A small shell script watches the engine for as long as it runs. It stops
/// the engine when Waypoint asks, and also when Waypoint quits or crashes, so
/// the Mac is never left with a tunnel or proxy setting that nobody controls.
/// Stopping therefore needs no second password.
public final class Engine: Sendable {
    public struct Session: Sendable {
        public let api: EngineAPI
        /// The other VPN this engine travels through, if one was on.
        public let outerTunnel: String?
        let checkName: String
        let id: String
        let folder: URL
        let stopFile: URL
    }

    /// Waypoint's own folder: servers, rules and the unprivileged engine.
    public let home: URL
    public let binary: URL
    /// Holds the Iran lists that ship with the app.
    public let lists: URL?

    static let protectedFolder = URL(fileURLWithPath: Helper.data)

    private var helper: Helper { Helper(engine: binary, lists: lists) }

    public init(home: URL, binary: URL? = nil, lists: URL? = nil) throws {
        let bundled = Bundle.main.url(forResource: "sing-box", withExtension: nil)
        let installed = ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"].map { URL(fileURLWithPath: $0) }
            .first { FileManager.default.isExecutableFile(atPath: $0.path) }
        guard let found = binary ?? bundled ?? installed else { throw EngineError.missing }
        self.binary = found
        self.home = home
        let listFolder = lists ?? Bundle.main.resourceURL
        self.lists = listFolder.flatMap { folder in
            Config.iranRuleSets.allSatisfy { FileManager.default.fileExists(atPath: folder.appending(path: $0 + ".srs").path) } ? folder : nil
        }
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // Left behind when Waypoint quit in the middle of something.
        for name in (try? FileManager.default.contentsOfDirectory(atPath: home.path)) ?? []
        where ["stop-", "check-", "config-"].contains(where: name.hasPrefix) {
            try? FileManager.default.removeItem(at: home.appending(path: name))
        }
        for folder in ["run", "scan"] { try? FileManager.default.removeItem(at: home.appending(path: folder + "/config.json")) }
    }

    public var rulesFolder: URL { home.appending(path: "rules") }

    // MARK: - Checking

    /// Removes servers the engine can't load and returns the rest. One broken
    /// server in a long subscription would otherwise stop all of them.
    public func usable(_ servers: [Server]) async throws -> (servers: [Server], rejected: [Server]) {
        var good = servers.filter { SafeSettings.clean($0.settings) != nil }
        var rejected = servers.filter { SafeSettings.clean($0.settings) == nil }
        while !good.isEmpty {
            let config = try Config.scan(servers: good, runtime: .init(apiPort: 9, secret: "", rulesFolder: rulesFolder, hasIranLists: false))
            guard let message = try await problem(with: config) else { return (good, rejected) }
            let outbounds = good.filter { !$0.isEndpoint }, endpoints = good.filter(\.isEndpoint)
            // The engine names the entry by position. The direct outbound is first.
            let bad: Server?
            if let index = Self.index(after: "endpoint", in: message) { bad = endpoints.indices.contains(index) ? endpoints[index] : nil }
            else if let index = Self.index(after: "outbound", in: message) { bad = outbounds.indices.contains(index - 1) ? outbounds[index - 1] : nil }
            else { bad = nil }
            guard let bad else {
                // The message names nobody, or the check never finished. Look
                // at each half by itself until the culprit is alone.
                guard good.count > 1 else { return ([], rejected + good) }
                try Task.checkCancellation()
                let first = try await usable(Array(good.prefix(good.count / 2)))
                let second = try await usable(Array(good.suffix(good.count - good.count / 2)))
                return (first.servers + second.servers, rejected + first.rejected + second.rejected)
            }
            good.removeAll { $0.id == bad.id }
            rejected.append(bad)
        }
        return ([], rejected)
    }

    /// Finds N in `outbound[N]` or `outbounds[N]`.
    static func index(after word: String, in message: String) -> Int? {
        guard let match = message.firstMatch(of: try! Regex("\(word)s?\\[([0-9]+)\\]", as: (Substring, Substring).self)) else { return nil }
        return Int(match.output.1)
    }

    /// Nil when the engine accepts `config`.
    func problem(with config: JSON) async throws -> String? {
        let file = home.appending(path: "check-\(UUID().uuidString).json")
        try Self.writePrivate(config.encoded(), to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        let result = await Command.run(binary.path, ["check", "--disable-color", "-D", home.path, "-c", file.path], timeout: 20)
        return result.status == 0 ? nil : Self.reason(in: result.output)
    }

    static func reason(in log: String) -> String {
        let lines = log.split(whereSeparator: \.isNewline).map(String.init)
        guard let line = lines.last(where: { $0.contains("FATAL") }) ?? lines.last else { return "The engine stopped without saying why." }
        let clean = line.replacing(try! Regex("\u{1B}\\[[0-9;]*m"), with: "")
        guard let bracket = clean.range(of: "FATAL") else { return clean }
        return clean[bracket.upperBound...].drop { $0 != " " }.trimmingCharacters(in: .whitespaces)
    }

    static func writePrivate(_ data: Data, to url: URL) throws {
        try? FileManager.default.removeItem(at: url)
        guard FileManager.default.createFile(atPath: url.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw EngineError.failed("Waypoint can't write to its own folder.")
        }
    }

    // MARK: - Starting

    /// Runs an engine that only measures servers. It may run beside a
    /// connection, whose own tunnel it must not mistake for another VPN's.
    public func startScan(_ servers: [Server], beside connection: Session? = nil) async throws -> Session {
        let outer = connection == nil ? await LocalRoute.current()?.activeTunnel : connection?.outerTunnel
        return try await start(coverage: .manual, port: nil, outerTunnel: outer) { try Config.scan(servers: servers, runtime: $0) }
    }

    /// Connects.
    public func connect(_ servers: [Server], preferences: Preferences) async throws -> Session {
        try Config.writeRules(preferences.rules, to: rulesFolder)
        return try await start(coverage: preferences.coverage, port: preferences.port, outerTunnel: await LocalRoute.current()?.activeTunnel) {
            try Config.connection(servers: servers, preferences: preferences, runtime: $0)
        }
    }

    private func start(coverage: Preferences.Coverage, port: Int?, outerTunnel: String?, build: (Config.Runtime) throws -> JSON) async throws -> Session {
        if let port, !Self.isFree(port) { throw EngineError.portBusy(port) }
        let api = EngineAPI(port: Self.freePort(), secret: UUID().uuidString)
        let runtime = Config.Runtime(apiPort: api.port, secret: api.secret, rulesFolder: rulesFolder, hasIranLists: lists != nil, outerTunnel: outerTunnel)
        let config = try build(runtime)

        let id = UUID().uuidString
        let isPrivileged = coverage == .wholeMac
        // Scans and connections can run at the same time, so each kind has
        // its own folder. The cache file inside allows only one owner.
        let folder = isPrivileged ? Self.protectedFolder : home.appending(path: port == nil ? "scan" : "run")
        if !isPrivileged {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            if let lists {
                for name in Config.iranRuleSets.map({ $0 + ".srs" }) {
                    try Data(contentsOf: lists.appending(path: name)).write(to: folder.appending(path: name), options: .atomic)
                }
            }
        }
        let data = try config.encoded()
        let configFile = home.appending(path: "config-\(id).json")
        try Self.writePrivate(data, to: configFile)
        defer { try? FileManager.default.removeItem(at: configFile) }
        let stopFile = home.appending(path: "stop-\(id)")

        if let message = try await problem(with: config, in: folder, privileged: isPrivileged) { throw EngineError.failed(message) }

        let session = Session(api: api, outerTunnel: outerTunnel, checkName: runtime.checkName, id: id, folder: folder, stopFile: stopFile)
        let process = Process(), app = "\(ProcessInfo.processInfo.processIdentifier)"
        if isPrivileged {
            try await helper.prepare()
            try Task.checkCancellation()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            process.arguments = ["-n", Helper.script, app, id]
            process.standardInput = try FileHandle(forReadingFrom: configFile)
        } else {
            process.executableURL = URL(fileURLWithPath: Self.cleanShell[0])
            process.arguments = Self.cleanShell.dropFirst() + [Self.supervisor, "waypoint", app, binary.path, configFile.path, folder.path, stopFile.path, id,
                                                               coverage == .systemProxy ? "\(port ?? 0)" : "0"]
            process.standardInput = FileHandle.nullDevice
        }
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()

        // The engine answers once its tunnel is up.
        for _ in 0..<150 {
            if await api.isUp() { return session }
            if case let .stopped(reason) = status(of: session) { throw EngineError.failed(reason) }
            if !process.isRunning { throw EngineError.failed("The engine stopped before it was ready.") }
            if Task.isCancelled { break }
            try? await Task.sleep(for: .milliseconds(200))
        }
        await stop(session)
        throw Task.isCancelled ? CancellationError() : EngineError.failed("The engine took too long to start.")
    }

    /// Checks beside the lists, which the config names by file only.
    private func problem(with config: JSON, in folder: URL, privileged: Bool) async throws -> String? {
        let file = home.appending(path: "check-\(UUID().uuidString).json")
        try Self.writePrivate(config.encoded(), to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        let place = privileged ? (lists ?? home) : folder
        let result = await Command.run(binary.path, ["check", "--disable-color", "-D", place.path, "-c", file.path], timeout: 60)
        return result.status == 0 ? nil : Self.reason(in: result.output)
    }

    /// Whether the Mac's own name lookups reach the engine. When they don't,
    /// the internet provider sees every site's name and can answer falsely.
    public func answersLookups(_ session: Session) async -> Bool {
        for attempt in 0..<8 {
            if attempt > 0 { try? await Task.sleep(for: .milliseconds(500)) }
            if Task.isCancelled { return false }
            // A new name each time, because macOS remembers failures. The
            // engine answers for everything under the session's name.
            if let address = await Pinger.resolve("t\(attempt).\(session.checkName)", port: 53),
               address.withUnsafeBytes({ Int32($0.loadUnaligned(as: sockaddr.self).sa_family) }) == AF_INET,
               address.withUnsafeBytes({ $0.loadUnaligned(as: sockaddr_in.self).sin_addr.s_addr }) == inet_addr(Config.tunnelDNS) { return true }
        }
        return false
    }

    // MARK: - Running and stopping

    public enum Status: Equatable, Sendable { case running, stopped(String) }

    public func status(of session: Session) -> Status {
        guard let text = try? String(contentsOf: session.folder.appending(path: "status"), encoding: .utf8) else { return .running }
        let words = text.split(whereSeparator: \.isWhitespace).map(String.init)
        guard words.count >= 2, words[0] == session.id, words[1] != "running" else { return .running }
        return .stopped(Self.reason(in: log(of: session)))
    }

    public func log(of session: Session) -> String {
        (try? String(contentsOf: session.folder.appending(path: "engine.log"), encoding: .utf8)) ?? ""
    }

    public func stop(_ session: Session) async {
        requestStop(session)
        // In its own task, because a cancelled one doesn't wait: the request
        // would be withdrawn before the watcher had seen it.
        await Task.detached { [self] in
            for _ in 0..<80 {
                if status(of: session) != .running {
                    try? FileManager.default.removeItem(at: session.stopFile)
                    return
                }
                try? await Task.sleep(for: .milliseconds(100))
            }
        }.value
    }

    /// Asks without waiting, for when the app is quitting.
    public func requestStop(_ session: Session) {
        FileManager.default.createFile(atPath: session.stopFile.path, contents: Data())
    }

    /// Runs the engine with the user's own rights.
    static let supervisor = #"""
    set -u
    umask 077
    app=$1 engine=("$2") folder=$4 stop=$5 id=$6 proxy=$7
    echo "$id running" > "$folder/status"
    /bin/cp "$3" "$folder/config.json" || { echo "$id failed" > "$folder/status"; exit 1; }
    log="$folder/engine.log"
    : > "$log"
    tunnel=no

    """# + watch

    /// Runs `engine` until Waypoint asks to stop or is gone, then cleans up.
    /// The end of both scripts: this one, and the one that `Helper` installs.
    ///
    /// sing-box's command-line engine doesn't set the Mac's DNS, so the script
    /// does while the tunnel is up. Without that, lookups go to the router.
    static let watch = #"""
    names() { printf "$1" | /usr/sbin/scutil > /dev/null; /usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder 2> /dev/null; }
    asked=no
    trap 'asked=yes' TERM INT HUP
    "${engine[@]}" run --disable-color -D "$folder" -c "$folder/config.json" >> "$log" 2>&1 < /dev/null &
    child=$!
    while kill -0 "$child" 2> /dev/null; do
      if [ "$asked" = yes ] || [ -e "$stop" ] || ! kill -0 "$app" 2> /dev/null; then
        kill -TERM "$child"
        tries=0
        while kill -0 "$child" 2> /dev/null && [ "$tries" -lt 40 ]; do sleep 0.1; tries=$((tries + 1)); done
        kill -KILL "$child" 2> /dev/null
        break
      fi
      if [ "$tunnel" = starting ] && /sbin/ifconfig | /usr/bin/grep -q 'inet 172\.18\.0\.1 '; then
        tunnel=up
        names 'd.init\nd.add ServerAddresses * 172.18.0.2\nd.add SupplementalMatchDomains * ""\nset State:/Network/Service/com.mehrzadarianmehr.waypoint/DNS\nquit\n'
      fi
      [ "$(/usr/bin/stat -f %z "$log")" -gt 4000000 ] && : > "$log"
      sleep 0.3
    done
    wait "$child"
    code=$?
    [ "$tunnel" = up ] && names 'remove State:/Network/Service/com.mehrzadarianmehr.waypoint/DNS\nquit\n'
    # Emptied and not deleted: passwords must not stay behind.
    : > "$folder/config.json"
    # A killed engine can't undo its proxy setting, so do it here. Only
    # settings that point at Waypoint's own port are touched.
    if [ "$proxy" != 0 ]; then
      /usr/sbin/networksetup -listallnetworkservices | /usr/bin/tail -n +2 | while IFS= read -r service; do
        service=${service#\*}
        for kind in webproxy securewebproxy socksfirewallproxy; do
          current=$(/usr/sbin/networksetup "-get$kind" "$service" 2> /dev/null)
          case "$current" in *"Enabled: Yes"*"Server: 127.0.0.1"*"Port: $proxy"*) /usr/sbin/networksetup "-set${kind}state" "$service" off ;; esac
        done
      done
    fi
    echo "$id exit-$code" > "$folder/status"
    """#

    /// Starts the script without the user's environment, which could name a
    /// file that every new shell runs first.
    static let cleanShell = ["/usr/bin/env", "-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "/bin/bash", "--noprofile", "--norc", "-p", "-c"]

    // MARK: - Ports

    static func bind(_ port: Int) -> Int? {
        let handle = socket(AF_INET, SOCK_STREAM, 0)
        guard handle >= 0 else { return nil }
        defer { close(handle) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        // A port that a closed connection still holds counts as free.
        var reuse: Int32 = 1
        setsockopt(handle, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        return withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                guard Darwin.bind(handle, $0, size) == 0, getsockname(handle, $0, &size) == 0 else { return nil }
                return Int(in_port_t(bigEndian: UnsafeRawPointer($0).loadUnaligned(as: sockaddr_in.self).sin_port))
            }
        }
    }

    public static func isFree(_ port: Int) -> Bool { bind(port) != nil }
    static func freePort() -> Int { bind(0) ?? 19090 }
}

extension SHA256.Digest {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
