import AppKit
import Network
import Observation
import WaypointCore

/// What Waypoint remembers between launches. The file holds server passwords,
/// so only this user can read it.
struct SavedState: Codable {
    var servers: [Server] = []
    var subscriptions: [Subscription] = []
    var preferences = Preferences()
    var results: [String: ScanResult] = [:]
    var lastScan: Date?
}

@MainActor @Observable
final class AppModel {
    enum Phase: Equatable { case off, connecting, on, stopping }

    // Saved
    private(set) var servers: [Server] = []
    private(set) var subscriptions: [Subscription] = []
    private(set) var results: [String: ScanResult] = [:]
    private(set) var lastScan: Date?
    var preferences = Preferences() { didSet { if preferences != oldValue { save() } } }

    // This Mac
    let catalog = Catalog.load()
    private(set) var apps: [InstalledVPN] = []
    private(set) var isLookingForApps = false
    private(set) var check: ConnectionCheck?
    private(set) var isChecking = false
    private(set) var expressLocations: [ExpressVPN.Location] = []
    private(set) var expressMessage: String?

    // Work in progress
    private(set) var scanMode: ScanMode?
    private(set) var scanDone = 0
    private(set) var scanTotal = 0
    private(set) var isImporting = false
    var notice: Notice?

    // The connection
    private(set) var phase = Phase.off
    private(set) var connectedSince: Date?
    private(set) var currentTag: String?
    private(set) var isResponding = true
    private(set) var traffic: EngineAPI.Traffic?
    private(set) var downloadRate: Double = 0
    private(set) var uploadRate: Double = 0
    private(set) var connectedPreferences: Preferences?

    struct Notice: Identifiable, Equatable {
        let id = UUID()
        let title: String
        let text: String
    }

    private let home: URL
    private let engine: Engine?
    private var session: Engine.Session?
    private var scanTask: Task<Void, Never>?
    private var connectTask: Task<Void, Never>?
    private var watchTask: Task<Void, Never>?
    private var pathMonitor: NWPathMonitor?

    init() {
        // The variable lets a test run use its own folder.
        home = ProcessInfo.processInfo.environment["WAYPOINT_HOME"].map { URL(fileURLWithPath: $0) }
            ?? URL.applicationSupportDirectory.appending(path: "Waypoint")
        engine = try? Engine(home: home)
        load()
    }

    // MARK: - Saving

    private var stateFile: URL { home.appending(path: "state.json") }

    private func load() {
        guard let data = try? Data(contentsOf: stateFile) else { return }
        guard let state = try? JSONDecoder().decode(SavedState.self, from: data) else {
            // Keep the file: it may be the only copy of somebody's servers.
            try? FileManager.default.moveItem(at: stateFile, to: home.appending(path: "state-unreadable-\(Int(Date.now.timeIntervalSince1970)).json"))
            notice = Notice(title: "Saved servers couldn't be read", text: "Waypoint kept the old file in its folder and started fresh.")
            return
        }
        servers = state.servers
        subscriptions = state.subscriptions
        results = state.results
        lastScan = state.lastScan
        preferences = state.preferences
    }

    private func save() {
        let state = SavedState(servers: servers, subscriptions: subscriptions, preferences: preferences, results: results, lastScan: lastScan)
        guard let data = try? JSONEncoder().encode(state) else { return }
        // Write beside the file, then swap, so a crash can't leave half of it.
        let fresh = home.appending(path: "state.new")
        try? FileManager.default.removeItem(at: fresh)
        guard FileManager.default.createFile(atPath: fresh.path, contents: data, attributes: [.posixPermissions: 0o600]) else { return }
        _ = rename(fresh.path, stateFile.path)
    }

    // MARK: - First look at the Mac

    func start() {
        guard pathMonitor == nil else { return }
        Task { await findApps() }
        Task {
            await checkConnection()
            scanAfterCheck()
        }
        let monitor = NWPathMonitor()
        var isFirst = true
        monitor.pathUpdateHandler = { [weak self] _ in
            MainActor.assumeIsolated {
                // The monitor reports once on start, which start() covers.
                if isFirst { isFirst = false; return }
                guard let self, self.phase == .off, self.scanMode == nil else { return }
                Task { await self.checkConnection() }
            }
        }
        monitor.start(queue: .main)
        pathMonitor = monitor
    }

    /// With the modem and the internet confirmed, the servers come next: the
    /// best ones when there is an earlier scan, or all of them the first time.
    private func scanAfterCheck() {
        guard phase == .off, scanMode == nil, !servers.isEmpty, let verdict = check?.verdict, [.good, .unstable, .blockedByActiveVPN].contains(verdict) else { return }
        // A route exists to keep its later stops from seeing this Mac.
        guard preferences.hops.count < 2 else { return }
        if let lastScan, lastScan.timeIntervalSinceNow > -600 { return }
        scan(best == nil ? .advanced : .quick)
    }

    func findApps() async {
        guard !isLookingForApps else { return }
        isLookingForApps = true
        apps = await AppScanner.scan(catalog: catalog)
        isLookingForApps = false
        if let express = ExpressVPN(apps) { expressLocations = await express.locations() }
    }

    func checkConnection() async {
        guard !isChecking else { return }
        isChecking = true
        check = nil
        let result = await ConnectionCheck.run { [weak self] step in await self?.show(step) }
        check = result
        isChecking = false
    }

    private func show(_ step: ConnectionCheck) { check = step }

    /// The VPN app whose tunnel is on, as well as Waypoint can tell.
    var activeVPNName: String? {
        guard phase == .off, check?.route?.activeTunnel != nil else { return nil }
        let running = apps.filter { $0.isRunning && $0.kind != .dns }
        return running.count == 1 ? running[0].name : "Another VPN"
    }

    // MARK: - Adding servers

    private func add(_ found: [Server]) -> Int {
        let known = Set(servers.map(\.id))
        var seen = known
        let fresh = found.filter { seen.insert($0.id).inserted }
        servers += fresh
        return fresh.count
    }

    /// Accepts links, files' contents and subscription addresses.
    func add(text: String, name: String = "", username: String = "", password: String = "") async {
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let addresses = lines.filter(Subscription.isAddress)
        isImporting = true
        defer { isImporting = false; save() }
        var added = 0, problems: [String] = []
        if addresses.count < lines.count {
            let result = ServerImport.read(text, name: name, username: username, password: password)
            added += add(result.servers)
            problems += Array(Set(result.skipped))
            if result.servers.isEmpty && result.skipped.isEmpty && addresses.isEmpty { problems.append("No servers were found in that text.") }
            else if added == 0 && !result.servers.isEmpty { problems.append("You already have these servers.") }
        }
        for address in addresses {
            do { added += try await loadSubscription(subscriptions.first { $0.url == address } ?? Subscription(url: address)) }
            catch { problems.append(error.localizedDescription) }
        }
        report(added: added, problems: problems)
    }

    private func report(added: Int, problems: [String]) {
        guard added == 0 || !problems.isEmpty else { return }
        notice = Notice(title: added > 0 ? "Added \(added) server\(added == 1 ? "" : "s")" : "Nothing was added",
                        text: problems.prefix(4).joined(separator: "\n"))
    }

    private func loadSubscription(_ subscription: Subscription) async throws -> Int {
        let port = phase == .on ? connectedPreferences?.port : nil
        let (updated, result) = try await subscription.load(throughPort: port)
        // Servers the provider removed go away. Their scan results stay, in
        // case they come back.
        let current = Set(result.servers.map(\.id))
        servers.removeAll { $0.source == subscription.name && !current.contains($0.id) }
        let added = add(result.servers)
        subscriptions.removeAll { $0.url == subscription.url }
        subscriptions.append(updated)
        return added
    }

    func refreshSubscriptions() async {
        isImporting = true
        defer { isImporting = false; save() }
        var problems: [String] = []
        for subscription in subscriptions {
            do { _ = try await loadSubscription(subscription) } catch { problems.append("\(subscription.name): \(error.localizedDescription)") }
        }
        if !problems.isEmpty { report(added: 0, problems: problems) }
    }

    func remove(_ subscription: Subscription) {
        subscriptions.removeAll { $0.url == subscription.url }
        servers.removeAll { $0.source == subscription.name }
        dropMissingChoices()
    }

    func remove(_ ids: Set<String>) {
        servers.removeAll { ids.contains($0.id) }
        dropMissingChoices()
    }

    private func dropMissingChoices() {
        let known = Set(servers.map(\.id))
        results = results.filter { known.contains($0.key) }
        preferences.hops.removeAll { !known.contains($0) }
        if let selected = preferences.selected, !known.contains(selected) { preferences.selected = nil }
        save()
    }

    /// Copies the servers other VPN apps have saved. Runs only on request.
    func importFromApps(_ chosen: [InstalledVPN]) async {
        isImporting = true
        defer { isImporting = false; save() }
        var added = 0, lines: [String] = [], links: [String] = []
        for app in chosen where app.bundleID != "com.express.vpn" && app.kind != .dns {
            let found = await AppServers.read(app)
            let count = add(found.result.servers.map { var server = $0; server.source = app.name; return server })
            added += count
            links += found.subscriptions
            if count == 0, found.subscriptions.isEmpty {
                lines.append(found.deniedFolders > 0 ? "\(app.name): macOS didn't allow access to its data."
                    : found.result.servers.isEmpty ? "\(app.name): no readable servers. Copy its subscription link and paste it with Add." : "\(app.name): nothing new.")
            }
        }
        for link in Set(links) where !subscriptions.contains(where: { $0.url == link }) {
            if let count = try? await loadSubscription(Subscription(url: link)) { added += count }
        }
        notice = Notice(title: added > 0 ? "Added \(added) server\(added == 1 ? "" : "s")" : "No new servers", text: lines.joined(separator: "\n"))
    }

    // MARK: - Scanning

    var ranked: [Server] { Scanner.ranked(servers, by: results) }
    var best: Server? { ranked.first { results[$0.id]?.works == true } }

    func scan(_ mode: ScanMode) {
        guard scanMode == nil, let engine, !servers.isEmpty else {
            if engine == nil { report(EngineError.missing) }
            return
        }
        if phase != .off, connectedPreferences?.hops.count ?? 0 > 1 {
            notice = Notice(title: "Disconnect first", text: "Checking servers contacts each one directly, which would show them the address your route hides.")
            return
        }
        scanMode = mode
        scanDone = 0
        scanTotal = 0
        scanTask = Task {
            defer { scanMode = nil; scanTask = nil }
            if phase == .off { await checkConnection() }
            let targets = Scanner.targets(mode, servers: servers, results: results)
            scanTotal = targets.count
            do {
                let (usable, rejected) = try await engine.usable(targets)
                if !usable.isEmpty {
                    // Its own engine, because the connection's knows only some
                    // of the servers.
                    let scan = try await engine.startScan(usable, beside: session)
                    let interface = scan.outerTunnel == nil ? await LocalRoute.current()?.interface : scan.outerTunnel
                    await Scanner.run(usable, interface: interface, tryRequest: { await scan.api.delay(of: $0.id) }) { [weak self] in await self?.record($0) }
                    await engine.stop(scan)
                }
                for server in rejected {
                    results[server.id] = ScanResult(serverID: server.id, date: .now, ping: Ping(method: .tcp, sent: 0, times: []), throughServer: nil, wasTried: true)
                    scanDone += 1
                }
                if !Task.isCancelled { lastScan = .now }
            } catch is CancellationError {} catch { report(error) }
            save()
        }
    }

    private func record(_ result: ScanResult) {
        results[result.serverID] = result
        scanDone += 1
    }

    func cancelScan() { scanTask?.cancel() }

    // MARK: - Connecting

    var hops: [Server] { preferences.hops.compactMap { id in servers.first { $0.id == id } } }

    /// The stops of the route in use, or the one Connect would use.
    var routeServers: [Server] {
        let settings = connectedPreferences ?? preferences
        if settings.hops.count > 1 { return settings.hops.compactMap { id in servers.first { $0.id == id } } }
        if phase == .on, let currentTag, let server = servers.first(where: { $0.id == currentTag }) { return [server] }
        if let selected = settings.selected, let server = servers.first(where: { $0.id == selected }) { return [server] }
        return best.map { [$0] } ?? []
    }

    func toggle() { phase == .off ? connect() : disconnect() }

    func connect() {
        guard phase == .off else { return }
        guard let engine else { return report(EngineError.missing) }
        guard !servers.isEmpty else { return report(ConfigError.noServers) }
        cancelScan()
        phase = .connecting
        let settings = preferences
        connectTask = Task {
            do {
                // Dead servers only slow the automatic choice down.
                var pool = servers
                if settings.hops.count < 2 {
                    let working = ranked.filter { results[$0.id]?.works != false }
                    if !working.isEmpty { pool = Array(working.prefix(40)) }
                    if let selected = servers.first(where: { $0.id == settings.selected }), !pool.contains(selected) { pool.append(selected) }
                }
                pool = try await engine.usable(settings.hops.count > 1 ? settings.hops.compactMap { id in servers.first { $0.id == id } } : pool).servers
                let session = try await engine.connect(pool, preferences: settings)
                self.session = session
                connectedPreferences = settings
                let works = await session.api.opensTheWeb()
                try Task.checkCancellation()
                guard works else {
                    throw EngineError.failed(settings.hops.count > 1
                        ? "The route didn't get through. Try another server at one of its stops."
                        : "No server got through. Run a scan to find one that works.")
                }
                phase = .on
                isResponding = true
                connectedSince = .now
                watch(session)
            } catch {
                // Cancelling ends here too, so whatever had started is stopped
                // before the next connection can begin.
                if let session { await engine.stop(session) }
                session = nil
                connectedPreferences = nil
                phase = .off
                if !(error is CancellationError), !Task.isCancelled { report(error) }
            }
        }
    }

    private func finish(_ session: Engine.Session) async {
        await engine?.stop(session)
        self.session = nil
        connectedPreferences = nil
        phase = .off
    }

    func disconnect() {
        guard phase == .on || phase == .connecting else { return }
        let wasOn = phase == .on
        phase = .stopping
        guard wasOn, let session else { connectTask?.cancel(); return }
        watchTask?.cancel()
        Task { await finish(session); clearLive(); await checkConnection() }
    }

    private func clearLive() {
        traffic = nil
        currentTag = nil
        connectedSince = nil
        downloadRate = 0
        uploadRate = 0
    }

    private func watch(_ session: Engine.Session) {
        watchTask = Task { [weak self] in
            var lastTotals: (Int64, Int64, ContinuousClock.Instant)?
            var round = 0, misses = 0
            while !Task.isCancelled, let self, let engine = self.engine {
                if case let .stopped(reason) = engine.status(of: session) {
                    guard self.phase == .on else { return }
                    self.phase = .off
                    self.session = nil
                    self.connectedPreferences = nil
                    self.clearLive()
                    self.notice = Notice(title: "The VPN stopped", text: "Your traffic no longer goes through it.\n\(reason)")
                    return
                }
                if let traffic = await session.api.traffic() {
                    let now = ContinuousClock.now
                    if let (down, up, time) = lastTotals {
                        let seconds = max(0.1, Double((now - time).components.seconds) + Double((now - time).components.attoseconds) / 1e18)
                        self.downloadRate = max(0, Double(traffic.downloadTotal - down) / seconds)
                        self.uploadRate = max(0, Double(traffic.uploadTotal - up) / seconds)
                    }
                    lastTotals = (traffic.downloadTotal, traffic.uploadTotal, now)
                    self.traffic = traffic
                }
                self.currentTag = await session.api.current()
                // Every quarter minute, make sure the route still works. After
                // two misses, look for a better server right away.
                if round % 10 == 9 {
                    misses = await session.api.delay(of: Config.vpnGroup) == nil ? misses + 1 : 0
                    if Task.isCancelled { return }
                    self.isResponding = misses < 2
                    if misses >= 2, self.connectedPreferences?.hops.count ?? 0 < 2 { await session.api.refreshBest() }
                }
                round += 1
                try? await Task.sleep(for: .milliseconds(1500))
            }
        }
    }

    /// Picks a server, or the automatic choice, and switches at once when
    /// connected.
    func choose(_ id: String?) {
        preferences.selected = id
        guard phase == .on, let session, connectedPreferences?.hops.count ?? 0 < 2 else { return }
        Task {
            if await session.api.select(id ?? Config.bestGroup) {
                connectedPreferences?.selected = id
                currentTag = await session.api.current()
            } else {
                notice = Notice(title: "Reconnect to use this server", text: "It wasn't part of the current connection.")
            }
        }
    }

    /// Whether some changed settings wait for the next connection.
    var needsReconnect: Bool {
        guard phase == .on, var used = connectedPreferences else { return false }
        used.rules = preferences.rules
        used.selected = preferences.selected
        return used != preferences
    }

    func reconnect() {
        guard phase == .on, let session else { return }
        watchTask?.cancel()
        phase = .stopping
        Task { await finish(session); clearLive(); connect() }
    }

    // MARK: - Sites

    func setRule(_ site: String, _ action: SiteRule.Action?) -> Bool {
        guard let clean = SiteRule.clean(site) else { return false }
        preferences.rules.removeAll { $0.site == clean }
        if let action, let rule = SiteRule(site: clean, action: action) { preferences.rules.append(rule) }
        guard let engine, phase == .on, let session else { return true }
        try? Config.writeRules(preferences.rules, to: engine.rulesFolder)
        Task {
            // The engine rereads the files within a second. Open connections
            // keep their old road until they are closed.
            try? await Task.sleep(for: .seconds(1))
            await session.api.closeConnections()
        }
        return true
    }

    // MARK: - ExpressVPN

    func connectExpress(_ location: ExpressVPN.Location) {
        guard let express = ExpressVPN(apps) else { return }
        expressMessage = "Connecting to \(location.name)…"
        Task {
            expressMessage = await express.connect(to: location) ?? "Connected to \(location.name)"
            await checkConnection()
        }
    }

    func disconnectExpress() {
        guard let express = ExpressVPN(apps) else { return }
        expressMessage = "Disconnecting…"
        Task { await express.disconnect(); expressMessage = nil; await checkConnection() }
    }

    // MARK: -

    private func report(_ error: any Error) {
        if error as? EngineError == .cancelled { return }
        notice = Notice(title: "That didn't work", text: error.localizedDescription)
    }

    /// Quitting ends the connection. The engine's watcher also notices when
    /// Waypoint disappears without a word.
    func quit() { if let session { engine?.requestStop(session) } }
}
