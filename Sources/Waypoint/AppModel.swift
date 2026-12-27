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
    /// Subscriptions found in other apps, waiting for the user's yes.
    var foundSubscriptions: [FoundSubscription] = []

    // The connection
    private(set) var phase = Phase.off
    private(set) var connectedSince: Date?
    private(set) var currentTag: String?
    private(set) var isResponding = true
    private(set) var traffic: EngineAPI.Traffic?
    private(set) var downloadRate: Double = 0
    private(set) var uploadRate: Double = 0
    /// The settings of the connection that is on or being made.
    private(set) var connectedPreferences: Preferences?
    /// The servers it was made with, which may since have been deleted.
    private var connectedServers: [Server] = []
    /// The other VPN that this connection travels through is gone or changed.
    private(set) var hasLostOuterVPN = false

    struct FoundSubscription: Identifiable, Equatable {
        var id: String { url }
        let url: String
        let app: String
    }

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

    private var hasReportedSaving = false

    private func load() {
        guard FileManager.default.fileExists(atPath: stateFile.path) else { return }
        guard let data = try? Data(contentsOf: stateFile), let state = try? JSONDecoder().decode(SavedState.self, from: data) else {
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
        if FileManager.default.createFile(atPath: fresh.path, contents: data, attributes: [.posixPermissions: 0o600]), rename(fresh.path, stateFile.path) == 0 {
            hasReportedSaving = false
        } else if !hasReportedSaving {
            hasReportedSaving = true
            notice = Notice(title: "Your changes couldn't be saved", text: "Check that the disk has free space. Changes since then are lost when Waypoint quits.")
        }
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

    private func add(_ found: [Server], from subscription: String? = nil) -> Int {
        var seen = Set(servers.map(\.id))
        let fresh = found.filter { seen.insert($0.id).inserted }.map { var server = $0; server.subscription = subscription; return server }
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
            do { added += try await loadSubscription(subscriptions.first { $0.url == address } ?? Subscription(url: address), isNew: true) }
            catch { problems.append(error.localizedDescription) }
        }
        report(added: added, problems: problems)
    }

    private func report(added: Int, problems: [String]) {
        guard added == 0 || !problems.isEmpty else { return }
        notice = Notice(title: added > 0 ? "Added \(added) server\(added == 1 ? "" : "s")" : "Nothing was added",
                        text: problems.prefix(4).joined(separator: "\n"))
    }

    private func loadSubscription(_ subscription: Subscription, isNew: Bool = false) async throws -> Int {
        let port = phase == .on ? connectedPreferences?.port : nil
        let (updated, result) = try await subscription.load(throughPort: port, allowDirect: connectedPreferences?.hops.count ?? 0 < 2)
        // Deleted while it was loading.
        guard isNew || subscriptions.contains(where: { $0.url == subscription.url }) else { return 0 }
        // Servers the provider removed go away. When it only changed a
        // server's keys, the new one takes its place in the user's choices.
        let current = Set(result.servers.map(\.id))
        for old in servers where old.subscription == subscription.url && !current.contains(old.id) {
            let successors = result.servers.filter { $0.name == old.name }
            guard successors.count == 1 else { continue }
            if let index = preferences.hops.firstIndex(of: old.id), !preferences.hops.contains(successors[0].id) { preferences.hops[index] = successors[0].id }
            if preferences.selected == old.id { preferences.selected = successors[0].id }
        }
        servers.removeAll { $0.subscription == subscription.url && !current.contains($0.id) }
        let added = add(result.servers, from: subscription.url)
        if let index = subscriptions.firstIndex(where: { $0.url == subscription.url }) { subscriptions[index] = updated } else { subscriptions.append(updated) }
        forgetMissing()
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
        servers.removeAll { $0.subscription == subscription.url }
        forgetMissing()
        save()
    }

    func remove(_ ids: Set<String>) {
        servers.removeAll { ids.contains($0.id) }
        forgetMissing()
        save()
    }

    /// A stop of the route is never dropped here: a route that quietly became
    /// a single server would no longer hide anything. The Multi-hop page shows
    /// the gap, and connecting asks for a replacement.
    private func forgetMissing() {
        let known = Set(servers.map(\.id))
        results = results.filter { known.contains($0.key) }
        if let selected = preferences.selected, !known.contains(selected) { preferences.selected = nil }
    }

    /// Copies the servers other VPN apps have saved. Runs only on request.
    func importFromApps(_ chosen: [InstalledVPN]) async {
        isImporting = true
        defer { isImporting = false; save() }
        var added = 0, lines: [String] = [], links: [FoundSubscription] = []
        for app in chosen where app.bundleID != "com.express.vpn" && app.kind != .dns {
            let found = await AppServers.read(app)
            let count = add(found.result.servers.map { var server = $0; server.source = app.name; return server })
            added += count
            links += found.subscriptions.map { FoundSubscription(url: $0, app: app.name) }
            if count == 0, found.subscriptions.isEmpty {
                lines.append(found.deniedFolders > 0 ? "\(app.name): macOS didn't allow access to its data."
                    : found.result.servers.isEmpty ? "\(app.name): no readable servers. Copy its subscription link and paste it with Add." : "\(app.name): nothing new.")
            }
        }
        // These are web addresses out of another app's data, so nothing is
        // contacted before the user has seen them.
        var seen = Set(subscriptions.map(\.url))
        foundSubscriptions = links.filter { seen.insert($0.url).inserted }
        guard foundSubscriptions.isEmpty else { return }
        notice = Notice(title: added > 0 ? "Added \(added) server\(added == 1 ? "" : "s")" : "No new servers", text: lines.joined(separator: "\n"))
    }

    func loadFound(_ chosen: Set<String>) async {
        foundSubscriptions = []
        guard !chosen.isEmpty else { return }
        await add(text: chosen.sorted().joined(separator: "\n"))
    }

    // MARK: - Scanning

    var ranked: [Server] { Scanner.ranked(servers, by: results) }
    var best: Server? { ranked.first { results[$0.id]?.works == true } }

    func scan(_ mode: ScanMode) {
        guard scanMode == nil, let engine, !servers.isEmpty else {
            if engine == nil { report(EngineError.missing) }
            return
        }
        if phase != .off, (connectedPreferences ?? preferences).hops.count > 1 {
            notice = Notice(title: "Disconnect first", text: "Checking servers contacts each one directly, which would show them the address your route hides.")
            return
        }
        guard phase == .off || phase == .on else { return }
        scanMode = mode
        scanDone = 0
        scanTotal = 0
        scanTask = Task {
            defer { scanMode = nil; scanTask = nil }
            if phase == .off {
                await checkConnection()
                // Without internet every server would look dead.
                if let verdict = check?.verdict, [.noNetwork, .noInternet, .modemUnreachable].contains(verdict) {
                    notice = Notice(title: "No internet", text: "The servers can't be checked until this Mac is online. Your last results are kept.")
                    return
                }
            }
            // A route's later stops must never see this Mac, so they are left
            // out for as long as the route is set.
            let hidden = Set(preferences.hops.count > 1 ? Array(preferences.hops.dropFirst()) : [])
            let targets = Scanner.targets(mode, servers: servers.filter { !hidden.contains($0.id) }, results: results)
            let earlier = results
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
                if !Task.isCancelled {
                    // Everything failing at once usually means the internet
                    // dropped during the scan.
                    if !targets.contains(where: { results[$0.id]?.works == true }), phase == .off {
                        await checkConnection()
                        if let verdict = check?.verdict, verdict != .good, verdict != .unstable { results = earlier }
                    }
                    lastScan = .now
                }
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
        // While connected, show what is really in use, even after a delete.
        let known = connectedPreferences == nil ? servers : connectedServers
        if settings.hops.count > 1 { return settings.hops.compactMap { id in known.first { $0.id == id } } }
        if phase == .on { return known.filter { $0.id == currentTag } }
        if let selected = settings.selected, let server = servers.first(where: { $0.id == selected }) { return [server] }
        return best.map { [$0] } ?? []
    }

    func toggle() { phase == .off ? connect() : disconnect() }

    func connect() {
        guard phase == .off else { return }
        guard let engine else { return report(EngineError.missing) }
        guard !servers.isEmpty else { return report(ConfigError.noServers) }
        cancelScan()
        if preferences.hops.count > 1, hops.count < preferences.hops.count { return report(ConfigError.hopMissing) }
        phase = .connecting
        let settings = preferences
        connectedPreferences = settings
        connectedServers = servers
        hasLostOuterVPN = false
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
                let works = await session.api.opensTheWeb()
                try Task.checkCancellation()
                guard works else {
                    throw EngineError.failed(settings.hops.count > 1
                        ? "The route didn't get through. Try another server at one of its stops."
                        : "No server got through. Run a scan to find one that works.")
                }
                let isCovered = settings.coverage != .wholeMac ? true : await engine.answersLookups(session)
                try Task.checkCancellation()
                phase = .on
                isResponding = true
                connectedSince = .now
                watch(session)
                applyLateChanges(session, since: settings)
                if !isCovered {
                    notice = Notice(title: "Connected, but site names are exposed", text: "macOS still looks up names outside the VPN, so your internet provider can see them, and filtered sites may not open. In System Settings, open your network's details, choose DNS, and enter 8.8.8.8. Then connect again.")
                }
            } catch {
                // Cancelling ends here too, so whatever had started is stopped
                // before the next connection can begin.
                if let session { await engine.stop(session) }
                session = nil
                connectedPreferences = nil
                connectedServers = []
                phase = .off
                if !(error is CancellationError), !Task.isCancelled { report(error) }
            }
        }
    }

    /// Rules and servers picked while the connection was being made.
    private func applyLateChanges(_ session: Engine.Session, since settings: Preferences) {
        if preferences.rules != settings.rules { applyRules(session) }
        if preferences.selected != settings.selected { choose(preferences.selected) }
    }

    private func finish(_ session: Engine.Session) async {
        await engine?.stop(session)
        self.session = nil
        connectedPreferences = nil
        connectedServers = []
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
                    self.connectedServers = []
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
                    if misses >= 1, let outer = session.outerTunnel { self.hasLostOuterVPN = await LocalRoute.current()?.activeTunnel != outer }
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
        if hasLostOuterVPN { return true }
        if let currentTag, connectedServers.contains(where: { $0.id == currentTag }), !servers.contains(where: { $0.id == currentTag }) { return true }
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
        if phase == .on, let session { applyRules(session) }
        return true
    }

    private func applyRules(_ session: Engine.Session) {
        guard let engine else { return }
        do { try Config.writeRules(preferences.rules, to: engine.rulesFolder) } catch { return report(error) }
        Task {
            // The engine rereads the files within a second. Open connections
            // keep their old road until they are closed.
            try? await Task.sleep(for: .seconds(1))
            await session.api.closeConnections()
        }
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

    /// Whether a restart would interrupt something.
    var isInUse: Bool { phase != .off || scanMode != nil }

    private(set) var hasPermission = Helper.isInstalled

    /// Connecting may have just asked for it.
    func lookAtPermission() { hasPermission = Helper.isInstalled }

    func removePermission() {
        guard phase == .off else { return }
        Task {
            do { try await Helper.remove() } catch { report(error) }
            lookAtPermission()
        }
    }

    /// Quitting ends the connection. The engine's watcher also notices when
    /// Waypoint disappears without a word.
    func quit() { if let session { engine?.requestStop(session) } }

    #if DEBUG
    /// For pictures of the connected window without touching the network.
    func pretendConnected() {
        connectedServers = Array(ranked.prefix(1))
        connectedPreferences = preferences
        connectedSince = .now.addingTimeInterval(-754)
        downloadRate = 4_300_000
        uploadRate = 310_000
        phase = .on
    }
    #endif
}
