import SwiftUI
import UniformTypeIdentifiers
import WaypointCore

extension ScanResult.Quality {
    var label: String {
        switch self {
        case .excellent: "Excellent"
        case .good: "Good"
        case .fair: "Fair"
        case .poor: "Poor"
        case .dead: "No answer"
        }
    }

    var color: Color {
        switch self {
        case .excellent, .good: .green
        case .fair: .yellow
        case .poor: .orange
        case .dead: .red
        }
    }

    /// Bars out of four, so the rating doesn't depend on color alone.
    var strength: Double {
        switch self {
        case .excellent: 1
        case .good: 0.7
        case .fair: 0.45
        case .poor: 0.2
        case .dead: 0
        }
    }
}

/// An explanation under a section, on as many lines as it needs.
struct Note: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.leading).lineLimit(nil)
            .fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 6)
    }
}

struct ListTitle: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { Text(text).font(.heading).padding(.top, Measure.tight).padding(.leading, Measure.gap).listRowSeparator(.hidden).selectionDisabled().accessibilityAddTraits(.isHeader) }
}

struct ServerRow: View {
    let server: Server
    let result: ScanResult?
    var isChosen = false

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: result?.quality == .dead ? "xmark" : "cellularbars", variableValue: result?.quality.strength ?? 0)
                .foregroundStyle(result?.quality.color ?? .secondary).frame(width: 22)
                .help(result?.quality.label ?? "Not scanned yet")
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(server.name).lineLimit(1)
                    if server.skipsCertificateCheck {
                        Image(systemName: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange)
                            .help("This server's link turns off the check that proves you reached the real server.")
                    }
                }
                Text("\(server.protocolName) · \(server.source)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            if let result, let loss = lossText(result) { Text(loss).font(.callout).foregroundStyle(.orange).help("Lost packets") }
            Text(timeText).monospacedDigit().foregroundStyle(result?.works == true ? .primary : .secondary).help("Time for a small web request through this server")
            Image(systemName: "checkmark").foregroundStyle(Color.accentColor).opacity(isChosen ? 1 : 0).frame(width: 16)
        }
        .padding(.vertical, 4).contentShape(.rect)
        .accessibilityElement(children: .combine).accessibilityAddTraits(isChosen ? .isSelected : [])
    }

    private var timeText: String {
        guard let result else { return "—" }
        guard result.works, let time = result.throughServer ?? result.ping.median else { return result.quality.label }
        return "\(Int(time.rounded())) ms"
    }

    private func lossText(_ result: ScanResult) -> String? {
        guard result.works, result.ping.isReachable, result.ping.loss > 0 else { return nil }
        return "\(Int((result.ping.loss * 100).rounded()))% lost"
    }
}

// MARK: - Servers

struct ServersPage: View {
    @Environment(AppModel.self) private var model
    @State private var search = ""
    @State private var selection: Set<String> = []
    @State private var isAdding = false

    private var shown: [Server] {
        search.isEmpty ? model.ranked : model.ranked.filter { ($0.name + " " + $0.source + " " + $0.protocolName).localizedCaseInsensitiveContains(search) }
    }

    var body: some View {
        Group {
            if model.servers.isEmpty {
                ContentUnavailableView {
                    Label("No servers yet", systemImage: "server.rack")
                } description: {
                    Text("Paste a link or subscription from your provider, or copy the servers your other VPN apps already have.")
                } actions: {
                    Button("Add Servers") { isAdding = true }.buttonStyle(.borderedProminent)
                    if !importable.isEmpty { Button("Copy from \(importable.map(\.name).formatted(.list(type: .and)))") { Task { await model.importFromApps(importable) } }.disabled(model.isImporting) }
                }
            } else {
                List(selection: $selection) {
                    if !model.subscriptions.isEmpty {
                        Section {
                            ListTitle("Subscriptions")
                            ForEach(model.subscriptions) { SubscriptionRow(subscription: $0).padding(.horizontal, Measure.gap).padding(.vertical, 4).card().listRowSeparator(.hidden) }
                        }
                    }
                    Section {
                        ListTitle("Best first")
                        ForEach(shown) { server in
                            ServerRow(server: server, result: model.results[server.id], isChosen: model.preferences.selected == server.id)
                                .padding(.horizontal, Measure.gap).padding(.vertical, 6).card()
                                .overlay { if selection.contains(server.id) { RoundedRectangle(cornerRadius: Measure.card, style: .continuous).strokeBorder(Look.accent, lineWidth: 2) } }
                                .background(OwnSelection()).listRowSeparator(.hidden).tag(server.id)
                        }
                    }
                }
                .contextMenu(forSelectionType: String.self) { ids in
                    if ids.count == 1, let id = ids.first {
                        Button("Use This Server") { model.choose(id) }
                        Button("Add to Multi-hop Route") { if !model.preferences.hops.contains(id) { model.preferences.hops.append(id) } }
                        Divider()
                    }
                    if !ids.isEmpty { Button("Delete", role: .destructive) { model.remove(ids); selection = [] } }
                } primaryAction: { ids in if let id = ids.first { model.choose(id) } }
                .scrollContentBackground(.hidden)
                .searchable(text: $search, prompt: "Name, country or protocol")
            }
        }
        .toolbar {
            if model.isImporting { ProgressView().controlSize(.small) }
            if let _ = model.scanMode {
                Button("Stop Scan (\(model.scanDone) of \(model.scanTotal))", systemImage: "stop.fill") { model.cancelScan() }.labelStyle(.titleAndIcon)
            } else if !model.servers.isEmpty {
                Menu("Scan", systemImage: "scope") {
                    Button("Quick: the best \(Scanner.quickCount) from last time") { model.scan(.quick) }.disabled(model.best == nil)
                    Button("Advanced: all \(model.servers.count) servers") { model.scan(.advanced) }
                }
            }
            if model.preferences.selected != nil { Button("Choose Automatically", systemImage: "wand.and.stars") { model.choose(nil) }.help("Always use the fastest server") }
            Button("Add Servers", systemImage: "plus") { isAdding = true }
        }
        .sheet(isPresented: $isAdding) { AddServers() }
    }

    private var importable: [InstalledVPN] { model.apps.filter { $0.kind != .dns && $0.bundleID != "com.express.vpn" } }
}

struct SubscriptionRow: View {
    @Environment(AppModel.self) private var model
    let subscription: Subscription

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text(subscription.name)
                Text(details).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if let used = subscription.used, let total = subscription.total { ProgressView(value: min(Double(used) / Double(total), 1)).frame(width: 90).help("Data used") }
            Button("Update", systemImage: "arrow.clockwise") { Task { await model.refreshSubscriptions() } }.labelStyle(.iconOnly).buttonStyle(.borderless).disabled(model.isImporting)
            Button("Delete", systemImage: "trash") { model.remove(subscription) }.labelStyle(.iconOnly).buttonStyle(.borderless)
        }
        .padding(.vertical, 3).selectionDisabled()
    }

    private var details: String {
        var parts: [String] = []
        if let used = subscription.used, let total = subscription.total { parts.append("\(max(0, total - used).formatted(.byteCount(style: .file))) left") }
        if let expires = subscription.expires { parts.append("ends \(expires.formatted(date: .abbreviated, time: .omitted))") }
        if let update = subscription.lastUpdate { parts.append("updated \(update.formatted(.relative(presentation: .named)))") }
        return parts.joined(separator: " · ")
    }
}

/// Addresses found in another app's data, for the user to approve.
struct FoundSubscriptions: View {
    @Environment(AppModel.self) private var model
    @State private var chosen: Set<String> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Load these subscriptions?").font(.display)
            Note("Waypoint found these addresses in your other apps. Loading one contacts its provider. Choose only the ones you know.")
            List(model.foundSubscriptions) { found in
                Toggle(isOn: Binding(get: { chosen.contains(found.url) }, set: { if $0 { chosen.insert(found.url) } else { chosen.remove(found.url) } })) {
                    Text(URL(string: found.url)?.host() ?? found.url)
                    Text("\(found.app) · \(found.url)").lineLimit(1).truncationMode(.middle)
                }
            }
            .frame(height: 200)
            HStack {
                Spacer()
                Button("Don't Load", role: .cancel) { model.foundSubscriptions = [] }.keyboardShortcut(.cancelAction)
                Button("Load") { let chosen = chosen; Task { await model.loadFound(chosen) } }.keyboardShortcut(.defaultAction).disabled(chosen.isEmpty)
            }
        }
        .padding(22).frame(width: 520)
    }
}

struct AddServers: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var fileName = ""
    @State private var username = ""
    @State private var password = ""
    @State private var isChoosingFile = false

    private var needsLogin: Bool { OpenVPNFile.looksLikeOne(text) && OpenVPNFile.needsLogin(text) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add servers").font(.display)
            Text("Paste server links, a subscription address, or the contents of a WireGuard or OpenVPN file.").foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $text).font(.body.monospaced()).frame(height: 150).padding(6)
                .background(.background, in: .rect(cornerRadius: 8)).overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator))
                .accessibilityLabel("Links or file contents")
            if needsLogin {
                Text("This OpenVPN file needs the username and password your VPN service shows beside its manual setup files. They differ from your account's own.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                TextField("Username", text: $username)
                SecureField("Password", text: $password)
            }
            HStack {
                Button("Paste") { text = NSPasteboard.general.string(forType: .string) ?? text; fileName = "" }
                Button("Choose File…") { isChoosingFile = true }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add") {
                    Task { await model.add(text: text, name: fileName, username: username, password: password) }
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || (needsLogin && (username.isEmpty || password.isEmpty)))
            }
        }
        .padding(22).frame(width: 520)
        .fileImporter(isPresented: $isChoosingFile, allowedContentTypes: [.data, .text]) { result in
            guard let url = try? result.get(), url.startAccessingSecurityScopedResource() || true, let data = try? Data(contentsOf: url), data.count < 5_000_000 else { return }
            url.stopAccessingSecurityScopedResource()
            text = String(decoding: data, as: UTF8.self)
            fileName = url.deletingPathExtension().lastPathComponent
        }
    }
}

// MARK: - Multi-hop

struct RoutePage: View {
    @Environment(AppModel.self) private var model
    /// How many stops come before the first server.
    private var outer: Int { model.activeVPNName == nil ? 1 : 2 }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                Text("Your traffic visits these servers in order. The first one knows your address but not where you go. The last one knows where you go but not your address.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                VStack(spacing: 0) {
                    Stop(piece: .pawn, title: "This Mac", detail: "", state: .waiting, isFirst: true)
                    if let name = model.activeVPNName { Stop(piece: .queen, title: name, detail: "On right now, so it comes first", state: .passed, isDark: true) }
                    ForEach(Array(model.preferences.hops.enumerated()), id: \.element) { index, id in
                        HStack {
                            if let server = model.servers.first(where: { $0.id == id }) {
                                Stop(piece: .bishop, title: "\(index + 1). \(server.name)", detail: "\(server.protocolName) from \(server.source)", state: .waiting, time: model.results[id]?.throughServer, isDark: (outer + index) % 2 == 1)
                            } else {
                                Stop(piece: .bishop, title: "Missing server", detail: "It was deleted. Remove this stop and add another one.", state: .failed, isDark: (outer + index) % 2 == 1)
                            }
                            Button("Move Up", systemImage: "chevron.up") { model.preferences.hops.swapAt(index, index - 1) }.disabled(index == 0)
                            Button("Move Down", systemImage: "chevron.down") { model.preferences.hops.swapAt(index, index + 1) }.disabled(index == model.preferences.hops.count - 1)
                            Button("Remove", systemImage: "minus.circle") { model.preferences.hops.remove(at: index) }
                        }
                        .labelStyle(.iconOnly).buttonStyle(.borderless)
                    }
                    Stop(piece: .king, title: "Websites", detail: model.hops.isEmpty ? "" : "They see the address of \(model.hops.last!.name)", state: .waiting, isLast: true, isDark: (outer + model.preferences.hops.count) % 2 == 1)
                }
                .padding(Measure.tight).card()

                HStack {
                    Menu("Add a Stop") {
                        ForEach(model.ranked.filter { !model.preferences.hops.contains($0.id) }.prefix(60)) { server in
                            Button("\(server.name) (\(server.protocolName))") { model.preferences.hops.append(server.id) }
                        }
                    }
                    .fixedSize().disabled(model.servers.count <= model.hops.count)
                    if !model.preferences.hops.isEmpty { Button("Clear") { model.preferences.hops = [] } }
                    Spacer()
                    Text(summary).foregroundStyle(.secondary)
                }
                if model.preferences.hops.count > 1 {
                    Note("While this route is set, scans skip every stop after the first, so those servers never see your address.")
                }
                if model.preferences.hops.count > 1, model.preferences.coverage != .wholeMac {
                    Label("Only apps that follow the proxy setting take this route. Choose Whole Mac in Settings to cover every app.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange).font(.callout)
                }
                Group {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Using ExpressVPN as a stop").font(.heading)
                        Text("If ExpressVPN is on when you connect, it becomes the first stop by itself. To make it the last stop, download one of its manual OpenVPN files from your ExpressVPN account and add that file under Servers.")
                            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(16).frame(maxWidth: .infinity, alignment: .leading).card()
                }
            }
            .padding(Measure.margin).frame(maxWidth: 760).frame(maxWidth: .infinity)
        }
    }

    private var summary: String {
        switch model.preferences.hops.count {
        case 0: "Multi-hop is off"
        case 1: "Add one more to turn it on"
        default: "Multi-hop is on. More stops hide more, and are slower."
        }
    }
}

// MARK: - Sites

struct SitesPage: View {
    @Environment(AppModel.self) private var model
    @State private var site = ""
    @State private var action = SiteRule.Action.vpn

    var body: some View {
        @Bindable var model = model
        Form {
            Section {
                Picker("Other sites", selection: $model.preferences.policy) {
                    Text("Iranian sites direct, the rest through the VPN").tag(Preferences.Policy.smart)
                    Text("Everything through the VPN").tag(Preferences.Policy.everything)
                }
            } footer: {
                Note("Banks and government sites in Iran often refuse visitors from a VPN. With a Multi-hop route, everything uses the route.")
            }
            Section("Your own choices") {
                HStack {
                    TextField("Site", text: $site, prompt: Text("example.com")).labelsHidden().onSubmit(add)
                    Picker("Road", selection: $action) { ForEach(SiteRule.Action.allCases, id: \.self) { Text($0.label).tag($0) } }.labelsHidden().fixedSize()
                    Button("Add", action: add).disabled(SiteRule.clean(site) == nil)
                }
                ForEach(model.preferences.rules.sorted { $0.site < $1.site }) { rule in
                    HStack {
                        Text(rule.site)
                        Spacer()
                        Picker("Road", selection: Binding(get: { rule.action }, set: { _ = model.setRule(rule.site, $0) })) {
                            ForEach(SiteRule.Action.allCases, id: \.self) { Text($0.label).tag($0) }
                        }
                        .labelsHidden().fixedSize()
                        Button("Remove", systemImage: "minus.circle") { _ = model.setRule(rule.site, nil) }.labelStyle(.iconOnly).buttonStyle(.borderless)
                    }
                }
            }
            Section {
                TextField("Smart DNS server", text: $model.preferences.smartDNS)
            } footer: {
                Note("For sites that turn Iranian visitors away without being filtered. The address can be an IP or start with https://. The standard one is Shecan.")
            }
        }
        .formStyle(.grouped).scrollContentBackground(.hidden)
    }

    private func add() { if model.setRule(site, action) { site = "" } }
}

// MARK: - VPN apps

struct AppsPage: View {
    @Environment(AppModel.self) private var model
    @State private var expressSearch = ""

    private var express: InstalledVPN? { model.apps.first { $0.bundleID == "com.express.vpn" } }

    var body: some View {
        Form {
            Section {
                if model.apps.isEmpty { Text(model.isLookingForApps ? "Looking through your apps…" : "No VPN apps on this Mac.").foregroundStyle(.secondary) }
                ForEach(model.apps) { app in
                    HStack(spacing: 12) {
                        Image(nsImage: NSWorkspace.shared.icon(forFile: app.path)).resizable().frame(width: 36, height: 36)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 8) {
                                Text(app.name).font(.body.weight(.medium))
                                if app.isRunning { Text("Open").font(.caption).padding(.horizontal, 7).padding(.vertical, 1).background(.green.opacity(0.2), in: .capsule) }
                            }
                            Text(([app.kind.label] + app.protocols.prefix(5)).joined(separator: " · ")).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                        Spacer()
                        let count = model.servers.count { $0.source == app.name }
                        if count > 0 { Text("\(count) servers").foregroundStyle(.secondary) }
                        if app.bundleID == "com.express.vpn" { Text("\(model.expressLocations.count) locations").foregroundStyle(.secondary) }
                        else if app.kind != .dns { Button("Copy Servers") { Task { await model.importFromApps([app]) } }.disabled(model.isImporting) }
                    }
                    .padding(.vertical, 5)
                }
                Note("Waypoint knows \(model.catalog.apps.count) VPN apps and \(model.catalog.protocols.count) protocols, and finds others by how they're built. It reads an app's servers only when you press Copy Servers, and sends them nowhere.")
            } header: {
                Text("On this Mac")
            }
            if express != nil, !model.expressLocations.isEmpty {
                Section {
                    HStack {
                        TextField("Find a location", text: $expressSearch)
                        Button("Disconnect") { model.disconnectExpress() }
                    }
                    if let message = model.expressMessage { Text(message).foregroundStyle(.secondary) }
                    ForEach(model.expressLocations.filter { expressSearch.isEmpty || $0.name.localizedCaseInsensitiveContains(expressSearch) }.prefix(expressSearch.isEmpty ? 6 : 40)) { location in
                        HStack { Text(location.name); Spacer(); Button("Connect") { model.connectExpress(location) } }
                    }
                    Note("ExpressVPN keeps its servers' addresses private, so they can't be ranked with the others. Waypoint can switch its location for you.")
                } header: {
                    Text("ExpressVPN")
                }
            }
        }
        .formStyle(.grouped).scrollContentBackground(.hidden)
        .toolbar { Button("Look Again", systemImage: "arrow.clockwise") { Task { await model.findApps() } }.disabled(model.isLookingForApps) }
    }
}

// MARK: - Settings

struct SettingsPage: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Form {
            Section("What goes through Waypoint") {
                Picker("Coverage", selection: $model.preferences.coverage) {
                    Text("Whole Mac").tag(Preferences.Coverage.wholeMac)
                    Text("Browsers and apps that use the Mac's proxy").tag(Preferences.Coverage.systemProxy)
                    Text("Only apps I set up myself").tag(Preferences.Coverage.manual)
                }
                .pickerStyle(.radioGroup).labelsHidden()
                Text(coverageNote).font(.callout).foregroundStyle(.secondary)
                if model.hasPermission {
                    LabeledContent {
                        Button("Remove…") { model.removePermission() }.disabled(model.phase != .off)
                    } label: {
                        Text("Permission to route every app")
                        Text("Set up. Connecting doesn't ask for your password.").foregroundStyle(.secondary)
                    }
                }
            }
            Section("Updates") { UpdateRows() }
            Section("Advanced") {
                TextField("Local port", value: $model.preferences.port, format: .number.grouping(.never))
                    .onChange(of: model.preferences.port) { if !(1024...65000).contains(model.preferences.port) { model.preferences.port = Preferences().port } }
                Toggle(isOn: $model.preferences.blockQUIC) {
                    Text("Keep web pages on TCP")
                    Text("Avoids stalls with servers that handle UDP badly. Leave this on unless a site needs HTTP/3.").foregroundStyle(.secondary)
                }
            }
            Section {
                Text("Waypoint stores your servers, with their passwords, in a file that only your Mac account can read. The connection engine is sing-box, a separate open-source program under the GPL.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped).scrollContentBackground(.hidden)
        .onAppear { model.lookAtPermission() }
    }

    private var coverageNote: String {
        switch model.preferences.coverage {
        case .wholeMac: "Every app is covered. The Mac asks for your password the first time you connect, and again only if an update changes the connection engine."
        case .systemProxy: "No password needed. Some apps, such as games and command-line tools, ignore the proxy and stay outside the VPN."
        case .manual: "Point an app's HTTP or SOCKS proxy at 127.0.0.1, port \(model.preferences.port.formatted(.number.grouping(.never)))."
        }
    }
}
