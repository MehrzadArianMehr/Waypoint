import AppKit
import SwiftUI
import WaypointCore

@MainActor
private final class WaypointModel: ObservableObject {
    @Published var routes: [Route] = [.direct]
    @Published var health: [UUID: Health] = [:]
    @Published var overrides: [String: UUID] = [:]
    @Published var status = "No routes measured"
    @Published var testing = false
    private var preferred: UUID?

    func add(_ text: String) throws {
        let batch = try ProfileImport.readBatch(text)
        routes.append(contentsOf: batch.routes)
        var result = "\(batch.routes.count) profile(s) added"
        let metadata = batch.routes.filter { !$0.transport.usable }.count
        if metadata > 0 { result += " · \(metadata) require a tunnel core" }
        if !batch.rejectedLines.isEmpty {
            result += " · skipped \(batch.rejectedLines.count) invalid line(s)"
        }
        status = result
    }

    func test(_ input: String) {
        guard !testing else { return }
        do {
            let url = try Probe.validate(input)
            testing = true
            status = "Measuring routes…"
            let candidates = routes
            Task {
                health = await withTaskGroup(of: (UUID, Health).self) { group in
                    for route in candidates {
                        group.addTask { (route.id, await Probe.measure(route: route, url: url)) }
                    }
                    var results: [UUID: Health] = [:]
                    for await (id, result) in group { results[id] = result }
                    return results
                }
                preferred = Policy.choose(host: "probe.example", routes: routes, health: health,
                                          overrides: [:], previous: preferred).route?.id
                let eligible = health.values.filter { $0.latency != nil }.count
                status = "\(eligible) of \(candidates.count) routes reached the probe URL"
                testing = false
            }
        } catch { status = error.localizedDescription }
    }

    func decision(for host: String) -> Decision? {
        Policy.host(host).map { Policy.choose(host: $0, routes: routes, health: health, overrides: overrides, previous: preferred) }
    }

    func remove(_ route: Route) {
        guard route.transport != .direct else { return }
        routes.removeAll { $0.id == route.id }
        health.removeValue(forKey: route.id)
        overrides = overrides.filter { $0.value != route.id }
    }
}

@main
struct WaypointApp: App {
    @StateObject private var model = WaypointModel()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        WindowGroup("Waypoint", id: "routes") {
            Dashboard(model: model).frame(minWidth: 745, minHeight: 530)
        }
        MenuBarExtra("Waypoint", systemImage: "point.topleft.down.to.point.bottomright.curvepath") {
            Text(model.status)
            Button("Open Route Lab") { openWindow(id: "routes"); NSApp.activate() }
            Divider()
            Button("Quit Waypoint") { NSApp.terminate(nil) }
        }
    }
}

private struct Dashboard: View {
    @ObservedObject var model: WaypointModel
    @State private var share = ""
    @State private var probe = ""
    @State private var destination = "example.com"
    @State private var override: UUID = Route.direct.id
    @State private var showImport = false
    @State private var dnsResolver = "https://cloudflare-dns.com/dns-query"
    @State private var dnsStatus = ""
    @State private var checkingDNS = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Waypoint").font(.largeTitle.bold())
                    Text("Route Lab · app-only diagnostics").foregroundStyle(.secondary)
                }
                Spacer()
                Button("Import Profile", systemImage: "plus") { showImport = true }
            }
            HStack {
                TextField("Probe URL, e.g. https://example.com", text: $probe)
                Button("Measure Routes") { model.test(probe) }
                    .disabled(probe.isEmpty || model.testing)
            }
            List(model.routes) { route in
                HStack {
                    VStack(alignment: .leading) {
                        Text(route.name).font(.headline)
                        Text(route.transport == .direct ? "No explicit proxy" : "\(route.transport.rawValue.uppercased()) · \(route.endpoint)")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(model.health[route.id]?.message ?? (route.transport.usable ? "Not measured" : "Requires tunnel core"))
                        .font(.caption).foregroundStyle(.secondary)
                    if route.transport != .direct {
                        Button("Remove", systemImage: "minus.circle") { model.remove(route) }
                            .labelStyle(.iconOnly).disabled(model.testing)
                    }
                }
            }
            GroupBox("Preview a destination") {
                VStack(alignment: .leading, spacing: 7) {
                    HStack {
                        TextField("Domain", text: $destination)
                        Picker("Override", selection: $override) {
                            ForEach(model.routes) { route in Text(route.name).tag(route.id) }
                        }.fixedSize()
                        Button("Set") {
                            if let host = Policy.host(destination), model.routes.contains(where: { $0.id == override }) {
                                model.overrides[host] = override
                            }
                        }
                        Button("Clear") {
                            if let host = Policy.host(destination) { model.overrides.removeValue(forKey: host) }
                        }
                    }
                    if let decision = model.decision(for: destination) {
                        Text("\(decision.route?.name ?? "Unrouted") · \(decision.reason)").font(.callout)
                    }
                }
            }
            DisclosureGroup("DNS lookup") {
                HStack {
                    TextField("HTTPS JSON resolver", text: $dnsResolver)
                    Button("Query A Records") { queryDNS() }.disabled(checkingDNS || destination.isEmpty)
                }
                if !dnsStatus.isEmpty { Text(dnsStatus).font(.caption).textSelection(.enabled) }
            }
            Text(model.status).font(.caption).foregroundStyle(.secondary)
        }
        .padding(20)
        .sheet(isPresented: $showImport) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Import a route").font(.title2.bold())
                Text("Paste share links, a plain or Base64 subscription body, or a WireGuard config. Profiles stay in this session.")
                    .foregroundStyle(.secondary)
                TextEditor(text: $share).frame(minHeight: 120).font(.body.monospaced())
                HStack {
                    Button("Cancel") { share = ""; showImport = false }
                    Spacer()
                    Button("Import") {
                        defer { share = "" }
                        do { try model.add(share) } catch { model.status = error.localizedDescription }
                        showImport = false
                    }.disabled(share.isEmpty)
                }
            }.frame(width: 460).padding(20)
        }
    }

    private func queryDNS() {
        checkingDNS = true
        dnsStatus = "Querying…"
        let name = destination
        let resolver = dnsResolver
        Task {
            defer { checkingDNS = false }
            do {
                let result = try await DNSProbe.resolve(name, resolver: resolver)
                dnsStatus = result.addresses.isEmpty ? "No IPv4 records · DNS status \(result.status)" :
                    result.addresses.joined(separator: ", ")
            } catch { dnsStatus = error.localizedDescription }
        }
    }
}
