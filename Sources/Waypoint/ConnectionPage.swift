import SwiftUI
import WaypointCore

/// The signature view: the road from this Mac to the web, one stop per row,
/// each with its own check and number.
struct ConnectionPage: View {
    @Environment(AppModel.self) private var model
    @Binding var page: Page

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                header
                road
                if model.phase == .on { LiveTraffic() } else { scanCard }
            }
            .padding(28).frame(maxWidth: 760, alignment: .leading).frame(maxWidth: .infinity)
        }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 18) {
            VStack(alignment: .leading, spacing: 6) {
                Text(model.statusTitle).font(.largeTitle.weight(.semibold))
                if let since = model.connectedSince {
                    HStack(spacing: 6) {
                        Text(since, style: .timer).monospacedDigit()
                        TrafficRates()
                    }
                    .foregroundStyle(.secondary)
                } else {
                    Text(model.statusDetail).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if model.servers.isEmpty {
                Button("Add Servers") { page = .servers }.controlSize(.extraLarge).buttonStyle(.borderedProminent)
            } else {
                Button { model.toggle() } label: {
                    Text(model.phase == .off ? "Connect" : model.phase == .connecting ? "Cancel" : "Disconnect").frame(minWidth: 110)
                }
                .controlSize(.extraLarge).buttonStyle(.borderedProminent)
                .tint(model.phase == .off ? Color.accentColor : Color.secondary)
                .disabled(model.phase == .stopping)
            }
        }
    }

    // MARK: - The road

    private var road: some View {
        VStack(alignment: .leading, spacing: 0) {
            Stop(icon: "desktopcomputer", title: "This Mac", detail: model.check?.route.map { "Network card \($0.interface)" } ?? "", state: .passed, isFirst: true)
            Stop(icon: "wifi.router", title: "Modem", detail: modemDetail, state: modemState, value: model.check?.modem)
            if let name = model.activeVPNName {
                Stop(icon: "shield.lefthalf.filled", title: name, detail: "Already on. Waypoint travels through it.", state: .passed)
            }
            Stop(icon: "globe", title: "Internet", detail: googleDetail, state: googleState, value: model.check?.google)
            ForEach(Array(model.routeServers.enumerated()), id: \.element.id) { index, server in
                Stop(icon: "server.rack", title: server.name, detail: "\(server.protocolName) from \(server.source)", state: serverState,
                     value: nil, time: model.results[server.id]?.throughServer)
            }
            Stop(icon: "safari", title: "Websites", detail: destinationDetail, state: model.phase == .on ? (model.isResponding ? .passed : .failed) : .waiting, isLast: true)
        }
        .padding(20)
        .background(.background.secondary, in: .rect(cornerRadius: 16))
        .overlay(alignment: .topTrailing) {
            Button("Check Again", systemImage: "arrow.clockwise") { Task { await model.checkConnection() } }
                .labelStyle(.iconOnly).buttonStyle(.borderless).padding(16)
                .disabled(model.isChecking).help("Check the modem and the internet again")
        }
    }

    private var modemState: Stop.State {
        guard let check = model.check else { return .checking }
        if check.route == nil { return .failed }
        guard let modem = check.modem else { return .checking }
        if modem.isReachable { return .passed }
        // Many modems ignore ping. If Google answers, the modem is fine.
        return check.google == nil ? .checking : check.google!.isReachable ? .passed : .failed
    }

    private var modemDetail: String {
        guard let check = model.check else { return "Checking" }
        guard let route = check.route else { return "This Mac isn't on a network." }
        return check.modem?.isReachable == false && check.google?.isReachable == true ? "\(route.gateway) works, but doesn't answer ping" : route.gateway
    }

    private var googleState: Stop.State {
        guard let check = model.check, check.modem != nil || check.route == nil else { return model.isChecking ? .checking : .waiting }
        guard let google = check.google else { return check.route == nil ? .failed : .checking }
        return google.isReachable ? .passed : check.verdict == .blockedByActiveVPN ? .waiting : .failed
    }

    private var googleDetail: String {
        guard let check = model.check, check.google != nil || check.route == nil else { return "google.com, without a VPN" }
        switch check.verdict {
        case .good: return "google.com answers"
        case .unstable: return "google.com answers, but packets are getting lost"
        case .noInternet: return "The modem works, but it has no internet."
        case .modemUnreachable: return "Neither the modem nor the internet answers."
        case .noNetwork: return "Connect to Wi-Fi or a cable first."
        case .blockedByActiveVPN: return "\(model.activeVPNName ?? "A VPN") blocks everything outside itself, so this can't be measured."
        }
    }

    private var serverState: Stop.State {
        switch model.phase {
        case .on: model.isResponding ? .passed : .failed
        case .connecting: .checking
        default: .waiting
        }
    }

    private var destinationDetail: String {
        let settings = model.connectedPreferences ?? model.preferences
        if settings.hops.count > 1 { return "They see only the last server. \(settings.hops.count) servers in a row." }
        return settings.policy == .smart ? "Iranian sites go direct. Everything else uses the VPN." : "Everything uses the VPN."
    }

    // MARK: - Scanning

    private var scanCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let mode = model.scanMode {
                HStack {
                    Text(mode == .quick ? "Checking the best servers again" : "Checking every server").font(.headline)
                    Spacer()
                    Text("\(model.scanDone) of \(model.scanTotal)").monospacedDigit().foregroundStyle(.secondary)
                    Button("Stop") { model.cancelScan() }
                }
                ProgressView(value: Double(model.scanDone), total: Double(max(model.scanTotal, 1)))
            } else {
                HStack(alignment: .firstTextBaseline) {
                    Text("Find the best server").font(.headline)
                    Spacer()
                    if let date = model.lastScan { Text("Last scan \(date.formatted(.relative(presentation: .named)))").foregroundStyle(.secondary).font(.callout) }
                }
                HStack(spacing: 12) {
                    ScanButton(title: "Quick", detail: model.best == nil ? "Needs one Advanced scan first" : "The best \(Scanner.quickCount) from last time", icon: "hare") { model.scan(.quick) }
                        .disabled(model.best == nil)
                    ScanButton(title: "Advanced", detail: "All \(model.servers.count) servers", icon: "scope") { model.scan(.advanced) }
                }
                .disabled(model.servers.isEmpty)
            }
            let top = model.ranked.prefix(5).filter { model.results[$0.id]?.works == true }
            if !top.isEmpty {
                Divider()
                ForEach(top) { server in
                    Button { model.choose(server.id) } label: { ServerRow(server: server, result: model.results[server.id], isChosen: model.preferences.selected == server.id) }
                        .buttonStyle(.plain)
                }
            }
        }
        .padding(20).background(.background.secondary, in: .rect(cornerRadius: 16))
    }
}

struct ScanButton: View {
    let title: String, detail: String, icon: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: icon).font(.title2).frame(width: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.body.weight(.medium))
                    Text(detail).font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 8).frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
    }
}

/// One stop on the road, joined to the stops above and below it.
struct Stop: View {
    enum State { case waiting, checking, passed, failed }
    let icon: String, title: String, detail: String
    let state: State
    var value: Ping?
    var time: Double?
    var isFirst = false
    var isLast = false

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            ZStack {
                VStack(spacing: 0) {
                    Rectangle().fill(isFirst ? .clear : lineColor)
                    Rectangle().fill(isLast ? .clear : lineColor)
                }
                .frame(width: 2)
                Image(systemName: icon).font(.system(size: 15, weight: .medium)).foregroundStyle(state == .waiting ? Color.secondary : Color.primary)
                    .frame(width: 36, height: 36).background(.background, in: .circle).overlay(Circle().strokeBorder(ringColor, lineWidth: 2))
            }
            .frame(width: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.body.weight(.medium)).lineLimit(1)
                if !detail.isEmpty { Text(detail).font(.callout).foregroundStyle(.secondary).lineLimit(2) }
            }
            Spacer(minLength: 12)
            if let median = value?.median ?? time {
                VStack(alignment: .trailing, spacing: 2) {
                    Text("\(Int(median.rounded())) ms").font(.body.weight(.medium)).monospacedDigit()
                    if let value, value.loss > 0 { Text("\(Int((value.loss * 100).rounded()))% lost").font(.caption).foregroundStyle(.orange) }
                }
            }
            mark.frame(width: 20)
        }
        .frame(height: 58)
        .accessibilityElement(children: .combine)
        .accessibilityValue(state == .passed ? "Working" : state == .failed ? "Not working" : state == .checking ? "Checking" : "")
    }

    private var lineColor: Color { .secondary.opacity(0.25) }
    private var ringColor: Color {
        switch state {
        case .passed: .green
        case .failed: .red
        case .checking: .accentColor
        case .waiting: .secondary.opacity(0.35)
        }
    }

    @ViewBuilder private var mark: some View {
        switch state {
        case .passed: Image(systemName: "checkmark").foregroundStyle(.green).fontWeight(.bold)
        case .failed: Image(systemName: "xmark").foregroundStyle(.red).fontWeight(.bold)
        case .checking: ProgressView().controlSize(.small)
        case .waiting: Color.clear
        }
    }
}

struct TrafficRates: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        HStack(spacing: 10) {
            Label("\(Int64(model.downloadRate).formatted(.byteCount(style: .file)))/s", systemImage: "arrow.down")
            Label("\(Int64(model.uploadRate).formatted(.byteCount(style: .file)))/s", systemImage: "arrow.up")
        }
        .labelStyle(.titleAndIcon).monospacedDigit().foregroundStyle(.secondary)
    }
}

/// What the Mac is talking to right now, and by which road.
struct LiveTraffic: View {
    @Environment(AppModel.self) private var model

    private struct Row: Identifiable { let id: String; let app: String; let isDirect: Bool; let bytes: Int64 }
    private var rows: [Row] {
        Dictionary(grouping: model.traffic?.connections ?? [], by: \.site).map { site, connections in
            Row(id: site, app: connections.compactMap(\.app).first ?? "", isDirect: connections.allSatisfy(\.isDirect), bytes: connections.reduce(0) { $0 + $1.bytes })
        }
        .sorted { ($0.bytes, $1.id) > ($1.bytes, $0.id) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Open right now").font(.headline)
            if rows.isEmpty { Text("Nothing is using the internet at the moment.").foregroundStyle(.secondary) }
            ForEach(rows.prefix(12)) { row in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(row.id).lineLimit(1).truncationMode(.middle)
                        if !row.app.isEmpty { Text(row.app).font(.caption).foregroundStyle(.secondary) }
                    }
                    Spacer()
                    Text(row.bytes.formatted(.byteCount(style: .file))).foregroundStyle(.secondary).monospacedDigit()
                    Menu(row.isDirect ? "Without VPN" : "VPN") {
                        ForEach(SiteRule.Action.allCases, id: \.self) { action in
                            Button("Always \(action == .block ? "block" : action.label.lowercased().replacingOccurrences(of: "vpn", with: "VPN").replacingOccurrences(of: "dns", with: "DNS"))") { _ = model.setRule(row.id, action) }
                        }
                    }
                    .fixedSize()
                }
                .frame(minHeight: 34)
            }
        }
        .padding(20).background(.background.secondary, in: .rect(cornerRadius: 16))
    }
}
