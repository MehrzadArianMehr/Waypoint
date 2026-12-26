import SwiftUI
import WaypointCore

/// The signature view: the road from this Mac to the web, one stop per row,
/// each with its own check and number.
struct ConnectionPage: View {
    @Environment(AppModel.self) private var model
    @Binding var page: Page

    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ScrollView {
            VStack(spacing: 0) {
                device.padding(.horizontal, Measure.margin).padding(.top, 116).padding(.bottom, Measure.group)
                    .frame(maxWidth: .infinity)
                    .background(alignment: .top) { board }
                VStack(alignment: .leading, spacing: Measure.group) {
                    HStack {
                        Text("The road to the web").font(.heading).accessibilityAddTraits(.isHeader)
                        Spacer()
                        Button("Check Again", systemImage: "arrow.clockwise") { Task { await model.checkConnection() } }
                            .buttonStyle(PillButton()).disabled(model.isChecking).help("Check the modem and the internet again")
                    }
                    .padding(.bottom, -Measure.tight)
                    road
                    if model.phase == .on { LiveTraffic() } else { scanCard }
                }
                .padding(.horizontal, Measure.margin).padding(.bottom, Measure.margin).frame(maxWidth: 760)
            }
            .frame(maxWidth: .infinity)
        }
    }

    /// The chessboard behind the device, fading into the page.
    private var board: some View {
        Color.clear.frame(height: 296)
            .overlay { Image(nsImage: Look.art(scheme == .dark ? "board-dark.jpg" : "board-light.jpg")).resizable().scaledToFill() }
            .clipped()
            .mask(LinearGradient(stops: [.init(color: .black, location: 0.72), .init(color: .clear, location: 1)], startPoint: .top, endPoint: .bottom))
            .accessibilityHidden(true)
    }

    /// The case with its screen and power switch. The screen's corners share
    /// their center with the case's.
    private var device: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: Measure.gap) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(model.statusTitle).font(.display).foregroundStyle(model.phase == .on ? (model.isResponding ? Look.light : .orange) : .white)
                        Text(model.statusDetail).font(.callout).foregroundStyle(.white.opacity(0.75)).lineLimit(2)
                    }
                    Spacer()
                    if model.servers.isEmpty { Button("Add Servers") { page = .servers }.buttonStyle(PillButton(isMain: true)) }
                    if let since = model.connectedSince { Text(since, style: .timer).font(.system(size: 20, weight: .medium).monospacedDigit()).foregroundStyle(Look.light).multilineTextAlignment(.trailing) }
                }
                Spacer(minLength: 0)
                if model.phase == .on { TrafficRates().font(.callout) }
                Scale(name: measured.name, value: measured.value)
            }
            .padding(16).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
            .background(Look.screen, in: .rect(cornerRadius: Measure.card, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Measure.card, style: .continuous).strokeBorder(LinearGradient(colors: [.black.opacity(0.7), .white.opacity(0.4)], startPoint: .top, endPoint: .bottom)))
            .environment(\.colorScheme, .dark)
            VStack(spacing: 6) {
                Text("POWER").font(.system(size: 12, weight: .semibold).width(.expanded)).foregroundStyle(Look.ink)
                Lever(phase: model.phase) { model.toggle() }.disabled(model.servers.isEmpty && model.phase == .off)
            }
            .frame(width: 112)
        }
        .padding(Measure.tight).frame(height: 204).frame(maxWidth: 720)
        .floating(RoundedRectangle(cornerRadius: Measure.window, style: .continuous), Look.shell)
    }

    /// The server's time when there is one, or else Google's without a VPN.
    private var measured: (name: String, value: Double?) {
        if model.phase != .off, let server = model.routeServers.last { return (server.name, model.results[server.id]?.throughServer) }
        return ("Internet, without a VPN", model.check?.google?.median)
    }

    // MARK: - The road

    /// How many stops come before the internet.
    private var outer: Int { model.activeVPNName == nil ? 2 : 3 }

    private var road: some View {
        VStack(alignment: .leading, spacing: 0) {
            Stop(piece: .pawn, title: "This Mac", detail: model.check?.route.map { "Network card \($0.interface)" } ?? "", state: .passed, isFirst: true)
            Stop(piece: .rook, title: "Modem", detail: modemDetail, state: modemState, value: model.check?.modem, isDark: true)
            if let name = model.activeVPNName {
                Stop(piece: .queen, title: name, detail: "Already on. Waypoint travels through it.", state: .passed, isDark: false)
            }
            Stop(piece: .rook, title: "Internet", detail: googleDetail, state: googleState, value: model.check?.google, isDark: outer % 2 == 1)
            ForEach(Array(model.routeServers.enumerated()), id: \.element.id) { index, server in
                Stop(piece: .bishop, title: server.name, detail: "\(server.protocolName) from \(server.source)", state: serverState,
                     value: nil, time: model.results[server.id]?.throughServer, isDark: (outer + 1 + index) % 2 == 1)
            }
            Stop(piece: .king, title: "Websites", detail: destinationDetail, state: model.phase == .on ? (model.isResponding ? .passed : .failed) : .waiting, isLast: true, isDark: (outer + 1 + model.routeServers.count) % 2 == 1)
        }
        .padding(Measure.tight).card()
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
                    Text(mode == .quick ? "Checking the best servers again" : "Checking every server").font(.heading)
                    Spacer()
                    Text("\(model.scanDone) of \(model.scanTotal)").monospacedDigit().foregroundStyle(.secondary)
                    Button("Stop") { model.cancelScan() }
                }
                ProgressView(value: Double(model.scanDone), total: Double(max(model.scanTotal, 1)))
            } else {
                HStack(alignment: .firstTextBaseline) {
                    Text("Find the best server").font(.heading)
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
        .padding(16).card()
    }
}

struct ScanButton: View {
    let title: String, detail: String, icon: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: icon).font(.title2).foregroundStyle(Look.accent).frame(width: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.body.weight(.medium))
                    Text(detail).font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(Measure.gap).frame(maxWidth: .infinity)
            .background(Look.accent.opacity(0.10), in: .rect(cornerRadius: Measure.inside(Measure.card, by: 4), style: .continuous)).contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

/// One stop on the road, joined to the stops above and below it.
struct Stop: View {
    enum State { case waiting, checking, passed, failed }
    let piece: Piece.Kind, title: String, detail: String
    let state: State
    var value: Ping?
    var time: Double?
    var isFirst = false
    var isLast = false
    /// Every other stop, so that the squares alternate.
    var isDark = false

    var body: some View {
        HStack(alignment: .center, spacing: 14) {
            // Two squares of the board, and the piece on one of them.
            HStack(spacing: 0) {
                Rectangle().fill(Look.squares[isDark ? 0 : 1])
                Rectangle().fill(Look.squares[isDark ? 1 : 0])
            }
            .frame(width: 116)
            .overlay { Piece(kind: piece, tone: tone).frame(height: 66).offset(x: isDark ? 29 : -29, y: -5).opacity(state == .checking ? 0.6 : 1) }
            .clipShape(UnevenRoundedRectangle(topLeadingRadius: isFirst ? 6 : 0, bottomLeadingRadius: isLast ? 6 : 0, bottomTrailingRadius: isLast ? 6 : 0, topTrailingRadius: isFirst ? 6 : 0, style: .continuous))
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
        .frame(height: 58).padding(.trailing, Measure.gap)
        .accessibilityElement(children: .combine)
        .accessibilityValue(state == .passed ? "Working" : state == .failed ? "Not working" : state == .checking ? "Checking" : "")
    }

    private var tone: Piece.Tone { state == .failed ? .red : state == .waiting ? .white : .blue }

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
            Text("Open right now").font(.heading)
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
        .padding(16).card()
    }
}
