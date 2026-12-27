import SwiftUI
import WaypointCore

@main
struct WaypointApp: App {
    @NSApplicationDelegateAdaptor private var delegate: Delegate
    @State private var model = AppModel()

    var body: some Scene {
        Window("Waypoint", id: "main") {
            MainWindow()
                .environment(model)
                .frame(minWidth: 860, minHeight: 600)
                .onAppear { delegate.model = model; model.start() }
        }
        .defaultSize(width: 980, height: 700)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { Updater.app.check(); NotificationCenter.default.post(name: .showPage, object: Page.settings) }
            }
            CommandGroup(after: .newItem) {
                Button("Quick Scan") { model.scan(.quick) }.keyboardShortcut("r")
                Button("Advanced Scan") { model.scan(.advanced) }.keyboardShortcut("r", modifiers: [.command, .shift])
                Divider()
                Button(model.phase == .off ? "Connect" : "Disconnect") { model.toggle() }.keyboardShortcut("k")
            }
        }

        MenuBarExtra {
            MenuPanel().environment(model)
        } label: {
            // Always there, unlike the window, which stays closed when the app
            // opens in the background.
            MenuIcon().environment(model)
                .onAppear { Updater.app.start { [model] in model.isInUse } }
        }
        .menuBarExtraStyle(.window)
    }
}

final class Delegate: NSObject, NSApplicationDelegate {
    @MainActor var model: AppModel?

    func applicationWillTerminate(_ notification: Notification) { MainActor.assumeIsolated { model?.quit(); Updater.app.quit() } }

    #if DEBUG
    /// `WAYPOINT_SNAPSHOT=folder` saves a picture of every page and quits.
    func applicationDidFinishLaunching(_ notification: Notification) {
        guard let folder = ProcessInfo.processInfo.environment["WAYPOINT_SNAPSHOT"] else { return }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(9))
            for appearance in [NSAppearance.Name.aqua, .darkAqua] {
                NSApp.appearance = NSAppearance(named: appearance)
                for (name, page) in Page.allCases.map({ ($0.rawValue, $0) }) + [("on", Page.connect)] {
                    if name == "on" { model?.pretendConnected() }
                    NotificationCenter.default.post(name: .showPage, object: page)
                    try? await Task.sleep(for: .milliseconds(900))
                    guard let window = NSApp.windows.first(where: { $0.styleMask.contains(.resizable) && $0.frame.width > 600 }), let view = window.contentView?.superview,
                          let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { continue }
                    view.cacheDisplay(in: view.bounds, to: bitmap)
                    let file = "\(name)-\(appearance == .aqua ? "light" : "dark").png"
                    try? bitmap.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: folder).appending(path: file))
                }
            }
            NSApp.terminate(nil)
        }
    }
    #endif
}

extension Notification.Name { static let showPage = Notification.Name("showPage") }

enum Page: String, CaseIterable, Identifiable {
    case connect, servers, route, sites, apps, settings
    var id: String { rawValue }

    var title: String {
        switch self {
        case .connect: "Connection"
        case .servers: "Servers"
        case .route: "Multi-hop"
        case .sites: "Sites"
        case .apps: "VPN Apps"
        case .settings: "Settings"
        }
    }

    var icon: String {
        switch self {
        case .connect: "bolt.horizontal"
        case .servers: "server.rack"
        case .route: "point.topleft.down.to.point.bottomright.curvepath"
        case .sites: "globe"
        case .apps: "square.stack.3d.up"
        case .settings: "gearshape"
        }
    }
}

extension Page {
    var color: Color {
        switch self {
        case .connect: Color(red: 0.20, green: 0.72, blue: 0.33)
        case .servers: Color(red: 0.36, green: 0.36, blue: 0.95)
        case .route: Color(red: 0.93, green: 0.45, blue: 0.14)
        case .sites: Color(red: 0.08, green: 0.63, blue: 0.86)
        case .apps: Color(red: 0.86, green: 0.24, blue: 0.40)
        case .settings: Color(white: 0.45)
        }
    }
}

struct MainWindow: View {
    @Environment(AppModel.self) private var model
    @State private var page: Page = .connect

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            List(Page.allCases, selection: Binding(get: { page }, set: { page = $0 ?? page })) { page in
                let isSelected = page == self.page
                HStack(spacing: 10) {
                    Image(systemName: page.icon).font(.system(size: 13, weight: .semibold)).frame(width: 26, height: 26)
                        .background(page.color, in: .rect(cornerRadius: 7, style: .continuous)).accessibilityHidden(true)
                    Text(page.title).fontWeight(isSelected ? .semibold : .regular)
                    Spacer(minLength: 0)
                    if badge(page) > 0 { Text("\(badge(page))").font(.callout.monospacedDigit()).opacity(0.75) }
                }
                .foregroundStyle(.white).padding(6)
                .background { if isSelected { RoundedRectangle(cornerRadius: Measure.row, style: .continuous).fill(.white.opacity(0.22)) } }
                .background(OwnSelection())
                .listRowInsets(EdgeInsets(top: 0, leading: -6, bottom: 0, trailing: -6)).tag(page)
            }
            .scrollContentBackground(.hidden)
            .background(Look.wall.ignoresSafeArea())
            .environment(\.colorScheme, .dark)
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 240)
        } detail: {
            Group {
                switch page {
                case .connect: ConnectionPage(page: $page)
                case .servers: ServersPage()
                case .route: RoutePage()
                case .sites: SitesPage()
                case .apps: AppsPage()
                case .settings: SettingsPage()
                }
            }
            .pane(Look.paper)
            .navigationTitle(page.title)
            .safeAreaInset(edge: .bottom) {
                if model.needsReconnect {
                    HStack {
                        Text(model.hasLostOuterVPN ? "The VPN underneath turned off or changed." : "Your changes start with the next connection.")
                        Spacer()
                        Button("Reconnect Now") { model.reconnect() }
                    }
                    .padding(Measure.gap).floating(RoundedRectangle(cornerRadius: Measure.card, style: .continuous), Look.card).padding(Measure.tight)
                }
            }
        }
        .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
        .tint(Look.accent)
        .alert(model.notice?.title ?? "", isPresented: Binding(get: { model.notice != nil }, set: { if !$0 { model.notice = nil } })) {
            Button("OK") {}
        } message: { Text(model.notice?.text ?? "") }
        .sheet(isPresented: Binding(get: { !model.foundSubscriptions.isEmpty }, set: { if !$0 { model.foundSubscriptions = [] } })) { FoundSubscriptions() }
        .onReceive(NotificationCenter.default.publisher(for: .showPage)) { if let page = $0.object as? Page { self.page = page } }
    }

    private func badge(_ page: Page) -> Int {
        switch page {
        case .servers: model.servers.count
        case .apps: model.apps.count
        case .sites: model.preferences.rules.count
        default: 0
        }
    }
}

/// Always on screen, unlike the window, so it also makes sure that messages
/// such as "The VPN stopped" are seen.
struct MenuIcon: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Image(systemName: model.phase == .on ? "point.topleft.down.to.point.bottomright.curvepath.fill" : "point.topleft.down.to.point.bottomright.curvepath")
            .accessibilityLabel(model.phase == .on ? "Waypoint, connected" : "Waypoint, not connected")
            .onChange(of: model.notice) {
                guard model.notice != nil else { return }
                openWindow(id: "main")
                NSApp.activate()
            }
    }
}

/// The panel under the menu bar icon.
struct MenuPanel: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(model.statusTitle).font(.headline)
                    Text(model.statusDetail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                }
                Spacer()
                Toggle("VPN", isOn: Binding(get: { model.phase == .on || model.phase == .connecting }, set: { _ in model.toggle() }))
                    .toggleStyle(.switch).labelsHidden().disabled(model.phase == .stopping || model.servers.isEmpty)
            }
            if model.phase == .on { TrafficRates() }
            Divider()
            if let mode = model.scanMode {
                HStack {
                    ProgressView(value: Double(model.scanDone), total: Double(max(model.scanTotal, 1)))
                    Button("Stop") { model.cancelScan() }.controlSize(.small)
                }
                .help(mode == .quick ? "Quick scan" : "Advanced scan")
            } else {
                HStack {
                    Button("Quick Scan") { model.scan(.quick) }
                    Button("Advanced Scan") { model.scan(.advanced) }
                }
                .disabled(model.servers.isEmpty)
            }
            HStack {
                Button("Open Waypoint") { openWindow(id: "main"); NSApp.activate() }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }
        }
        .padding(16).frame(width: 300)
        .onAppear { model.start() }
    }
}

extension AppModel {
    var statusTitle: String {
        switch phase {
        case .off: "Not connected"
        case .connecting: "Connecting…"
        case .on: isResponding ? "Connected" : "Not responding"
        case .stopping: "Disconnecting…"
        }
    }

    var statusDetail: String {
        let names = routeServers.map(\.name).joined(separator: " → ")
        switch phase {
        case .off where servers.isEmpty: return "Add a server to begin."
        case .off: return names.isEmpty ? "\(servers.count) servers, not scanned yet" : "Ready: \(names)"
        case .on: return names
        default: return names
        }
    }
}
