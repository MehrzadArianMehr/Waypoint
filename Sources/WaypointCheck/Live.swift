import Foundation
@testable import WaypointCore

/// Real traffic through real servers, all on this Mac.
struct Live {
    let engine: URL
    let lists: URL?
    let folder = FileManager.default.temporaryDirectory.appending(path: "waypoint-live-\(UUID().uuidString.prefix(8))")

    func openssl(_ arguments: [String]) async throws {
        let result = await Command.run("/usr/bin/openssl", arguments, timeout: 30)
        guard result.status == 0 else { throw EngineError.failed("openssl: \(result.output)") }
    }

    func file(_ name: String) -> String { folder.appending(path: name).path }
    func lines(_ name: String) throws -> JSON {
        .strings(try String(contentsOfFile: file(name), encoding: .utf8).split(whereSeparator: \.isNewline).map(String.init))
    }

    func run() async throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        // One certificate authority and one certificate for every server.
        try await openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=Waypoint test CA", "-keyout", file("ca.key"), "-out", file("ca.pem")])
        try await openssl(["req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=server", "-keyout", file("s.key"), "-out", file("s.csr")])
        try "subjectAltName=DNS:test.local\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n".write(toFile: file("ext"), atomically: true, encoding: .utf8)
        try await openssl(["x509", "-req", "-in", file("s.csr"), "-CA", file("ca.pem"), "-CAkey", file("ca.key"), "-CAcreateserial", "-days", "30", "-extfile", file("ext"), "-out", file("s.pem")])

        func keys(_ kind: String) async -> [String] {
            await Command.run(engine.path, ["generate", kind]).output.split(whereSeparator: \.isNewline).compactMap { $0.split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces) }
        }
        let reality = await keys("reality-keypair"), wgServer = await keys("wg-keypair"), wgClient = await keys("wg-keypair")
        let password16 = Data(repeating: 9, count: 16).base64EncodedString()

        let tls: JSON = ["enabled": true, "certificate_path": .string(file("s.pem")), "key_path": .string(file("s.key"))]
        let users: JSON = [["uuid": .string(id)]], secrets: JSON = [["password": "pw"]]
        var h3 = tls; h3["alpn"] = ["h3"]
        var next = 21100
        var inbounds: [JSON] = [], links: [(name: String, link: String)] = []
        func add(_ name: String, _ inbound: JSON, _ link: (Int) -> String) {
            next += 1
            var inbound = inbound
            inbound["tag"] = .string(name)
            inbound["listen"] = "127.0.0.1"
            inbound["listen_port"] = .number(Double(next))
            inbounds.append(inbound)
            links.append((name, link(next) + "#" + name))
        }
        let t = "insecure=1&sni=test.local"
        add("vless-vision", ["type": "vless", "users": [["uuid": .string(id), "flow": "xtls-rprx-vision"]], "tls": tls]) { "vless://\(id)@127.0.0.1:\($0)?security=tls&flow=xtls-rprx-vision&fp=chrome&\(t)" }
        add("vless-ws", ["type": "vless", "users": users, "tls": tls, "transport": ["type": "ws", "path": "/ws", "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"]]) { "vless://\(id)@127.0.0.1:\($0)?security=tls&type=ws&host=test.local&path=%2Fws%3Fed%3D2048&\(t)" }
        add("vless-upgrade", ["type": "vless", "users": users, "transport": ["type": "httpupgrade", "path": "/up"]]) { "vless://\(id)@127.0.0.1:\($0)?type=httpupgrade&host=a.com&path=/up" }
        add("reality", ["type": "vless", "users": [["uuid": .string(id), "flow": "xtls-rprx-vision"]], "tls": ["enabled": true, "server_name": "www.microsoft.com", "reality": ["enabled": true, "handshake": ["server": "www.microsoft.com", "server_port": 443], "private_key": .string(reality[0]), "short_id": ["ab12"]]]]) { "vless://\(id)@127.0.0.1:\($0)?security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&fp=chrome&pbk=\(reality[1])&sid=ab12" }
        add("vmess-ws", ["type": "vmess", "users": users, "transport": ["type": "ws", "path": "/v"]]) { "vmess://" + Data(#"{"ps":"vmess-ws","add":"127.0.0.1","port":\#($0),"id":"\#(id)","aid":"0","net":"ws","path":"/v","host":"a.com"}"#.utf8).base64EncodedString() }
        add("vmess-http", ["type": "vmess", "users": users, "transport": ["type": "http", "method": "GET", "path": "/h"]]) { "vmess://\(id)@127.0.0.1:\($0)?encryption=auto&type=tcp&headerType=http&path=/h&host=a.com" }
        add("trojan-grpc", ["type": "trojan", "users": secrets, "tls": tls, "transport": ["type": "grpc", "service_name": "svc"]]) { "trojan://pw@127.0.0.1:\($0)?type=grpc&serviceName=svc&\(t)" }
        add("ss-aead", ["type": "shadowsocks", "method": "chacha20-ietf-poly1305", "password": "p:w"]) { "ss://" + Data("chacha20-ietf-poly1305:p:w".utf8).base64EncodedString() + "@127.0.0.1:\($0)" }
        add("ss-2022", ["type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": .string(password16)]) { "ss://2022-blake3-aes-128-gcm:\(password16.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!)@127.0.0.1:\($0)" }
        add("hysteria2", ["type": "hysteria2", "users": secrets, "tls": h3, "obfs": ["type": "salamander", "password": "ob"]]) { "hysteria2://pw@127.0.0.1:\($0)?obfs=salamander&obfs-password=ob&\(t)" }
        add("tuic", ["type": "tuic", "users": [["uuid": .string(id), "password": "pw"]], "tls": h3]) { "tuic://\(id):pw@127.0.0.1:\($0)?congestion_control=bbr&alpn=h3&\(t)" }
        add("anytls", ["type": "anytls", "users": secrets, "tls": tls]) { "anytls://pw@127.0.0.1:\($0)?\(t)" }
        add("socks", ["type": "socks", "users": [["username": "u", "password": "p"]]]) { "socks://u:p@127.0.0.1:\($0)" }
        add("http", ["type": "http", "users": [["username": "u", "password": "p"]]]) { "http://u:p@127.0.0.1:\($0)" }

        let wireGuard: JSON = ["type": "wireguard", "tag": "wg", "address": ["10.77.0.1/24"], "private_key": .string(wgServer[0]), "listen_port": 21190,
                               "peers": [["public_key": .string(wgClient[1]), "allowed_ips": ["10.77.0.2/32"]]]]
        let openVPN: JSON = ["type": "openvpn-server", "tag": "ovpn", "listen": "127.0.0.1", "listen_port": 21191, "network": "tcp", "address": ["10.78.0.1/24"],
                             "users": [["username": "u", "password": "p"]],
                             "tls": ["certificate": try lines("s.pem"), "key": try lines("s.key"), "verify_client_certificate": "none"]]
        var servers = links.compactMap { link($0.link) }
        expect(servers.count == links.count, "every live link parses")
        if let wg = link("[Interface]\nPrivateKey = \(wgClient[0])\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = \(wgServer[1])\nEndpoint = 127.0.0.1:21190\nAllowedIPs = 0.0.0.0/0") {
            var wg = wg; wg.name = "wireguard"; servers.append(wg)
        }

        func serverConfig(_ endpoints: [JSON]) -> JSON {
            ["log": ["level": "info", "output": .string(file("server.log"))], "dns": ["servers": [["type": "local", "tag": "l"]], "strategy": "ipv4_only"],
             "inbounds": .array(inbounds + [["type": "http", "tag": "attack", "listen": "127.0.0.1", "listen_port": 21180]]),
             "outbounds": [["type": "direct", "tag": "direct"]], "endpoints": .array(endpoints),
             "route": ["default_domain_resolver": "l", "rules": [["inbound": ["attack"], "outbound": "wg"]], "final": "direct"]]
        }
        // OpenVPN's server options are checked first, so a mismatch there
        // doesn't hide the other protocols.
        var endpoints = [wireGuard, openVPN]
        try serverConfig(endpoints).encoded().write(to: folder.appending(path: "server.json"))
        let verdict = await Command.run(engine.path, ["check", "--disable-color", "-c", file("server.json")])
        if verdict.status != 0 {
            print("note: OpenVPN test server not started: \(Engine.reason(in: verdict.output))")
            endpoints = [wireGuard]
            try serverConfig(endpoints).encoded().write(to: folder.appending(path: "server.json"))
        }
        let server = Process()
        server.executableURL = engine
        server.arguments = ["run", "--disable-color", "-c", file("server.json")]
        server.standardError = FileHandle(forWritingAtPath: "/dev/null")
        try server.run()
        defer { server.terminate() }
        try await Task.sleep(for: .seconds(2))
        expect(server.isRunning, "the test server runs")
        func serverLog() -> String { (try? String(contentsOfFile: file("server.log"), encoding: .utf8)) ?? "" }

        let waypoint = try Engine(home: folder.appending(path: "home"), binary: engine, lists: lists)
        if endpoints.count == 2 {
            let ca = try String(contentsOfFile: file("ca.pem"), encoding: .utf8)
            servers += ServerImport.read("client\ndev tun\nproto tcp\nremote 127.0.0.1 21191\nauth-user-pass\nverify-x509-name server name\n<ca>\n\(ca)</ca>\n", name: "openvpn", username: "u", password: "p").servers
        }

        // 1. One broken server doesn't stop the others.
        var broken = servers[0].settings
        broken["flow"] = "made-up"
        let (usable, rejected) = try await waypoint.usable(servers + [Server(name: "broken", type: "vless", host: "127.0.0.1", port: 1, settings: broken)])
        expect(rejected.map(\.name) == ["broken"] && usable.count == servers.count, "broken servers are set aside, rejected \(rejected.map(\.name))")

        // 2. A scan measures every protocol with a real web request.
        let dead = link("vless://\(id)@127.0.0.1:9?security=tls#dead")!
        let scan = try await waypoint.startScan(usable + [dead])
        let results = Results()
        await Scanner.run(usable + [dead], interface: await LocalRoute.current()?.interface, tryRequest: { await scan.api.delay(of: $0.id) }) { await results.add($0) }
        for server in usable {
            let result = await results.all[server.id]
            print("  \(server.name.padding(toLength: 14, withPad: " ", startingAt: 0)) \(result?.throughServer.map { "\(Int($0)) ms" } ?? "no answer")")
            // The engine binds these two to the network card, which can't
            // reach a server on this same Mac. The chains below test them.
            if !server.isEndpoint { expect(result?.works == true, "\(server.name) carries traffic") }
        }
        expect(await results.all[dead.id]?.works == false, "a dead server is reported dead")
        if ProcessInfo.processInfo.environment["SHOW_LOG"] != nil { print(waypoint.log(of: scan)); print("server:", serverLog()) }
        await waypoint.stop(scan)
        expect(waypoint.status(of: scan) != .running, "the scan engine stops")

        // 3. A connection, with live rules.
        var preferences = Preferences()
        preferences.coverage = .manual
        preferences.port = 21090
        let ws = usable.first { $0.name == "vless-ws" }!, ss = usable.first { $0.name == "ss-aead" }!
        preferences.selected = ws.id
        let session = try await waypoint.connect(usable, preferences: preferences)
        func visit(_ url: String) async -> Int { await status(url, port: preferences.port) }
        func usedDirect(_ host: String) async -> Bool? { await session.api.traffic()?.connections.first { $0.site.hasSuffix(host) }?.isDirect }
        expect(await visit("https://example.com/") == 200, "a site opens through the VPN")
        expect(await session.api.current() == ws.id, "the chosen server is in use")
        expect(serverLog().contains("vless[vless-ws]: [0] inbound connection to example.com:443") || serverLog().contains("inbound/vless[vless-ws]"), "the server saw the request")
        let direct = await visit("https://www.digikala.com/")
        expect((200..<500).contains(direct) && !serverLog().contains("digikala.com"), "an Iranian site stays off the VPN (HTTP \(direct))")
        try Config.writeRules([SiteRule(site: "example.com", action: .direct)!, SiteRule(site: "example.org", action: .block)!, SiteRule(site: "digikala.com", action: .vpn)!], to: waypoint.rulesFolder)
        try await Task.sleep(for: .seconds(2))
        let before = serverLog().components(separatedBy: "example.com:443").count
        expect(await visit("https://example.com/") == 200 && serverLog().components(separatedBy: "example.com:443").count == before, "a new rule applies without reconnecting")
        expect(await visit("https://example.org/") == 0, "a blocked site doesn't open")
        _ = await visit("https://www.digikala.com/")
        expect(serverLog().contains("digikala.com"), "a rule can send an Iranian site through the VPN")
        func lookup(_ name: String) async -> String {
            await Command.run("/usr/bin/curl", ["-s", "-m", "10", "-H", "Authorization: Bearer \(session.api.secret)", "http://127.0.0.1:\(session.api.port)/dns/query?name=\(name)&type=A"]).output
        }
        expect(await lookup("t3." + session.checkName).contains(Config.tunnelDNS), "the engine answers the name that proves lookups reach it")
        expect(await !lookup("nas.lan").contains("8.8.8.8") && !serverLog().contains("nas.lan"), "names at home stay at home")
        expect(await session.api.select(ss.id), "switching servers")
        expect(await visit("https://www.wikipedia.org/") < 400 && serverLog().contains("inbound/shadowsocks[ss-aead]"), "the new server carries traffic")
        _ = await usedDirect("example.com")
        do { _ = try await waypoint.connect(usable, preferences: preferences); expect(false, "a busy port is noticed") } catch { expect(error as? EngineError == .portBusy(21090), "a busy port is named: \(error)") }
        await waypoint.stop(session)
        expect(Engine.isFree(preferences.port), "the port is free after disconnecting")

        // 4. Multi-hop: each stop sees only the next one.
        let chains = ProcessInfo.processInfo.environment["CHAINS"]?.split(separator: ",").map { $0.split(separator: ">").map(String.init) }
            ?? [["vless-ws", "trojan-grpc"], ["vless-ws", "hysteria2"], ["vless-vision", "openvpn"], ["trojan-grpc", "wireguard"]]
        for chain in chains {
            let first = chain[0], second = chain[1]
            guard let a = usable.first(where: { $0.name == first }), let b = usable.first(where: { $0.name == second }) else { print("  skipped \(first) → \(second)"); continue }
            preferences.hops = [a.id, b.id]
            preferences.selected = nil
            let mark = serverLog().count
            let session = try await waypoint.connect(usable, preferences: preferences)
            let ready = await session.api.opensTheWeb()
            let code = await visit("https://example.net/")
            let log = String(serverLog().dropFirst(mark)).split(whereSeparator: \.isNewline)
            let entry = log.filter { $0.contains("[\(first)]") && $0.contains("connection to") }
            print("  \(first) → \(second): HTTP \(code)\(ready ? "" : ", never ready")")
            expect(code == 200 || code == 404, "\(first) → \(second) opens a site (HTTP \(code))")
            let seen = second == "openvpn" ? "ovpn" : second == "wireguard" ? "wg" : second
            expect(log.contains { $0.contains("[\(seen)]") && $0.contains("example.net") } || log.contains { $0.contains("[\(seen)]") && $0.contains("inbound connection to") }, "\(second) carries the last leg")
            expect(!entry.isEmpty && !entry.contains { $0.contains("example.net") }, "\(first) never learns the site")
            expect(entry.contains { $0.contains("127.0.0.1:\(b.port)") }, "\(first) only sees \(second)")
            if second == "wireguard" {
                // The WireGuard server tries to open Waypoint's own control
                // port. Answering at all, even with an error, is a failure.
                let reply = await Command.run("/usr/bin/curl", ["-s", "-o", "/dev/null", "-m", "6", "-x", "http://127.0.0.1:21180", "-w", "%{http_code}", "http://10.77.0.2:\(session.api.port)/version"]).output
                expect(serverLog().contains("[attack]") && !reply.hasSuffix("401") && !reply.hasSuffix("200"), "a WireGuard server can't reach this Mac (\(reply))")
            }
            if ProcessInfo.processInfo.environment["SHOW_LOG"] != nil { print(log.suffix(14).joined(separator: "\n")); print("client:", waypoint.log(of: session)) }
            await waypoint.stop(session)
        }

        // 5. If Waypoint disappears, so does its engine.
        let helper = Process()
        helper.executableURL = URL(fileURLWithPath: "/bin/sleep")
        helper.arguments = ["3"]
        try helper.run()
        let orphan = folder.appending(path: "orphan")
        try FileManager.default.createDirectory(at: orphan, withIntermediateDirectories: true)
        try Config.scan(servers: [ws], runtime: .init(apiPort: 21099, secret: "x", rulesFolder: orphan, hasIranLists: false)).encoded().write(to: orphan.appending(path: "c.json"))
        let watcher = Process()
        watcher.executableURL = URL(fileURLWithPath: "/bin/bash")
        watcher.arguments = ["-c", Engine.supervisor, "waypoint", "\(helper.processIdentifier)", engine.path, orphan.appending(path: "c.json").path, orphan.path, orphan.appending(path: "stop").path, "x", "0", "", "", "", "", "", ""]
        try watcher.run()
        let api = EngineAPI(port: 21099, secret: "x")
        try await Task.sleep(for: .seconds(2))
        expect(await api.isUp(), "the engine runs while its owner lives")
        try await Task.sleep(for: .seconds(4))
        expect(await !api.isUp() && !watcher.isRunning, "the engine stops when its owner is gone")
        expect((try? Data(contentsOf: orphan.appending(path: "config.json")))?.isEmpty == true, "no passwords stay behind")
    }

    actor Results {
        var all: [String: ScanResult] = [:]
        func add(_ result: ScanResult) { all[result.serverID] = result }
    }

    /// The HTTP status of `url` through the local port, or 0.
    func status(_ url: String, port: Int) async -> Int {
        let result = await Command.run("/usr/bin/curl", ["-s", "-o", "/dev/null", "-m", "25", "-x", "http://127.0.0.1:\(port)", "-w", "%{http_code}", url], timeout: 30)
        return Int(result.output.suffix(3)) ?? 0
    }
}
