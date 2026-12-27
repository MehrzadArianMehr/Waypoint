import Foundation
@testable import WaypointCore

// swift run waypoint-check
//     Checks parsing, scanning, ranking and routing rules. Offline.
// swift run waypoint-check --live /path/to/sing-box /path/to/lists
//     Also starts local servers for every protocol and sends real requests
//     through them. Changes no network setting on the Mac.

nonisolated(unsafe) var failures = 0
nonisolated(unsafe) var passed = 0

func expect(_ condition: Bool, _ what: String, line: Int = #line) {
    if condition { passed += 1 } else { failures += 1; print("FAIL line \(line): \(what)") }
}

func link(_ text: String, line: Int = #line) -> Server? {
    do { return try ShareLink.parse(text) } catch { expect(false, "\(text.prefix(40))… \(error)", line: line); return nil }
}

func rejects(_ text: String, line: Int = #line) { expect((try? ShareLink.parse(text)) == nil, "should reject \(text.prefix(60))", line: line) }

let id = "bf000d23-0752-40b4-affe-68f7707a9661"

func checkLinks() {
    let key = Data(repeating: 7, count: 32).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    if let s = link("vless://\(id)@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=a.com&fp=firefox&pbk=\(key)&sid=ab12&type=tcp#🇩🇪 Berlin 1") {
        expect(s.name == "🇩🇪 Berlin 1" && s.protocolName == "VLESS Reality" && s.settings["flow"] == "xtls-rprx-vision", "reality basics")
        expect(s.settings["tls"]?["reality"]?["short_id"] == "ab12" && s.settings["tls"]?["utls"]?["fingerprint"] == "firefox", "reality fields")
    }
    if let s = link("vless://\(id)@[2001:db8::1]:8443?security=tls&type=ws&host=cdn.com&path=%2Fws%3Fed%3D2048&alpn=h2,http/1.1#x") {
        expect(s.host == "2001:db8::1" && s.port == 8443, "IPv6 host")
        expect(s.settings["transport"]?["path"] == "/ws" && s.settings["transport"]?["max_early_data"] == 2048, "early data leaves the path")
        expect(s.settings["tls"]?["alpn"] == nil && s.settings["tls"]?["server_name"] == "cdn.com", "WebSocket TLS")
    }
    let vmess = #"{"v":"2","ps":"نام","add":"1.2.3.4","port":"8080","id":"\#(id)","aid":0,"net":"ws","host":"h.com","path":"/p","tls":""}"#
    if let s = link("vmess://" + Data(vmess.utf8).base64EncodedString()) {
        expect(s.name == "نام" && s.port == 8080 && s.settings["tls"] == nil && s.settings["transport"]?["headers"]?["Host"] == "h.com", "vmess JSON")
    }
    let user = Data("aes-256-gcm:p@ss:w0rd".utf8).base64EncodedString()
    for text in ["ss://\(user)@h.com:8388#a", "ss://" + Data("aes-256-gcm:p@ss:w0rd@h.com:8388".utf8).base64EncodedString() + "#a", "ss://aes-256-gcm:p%40ss%3Aw0rd@h.com:8388/#a"] {
        if let s = link(text) { expect(s.settings["password"] == "p@ss:w0rd" && s.settings["method"] == "aes-256-gcm" && s.port == 8388, "ss form \(text.prefix(30))") }
    }
    if let s = link("hy2://pw@h.com:443,5000-6000?sni=a.com&insecure=1&obfs=salamander&obfs-password=x#h") {
        expect(s.settings["server_ports"] == ["443:443", "5000:6000"] && s.skipsCertificateCheck && s.usesUDP, "hysteria2 port hopping")
    }
    if let s = link("tuic://\(id):pw@h.com:443?congestion_control=bbr&alpn=h3#t") { expect(s.settings["congestion_control"] == "bbr", "tuic") }
    if let s = link("trojan://pa%23ss@h.com:443?type=grpc&serviceName=svc#t") { expect(s.settings["password"] == "pa#ss" && s.settings["transport"]?["service_name"] == "svc" && s.settings["tls"]?["enabled"] == true, "trojan") }
    let wg = "[Interface]\nPrivateKey = \(Data(repeating: 1, count: 32).base64EncodedString())\nAddress = 10.0.0.2/32, fd00::2\n[Peer]\nPublicKey = \(Data(repeating: 2, count: 32).base64EncodedString())\nEndpoint = h.com:51820\nAllowedIPs = 0.0.0.0/0"
    if let s = link(wg) { expect(s.isEndpoint && s.settings["address"] == ["10.0.0.2/32", "fd00::2/128"], "WireGuard file") }
    rejects(wg.replacingOccurrences(of: "Address", with: "Jc = 4\nAddress"))

    expect(link("vless://myUser01@h.com:443")?.settings["uuid"] == "myUser01", "a user name in place of a UUID")
    expect(link("vless://\(id.replacingOccurrences(of: "-", with: "").uppercased())@h.com:443")?.settings["uuid"]?.stringValue == id, "a UUID without dashes")
    let rocket = Data("auto:\(id)@r.com:443".utf8).base64EncodedString()
    if let s = link("vmess://\(rocket)?remarks=R%201&obfs=websocket&obfsParam=o.com&path=/r&tls=1&peer=p.com") {
        expect(s.name == "R 1" && s.host == "r.com" && s.settings["transport"]?["headers"]?["Host"] == "o.com" && s.settings["tls"]?["server_name"] == "p.com", "Shadowrocket link")
    }
    let huge = #"{"add":"h.com","port":443,"id":"\#(id)","aid":1e300,"ps":99999999999999999999}"#
    expect(link("vmess://" + Data(huge.utf8).base64EncodedString())?.host == "h.com", "absurd numbers don't crash")
    let plugin = Data("aes-128-gcm:x".utf8).base64EncodedString()
    expect(link("ss://\(plugin)@h.com:1?plugin=v2ray-plugin%3Btls%3Bhost%3Da.com%3Bcert%3D%2Fdev%2Fzero")?.settings["plugin_opts"] == "tls;host=a.com", "a link can't name a file")
    rejects("vless://this-name-is-far-too-long-to-be-a-user@h.com:443")
    rejects("tuic://user:pw@h.com:443")
    rejects("vless://\(id)@0.0.0.0:443")
    rejects("vless://\(id)@h.com:99999")
    rejects("vless://\(id)@h.com:443?type=xhttp&security=tls")
    rejects("vless://\(id)@h.com:443?security=reality&pbk=short")
    rejects("ss://rot13:pw@h.com:1")
    rejects("trojan://@h.com:443")
    rejects("mailto:me@example.com")
    // Damaged input must never crash.
    for text in ["", "://", "vless://", "ss://#", "vmess://e30=", "ss://%%%", "hy2://a@h:x-y", "[Interface]", "vless://\(id)@[::1", "wg://a@b?address=,"] { rejects(text) }

    expect(link("vless://\(id)@h.com:443#one")?.id == link("vless://\(id)@h.com:443#two")?.id, "the name doesn't change a server's identity")
}

func checkImport() {
    let two = "# note\nvless://\(id)@a.com:443?security=tls#A\r\n\nvless://\(id)@a.com:443?security=tls#A again\ntrojan://p@b.com:443#B\nvless://@c.com:1\nhttps://example.com/news\n"
    for text in [two, Data(two.utf8).base64EncodedString()] {
        let result = ServerImport.read(text)
        expect(result.servers.map(\.name) == ["A", "B"] && result.skipped.count == 1, "list import, got \(result.servers.map(\.name)) \(result.skipped)")
    }
    let xray = #"[{"remarks":"Frankfurt","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"x.com","port":443,"users":[{"id":"\#(id)","encryption":"none","flow":""}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"s.com"},"wsSettings":{"path":"/a","headers":{"Host":"w.com"}}}},{"tag":"direct","protocol":"freedom"}]}]"#
    let fromXray = ServerImport.read(xray).servers
    expect(fromXray.count == 1 && fromXray[0].name == "Frankfurt" && fromXray[0].settings["transport"]?["headers"]?["Host"] == "w.com", "Xray JSON")
    expect(fromXray.first?.id == link("vless://\(id)@x.com:443?security=tls&type=ws&host=w.com&path=/a&sni=s.com")?.id, "the same server in two formats is one server")
    let box = #"{"outbounds":[{"type":"trojan","tag":"T","server":"t.com","server_port":443,"password":"p","detour":"evil","bind_interface":"en9","tls":{"enabled":true,"certificate_path":"/etc/passwd"}},{"type":"tor","tag":"x","executable_path":"/bin/sh"},{"type":"direct"}]}"#
    let fromBox = ServerImport.read(box).servers
    expect(fromBox.count == 1 && fromBox[0].settings["detour"] == nil && fromBox[0].settings["bind_interface"] == nil && fromBox[0].settings["tls"]?["certificate_path"] == nil, "sing-box JSON drops unsafe fields")
    let oldWG = #"{"outbounds":[{"type":"wireguard","tag":"warp","server":"w.com","server_port":2408,"local_address":["172.16.0.2/32"],"private_key":"k","peer_public_key":"p","reserved":[1,2,3],"mtu":1280}]}"#
    let warp = ServerImport.read(oldWG).servers.first
    expect(warp?.host == "w.com" && warp?.settings["server"] == nil && warp?.settings["peers"]?.items.first?["public_key"] == "p" && warp?.settings["address"] == ["172.16.0.2/32"], "older sing-box WireGuard")
    // A saved file that another program changed.
    let evil = Server(name: "x", type: "tor", host: "a", port: 1, settings: ["type": "tor", "executable_path": "/tmp/evil"])
    expect(SafeSettings.clean(evil.settings) == nil, "only known kinds of server reach the engine")
    expect(SafeSettings.clean(["type": "trojan", "server": "a", "tls": ["enabled": true, "certificate_path": "/etc/x"], "bind_interface": "en0", "headers": ["A": "b"]]) == ["type": "trojan", "server": "a", "tls": ["enabled": true], "headers": ["A": "b"]], "unknown options are dropped at every level")
    for server in fromXray + fromBox + [warp].compactMap(\.self) { expect(SafeSettings.clean(server.settings) == server.settings, "nothing Waypoint writes itself is dropped (\(server.type))") }
    expect(Subscription.isAddress("https://panel.example/sub/abc") && !Subscription.isAddress("https://u:p@proxy.example:443") && !Subscription.isAddress("vless://x"), "subscription addresses")
    var subscription = Subscription(url: "https://panel.example/sub/abc")
    subscription.read(HTTPURLResponse(url: URL(string: "https://panel.example")!, statusCode: 200, httpVersion: nil, headerFields: [
        "profile-title": "base64:" + Data("My VPN".utf8).base64EncodedString(), "subscription-userinfo": "upload=100; download=900; total=5000; expire=1893456000"])!)
    expect(subscription.name == "My VPN" && subscription.used == 1000 && subscription.total == 5000 && subscription.expires != nil, "subscription details")
    let ovpn = "client\ndev tun\nproto udp\nremote us.example.com 1195\nremote us2.example.com 1195\nremote-random\ncipher AES-256-CBC\nauth SHA512\nauth-user-pass\nverify-x509-name Server name-prefix\nkey-direction 1\n<ca>\n-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n</ca>\n<tls-auth>\n#\n-----BEGIN OpenVPN Static key V1-----\n00\n-----END OpenVPN Static key V1-----\n</tls-auth>\n"
    let vpn = ServerImport.read(ovpn, name: "USA", username: "u", password: "p").servers.first
    expect(vpn?.name == "USA" && vpn?.host == "us.example.com" && vpn?.settings["servers"]?.items.count == 2 && vpn?.settings["tls"]?["control_wrap"]?["direction"] == "client", "OpenVPN file")
    expect(vpn.flatMap { SafeSettings.clean($0.settings) } == vpn?.settings, "nothing in an OpenVPN file's settings is dropped")
    let older = ServerImport.read(ovpn.replacingOccurrences(of: "key-direction 1\n", with: "tls-auth [inline] 1\ncomp-lzo no\nns-cert-type server\n"), name: "Old").servers.first
    expect(older?.settings["compression_lzo"] == "no" && older?.settings["tls"]?["control_wrap"]?["direction"] == "client" && older?.settings["tls"]?["remote_certificate_tls"] == "none", "older OpenVPN options")
    expect(OpenVPNFile.needsLogin(ovpn) && vpn?.usesUDP == true && vpn?.settings["data_ciphers_fallback"] == "AES-256-CBC", "OpenVPN options")
}

func checkApps() async throws {
    let home = FileManager.default.temporaryDirectory.appending(path: "waypoint-check-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: home) }
    func write(_ path: String, _ text: String) throws {
        let url = home.appending(path: path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
    }
    // nekoray, in the format its source code writes.
    try write("Library/Preferences/nekoray/config/profiles/0.json", #"{"type":"vless","id":0,"gid":0,"bean":{"_v":0,"name":"N1","addr":"n.com","port":443,"pass":"\#(id)","flow":"","stream":{"net":"ws","sec":"tls","path":"/n","host":"nh.com","sni":"ns.com","insecure":false,"ed_len":0,"h_type":""}}}"#)
    try write("Library/Preferences/nekoray/config/profiles/1.json", #"{"type":"hysteria2","id":1,"bean":{"name":"N2","addr":"h.com","port":443,"password":"p","obfsPassword":"o","sni":"","allowInsecure":true}}"#)
    try write("Library/Preferences/nekoray/config/profiles/2.json", #"{"type":"chain","id":2,"bean":{"list":[0,1]}}"#)
    try write("Library/Preferences/nekoray/config/groups/0.json", #"{"id":0,"name":"g","url":"https://panel.example/sub/1","lastup":1,"order":[0,1]}"#)
    let neko = AppServers.search(AppServers.folders(bundleID: "moe.nekoray.macosx", name: "nekoray", home: home))
    expect(Set(neko.result.servers.map(\.name)) == ["N1", "N2"] && neko.subscriptions == ["https://panel.example/sub/1"], "nekoray, got \(neko.result.servers.map(\.name)) \(neko.subscriptions)")

    // An unknown app: links in a property list, in escaped JSON and in a database.
    let plist = try PropertyListSerialization.data(fromPropertyList: ["servers": ["trojan://p@pl.com:443#Plist"], "blob": Data(#"{"u":"vless:\/\/\#(id)@js.com:443?security=tls\u0026sni=q.com#Json"}"#.utf8)], format: .binary, options: 0)
    let group = home.appending(path: "Library/Group Containers/group.com.example.vpn")
    try FileManager.default.createDirectory(at: group.appending(path: "Caches"), withIntermediateDirectories: true)
    try plist.write(to: group.appending(path: "store.plist"))
    try Data("trojan://p@cached.com:443#Cached".utf8).write(to: group.appending(path: "Caches/old.txt"))
    let database = group.appending(path: "a b.db").path
    _ = await Command.run("/usr/bin/sqlite3", [database, "create table t(a integer, link text); insert into t values (1, 'ss://\(Data("aes-128-gcm:x".utf8).base64EncodedString())@db.com:1#Db');"])
    let other = AppServers.search(AppServers.folders(bundleID: "com.example.vpn", name: "Example", home: home))
    expect(Set(other.result.servers.map(\.host)) == ["pl.com", "js.com", "db.com"], "general search, got \(other.result.servers.map(\.host))")
    expect(other.result.servers.first { $0.host == "js.com" }?.settings["tls"]?["server_name"] == "q.com", "escaped link")

    // The scanner, on made-up apps.
    func app(_ name: String, _ bundle: String, tool: String? = nil) throws -> String {
        let path = "Applications/\(name).app"
        try write("\(path)/Contents/Info.plist", "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>\(bundle)</string><key>CFBundleShortVersionString</key><string>2.1</string></dict></plist>")
        if let tool {
            try write("\(path)/Contents/MacOS/\(tool)", "x")
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: home.appending(path: "\(path)/Contents/MacOS/\(tool)").path)
        }
        return home.appending(path: path).path
    }
    let catalog = Catalog(apps: [.init(name: "Known VPN", kind: .service, macBundleIDs: ["com.known.vpn"], macAppNames: ["Known.app"], windowsExecutables: [], protocols: ["OpenVPN"], engine: "")])
    expect(AppScanner.inspect(try app("Renamed", "com.known.vpn"), catalog: catalog, running: [])?.name == "Known VPN", "found by ID after a rename")
    expect(AppScanner.inspect(try app("Known", "com.other.thing"), catalog: catalog, running: []) == nil, "a shared name isn't enough")
    expect(AppScanner.inspect(try app("New", "com.new.app", tool: "xray-darwin-arm64"), catalog: catalog, running: [])?.evidence == .engine("xray"), "found by engine")
    expect(AppScanner.inspect(try app("Notes", "com.notes.app", tool: "clashing"), catalog: catalog, running: []) == nil, "similar tool names don't count")
    expect(ExpressVPN.parse("smart\nusa-new-york\nuk-london\nError: x\n").map(\.name) == ["Best location", "UK London", "USA New York"], "ExpressVPN locations")
}

func checkNetwork() {
    let table = "Destination Gateway Flags Netif Expire\n0/1 100.64.0.5 UGScg utun6\ndefault 192.168.1.1 UGScg en0\n128.0/1 100.64.0.5 UGSc utun6\ndefault link#20 UCSIg utun3\n"
    expect(LocalRoute.parse(table) == LocalRoute(interface: "en0", gateway: "192.168.1.1", activeTunnel: "utun6"), "routes with a VPN")
    expect(LocalRoute.parse("default 192.168.1.1 UGScg en0\ndefault link#20 UCSIg utun3\n")?.activeTunnel == nil, "an idle tunnel isn't a VPN")
    expect(LocalRoute.parse("") == nil, "no network")
    let output = "64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=12.5 ms\nRequest timeout for icmp_seq 1\n64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=14.5 ms\n"
    let ping = Ping(method: .icmp, sent: 4, times: Pinger.parse(output))
    expect(ping.times == [12.5, 14.5] && ping.loss == 0.5 && ping.median == 13.5 && ping.jitter == 2, "ping output")

    let servers = (1...15).compactMap { link("vless://\(id)@s\($0).com:443?security=tls#S\($0)") }
    func result(_ index: Int, _ time: Double?, tried: Bool = true, lost: Int = 0) -> (String, ScanResult) {
        (servers[index].id, ScanResult(serverID: servers[index].id, date: .now, ping: Ping(method: .tcp, sent: 5, times: Array(repeating: 20, count: 5 - lost)), throughServer: time, wasTried: tried))
    }
    var results = Dictionary(uniqueKeysWithValues: [result(0, 300), result(1, 120), result(2, nil), result(3, 130, lost: 2), result(4, 90)])
    let order = Scanner.ranked(servers, by: results).map(\.name)
    expect(Array(order.prefix(4)) == ["S5", "S2", "S1", "S4"], "fast first, lossy later: \(order.prefix(5))")
    expect(order.last == "S3", "a server that failed the real request is last, behind untested ones")
    expect(Set(Scanner.targets(.quick, servers: servers, results: results).map(\.name)) == ["S5", "S2", "S1", "S4"], "Quick covers what worked last time")
    expect(Scanner.targets(.quick, servers: servers, results: [:]).count == 15 && Scanner.targets(.advanced, servers: servers, results: results).count == 15, "Advanced covers everything")
    for index in 0..<15 { let (id, value) = result(index, Double(100 + index)); results[id] = value }
    expect(Scanner.targets(.quick, servers: servers, results: results).count == 10, "Quick stops at ten")
}

func checkRules() throws {
    expect(SiteRule.clean(" https://www.Example.com/a?b ") == "example.com" && SiteRule.clean("a b") == nil && SiteRule.clean("..") == nil && SiteRule.clean("x..y") == nil, "site names")
    expect(SiteRule.clean("ir") == "ir" && SiteRule.clean("ایران.ایران")?.hasPrefix("xn--") == true, "short and Persian names")
    expect(SiteRule.clean("149.154.167.51") == "149.154.167.51" && SiteRule.clean("https://1.2.3.4:8080/x") == "1.2.3.4" && SiteRule.clean("2A02:4780::1") == "2a02:4780::1" && SiteRule.clean("[::1]:80") == "::1", "addresses stay whole")
    let addresses = [SiteRule(site: "1.2.3.4", action: .block)!, SiteRule(site: "2a02::1", action: .block)!]
    expect(Config.addressFile(.block, rules: addresses)["rules"] == [["ip_cidr": ["1.2.3.4/32", "2a02::1/128"]]] && Config.ruleFile(.block, rules: addresses)["rules"] == [], "address rules have their own file")
    let rules = [SiteRule(site: "example.com", action: .direct)!, SiteRule(site: "api.example.com", action: .vpn)!]
    let direct = try String(decoding: Config.ruleFile(.direct, rules: rules).encoded(), as: UTF8.self)
    expect(direct.contains("\"invert\" : true") && direct.contains("api.example.com"), "the longer name wins")
    let a = link("vless://\(id)@a.com:443?security=tls#A")!, b = link("trojan://p@b.com:443#B")!, web = link("http://u:p@w.com:80#W")!, quick = link("hy2://p@q.com:443#Q")!
    let runtime = Config.Runtime(apiPort: 1, secret: "s", rulesFolder: URL(fileURLWithPath: "/tmp"), hasIranLists: true)
    var preferences = Preferences()
    preferences.hops = [a.id, b.id]
    let chained = try Config.connection(servers: [a, b], preferences: preferences, runtime: runtime)
    let hop = chained["outbounds"]?.items.first { $0["tag"] == "hop2" }
    expect(hop?["detour"]?.stringValue == a.id && hop?["server"] == "b.com", "the second stop dials through the first")
    expect(chained["outbounds"]?.items.first { $0["tag"] == "vpn" }?["outbounds"] == ["hop2"], "the chain is the only way out")
    expect(chained["outbounds"]?.items.filter { $0["server"] != nil }.map { $0["detour"] == nil } == [true, false], "only the first stop is contacted directly")
    expect(chained["experimental"]?["cache_file"] == nil, "no earlier choice can come back")
    expect(try !String(decoding: chained.encoded(), as: UTF8.self).contains("geoip-ir"), "with a chain, no list sends traffic outside it")
    let wgText = "[Interface]\nPrivateKey = \(Data(repeating: 1, count: 32).base64EncodedString())\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = \(Data(repeating: 2, count: 32).base64EncodedString())\nEndpoint = last.example.com:51820"
    let wg = link(wgText)!
    preferences.hops = [a.id, wg.id]
    let hidden = try Config.connection(servers: [a, wg], preferences: preferences, runtime: runtime)
    expect(hidden["endpoints"]?.items.first?["domain_resolver"] == "dns-hop2" && hidden["dns"]?["servers"]?.items.first { $0["tag"] == "dns-hop2" }?["detour"]?.stringValue == a.id, "the last stop's name is looked up through the stop before it")
    expect(hidden["route"]?["rules"]?.items.first == ["inbound": ["hop2"], "action": "reject"], "a WireGuard server can't connect to this Mac")
    expect(try Config.scan(servers: [a, wg], runtime: runtime)["route"]?["rules"]?.items.first?["inbound"]?.items.first?.stringValue == wg.id, "not during scans either")
    var inside = runtime; inside.outerTunnel = "utun7"
    expect(try Config.connection(servers: [a], preferences: Preferences(), runtime: inside)["dns"]?["servers"]?.items.first?["type"] == "https", "names don't bypass another VPN")
    let whole = try Config.connection(servers: [a], preferences: Preferences(), runtime: runtime)["inbounds"]?.items.last
    expect(whole?["route_address"]?.items.contains { $0.stringValue?.hasSuffix("/1") == true } == false, "the tunnel doesn't take another VPN's routes")
    func fails(_ hops: [Server], _ error: ConfigError) { preferences.hops = hops.map(\.id); expect({ do { _ = try Config.connection(servers: [a, b, web, quick], preferences: preferences, runtime: runtime); return false } catch let e as ConfigError { return e == error } catch { return false } }(), "\(error)") }
    fails([a, a], .hopRepeated)
    fails([web, quick], .hopNeedsUDP(first: "W", next: "Q"))
    fails([a, link("ss://aes-128-gcm:x@s.com:1#S")!, quick], .hopMissing)
    expect((try? Config.dnsServer("178.22.122.100", tag: "x"))?["type"] == "udp" && (try? Config.dnsServer("https://free.shecan.ir/dns-query", tag: "x"))?["domain_resolver"] == "dns-local" && (try? Config.dnsServer("hello", tag: "x")) == nil, "DNS addresses")
    expect((try? JSONDecoder().decode(Preferences.self, from: Data("{}".utf8))) == Preferences(), "old settings files still open")
}

/// Counts how often each server was asked, and fails the first `misses` times.
actor FlakyWeb {
    private(set) var asked = 0, last: ScanResult?
    let misses: Int
    init(misses: Int) { self.misses = misses }
    func request() -> Double? { asked += 1; return asked > misses ? 300 : nil }
    func record(_ result: ScanResult) { last = result }
}

func checkSecondTry() async {
    // A UDP server is tried whether or not it answers pings, so this needs no
    // server and no internet.
    let server = link("hysteria2://p@127.0.0.1:9#Q")!
    for (misses, works, asked) in [(0, true, 1), (1, true, 2), (9, false, 2)] {
        let web = FlakyWeb(misses: misses)
        await Scanner.run([server], interface: nil, tryRequest: { _ in await web.request() }) { await web.record($0) }
        expect(await web.last?.works == works, "\(misses) lost requests: works is \(works)")
        expect(await web.asked == asked, "\(misses) lost requests: asked \(asked) times")
    }
}

@main struct Check {
    static func main() async throws {
        checkLinks()
        checkImport()
        try await checkApps()
        checkNetwork()
        await checkSecondTry()
        try checkRules()
        try await UpdateCheck().run()
        let arguments = CommandLine.arguments
        if arguments.count >= 3, arguments[1] == "--live" {
            try await Live(engine: URL(fileURLWithPath: arguments[2]), lists: arguments.count > 3 ? URL(fileURLWithPath: arguments[3]) : nil).run()
        }
        print(failures == 0 ? "All \(passed) checks passed." : "\(failures) of \(passed + failures) checks failed.")
        exit(failures == 0 ? 0 : 1)
    }
}
