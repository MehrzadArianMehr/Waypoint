import Foundation
import WaypointCore

@main
struct Check {
    static func main() async throws {
        let a = try ProfileImport.read("socks5://127.0.0.1:1080#Local")
        let b = try ProfileImport.read("http://user:private@proxy.example:8080")
        let c = try ProfileImport.read("vless://private@example.org:443#Imported")
        let v = Data(#"{"add":"vm.example","port":"443","ps":"VM"}"#.utf8).base64EncodedString()
        let vmess = try ProfileImport.read("vmess://\(v)")
        let wireguard = try ProfileImport.read("[Interface]\nPrivateKey=secret\n[Peer]\nEndpoint = [::1]:51820")
        precondition(a.transport == .socks5 && b.endpoint == "proxy.example:8080")
        precondition(c.transport == .vless && !c.transport.usable)
        precondition(vmess.endpoint == "vm.example:443")
        precondition(wireguard.port == 51820)
        let list = "socks5://127.0.0.1:1080\ninvalid secret-like value\n# comment\nhttp://proxy.example:8080\nhttp://proxy.example:8080"
        for input in [list, Data(list.utf8).base64EncodedString()] {
            let imported = try ProfileImport.readBatch(input)
            precondition(imported.routes.count == 2 && imported.rejectedLines == [2])
            precondition(imported.routes.map(\.transport) == [.socks5, .http])
        }
        let routes = [Route.direct, a, b, c]
        let health = [a.id: Health(latency: 100, message: "OK"), b.id: Health(latency: 145, message: "OK")]
        precondition(Policy.choose(host: "example.ir", routes: routes, health: health, overrides: [:]).route == .direct)
        precondition(Policy.choose(host: "notir.example", routes: routes, health: [:], overrides: [:]).route == nil)
        precondition(Policy.choose(host: "api.example.com", routes: routes, health: health, overrides: ["example.com": a.id, "api.example.com": b.id]).route == b)
        precondition(Policy.choose(host: "example.com", routes: routes, health: health, overrides: [:], previous: b.id).route == b)
        let dns = try DNSProbe.request(for: "api.example.com", resolver: "https://resolver.example/dns-query?type=AAAA")
        precondition(dns.url?.query() == "name=api.example.com&type=A")
        let fixture = Data(#"{"Status":0,"Answer":[{"type":5,"data":"alias.example."},{"type":1,"data":"192.0.2.2"},{"type":1,"data":"192.0.2.2"}]}"#.utf8)
        let answer = try DNSProbe.decode(fixture)
        precondition(answer.addresses == ["192.0.2.2"] && answer.status == 0)
        if CommandLine.arguments.count >= 2 {
            let url = try Probe.validate(CommandLine.arguments[1])
            let result = await Probe.measure(route: .direct, url: url)
            precondition(result.latency != nil, result.message)
            print("Direct HTTP probe: \(result.message)")
            if CommandLine.arguments.count >= 3 {
                let proxy = try ProfileImport.read(CommandLine.arguments[2])
                let target = CommandLine.arguments.count == 4 ? try Probe.validate(CommandLine.arguments[3]) : url
                let result = await Probe.measure(route: proxy, url: target)
                precondition(result.latency != nil, result.message)
                print("Explicit proxy probe: \(result.message)")
            }
        }
        print("Waypoint: profile import, suffix routing, overrides and failover scoring passed.")
    }
}
