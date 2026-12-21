import Foundation
import Network

public enum Probe {
    public static func validate(_ input: String) throws -> URL {
        guard let parts = URLComponents(string: input.trimmingCharacters(in: .whitespacesAndNewlines)),
              ["https", "http"].contains(parts.scheme?.lowercased() ?? ""), let url = parts.url,
              parts.host?.isEmpty == false, parts.user == nil, parts.password == nil else {
            throw RouteError.invalidDestination
        }
        return url
    }

    public static func measure(route: Route, url: URL) async -> Health {
        guard route.transport.usable else { return Health(latency: nil, message: RouteError.unsupportedProbe.localizedDescription) }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 6
        config.timeoutIntervalForResource = 8
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.urlCache = nil
        if route.transport == .direct {
            config.connectionProxyDictionary = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0,
                                                "ProxyAutoConfigEnable": 0, "ProxyAutoDiscoveryEnable": 0]
        } else if let port = route.port.flatMap(NWEndpoint.Port.init(rawValue:)) {
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(route.host), port: port)
            var proxy = if route.transport == .socks5 {
                ProxyConfiguration(socksv5Proxy: endpoint)
            } else {
                ProxyConfiguration(httpCONNECTProxy: endpoint,
                                   tlsOptions: route.transport == .https ? NWProtocolTLS.Options() : nil)
            }
            proxy.allowFailover = false
            if let username = route.username, let password = route.password {
                proxy.applyCredential(username: username, password: password)
            }
            config.proxyConfigurations = [proxy]
        }
        let delegate = ProbeDelegate()
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        let start = ContinuousClock.now
        do {
            let (_, response) = try await session.data(for: request)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(status) else { throw RouteError.badResponse(status) }
            if route.transport != .direct && !delegate.usedProxy { throw RouteError.proxyNotUsed }
            let elapsed = start.duration(to: .now).components
            let milliseconds = Double(elapsed.seconds) * 1_000 + Double(elapsed.attoseconds) / 1e15
            return Health(latency: milliseconds, message: "\(Int(milliseconds)) ms · HTTP \(status)")
        } catch {
            return Health(latency: nil, message: error.localizedDescription)
        }
    }
}

private final class ProbeDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var proxied = false
    var usedProxy: Bool { lock.withLock { proxied } }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        lock.withLock { proxied = metrics.transactionMetrics.last?.isProxyConnection == true }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? { nil }
}
