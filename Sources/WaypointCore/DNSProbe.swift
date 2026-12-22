import Foundation
import Network

public enum DNSProbe {
    public struct Answer: Equatable, Sendable {
        public let addresses: [String]
        public let status: Int
    }

    public enum Failure: LocalizedError {
        case invalidInput, response(Int), oversizedResponse

        public var errorDescription: String? {
            switch self {
            case .invalidInput: "Enter a domain and an HTTPS DNS resolver URL without credentials."
            case let .response(code): "The DNS resolver returned HTTP \(code)."
            case .oversizedResponse: "The DNS response exceeded the size limit."
            }
        }
    }

    public static func request(for domain: String, resolver: String) throws -> URLRequest {
        guard let host = Policy.host(domain), host.utf8.count <= 253,
              IPv4Address(host) == nil, IPv6Address(host) == nil,
              var parts = URLComponents(string: resolver.trimmingCharacters(in: .whitespacesAndNewlines)),
              parts.scheme?.lowercased() == "https", parts.host?.isEmpty == false,
              parts.user == nil, parts.password == nil, parts.fragment == nil else { throw Failure.invalidInput }
        var query = (parts.queryItems ?? []).filter { $0.name != "name" && $0.name != "type" }
        query += [URLQueryItem(name: "name", value: host), URLQueryItem(name: "type", value: "A")]
        parts.queryItems = query
        guard let url = parts.url else { throw Failure.invalidInput }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 8)
        request.setValue("application/dns-json", forHTTPHeaderField: "Accept")
        return request
    }

    public static func resolve(_ domain: String, resolver: String) async throws -> Answer {
        let request = try request(for: domain, resolver: resolver)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForResource = 10
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        let session = URLSession(configuration: config, delegate: ProbeDelegate(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else { throw Failure.response(status) }
        var body = Data()
        for try await byte in bytes {
            guard body.count < 64 << 10 else { throw Failure.oversizedResponse }
            body.append(byte)
        }
        return try decode(body)
    }

    public static func decode(_ data: Data) throws -> Answer {
        struct Payload: Decodable {
            struct Record: Decodable { let type: Int; let data: String }
            let Status: Int
            let Answer: [Record]?
        }
        let result = try JSONDecoder().decode(Payload.self, from: data)
        let values = result.Status == 0 ? (result.Answer ?? []).compactMap { record in
            record.type == 1 ? IPv4Address(record.data)?.debugDescription : nil
        } : []
        return Answer(addresses: Array(Set(values)).sorted(), status: result.Status)
    }
}
