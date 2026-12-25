import Darwin
import Foundation

/// The result of several probes to one address.
public struct Ping: Codable, Equatable, Sendable {
    public enum Method: String, Codable, Sendable { case icmp, tcp }
    public let method: Method
    public let sent: Int
    /// Round trips in milliseconds, one per answered probe.
    public let times: [Double]

    public init(method: Method, sent: Int, times: [Double]) {
        self.method = method
        self.sent = sent
        self.times = times
    }

    public var isReachable: Bool { !times.isEmpty }
    /// Lost probes, from 0 to 1.
    public var loss: Double { sent == 0 ? 1 : 1 - Double(times.count) / Double(sent) }
    public var median: Double? {
        guard !times.isEmpty else { return nil }
        let sorted = times.sorted(), middle = sorted.count / 2
        return sorted.count % 2 == 1 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2
    }
    /// The average change between one probe and the next.
    public var jitter: Double {
        guard times.count > 1 else { return 0 }
        return zip(times, times.dropFirst()).map { abs($0 - $1) }.reduce(0, +) / Double(times.count - 1)
    }
}

public enum Pinger {
    /// Pings with the system's own tool, which needs no administrator rights.
    /// `interface` keeps the probes out of an active VPN.
    public static func icmp(_ host: String, count: Int = 5, interface: String? = nil) async -> Ping {
        guard !host.hasPrefix("-") else { return Ping(method: .icmp, sent: count, times: []) }
        var arguments = ["-n", "-c", "\(count)", "-i", "0.2", "-W", "1500", "-t", "\(count + 3)"]
        if let interface { arguments += ["-b", interface] }
        let output = await Command.run("/sbin/ping", arguments + [host], timeout: Double(count) + 6).output
        return Ping(method: .icmp, sent: count, times: Array(parse(output).prefix(count)))
    }

    static func parse(_ output: String) -> [Double] {
        output.split(whereSeparator: \.isNewline).compactMap { line in
            guard line.contains("icmp_seq"), !line.contains("DUP"), let start = line.range(of: "time=") else { return nil }
            return Double(line[start.upperBound...].prefix { $0.isNumber || $0 == "." })
        }
    }

    /// Times TCP handshakes. The name is resolved first, so DNS isn't counted.
    public static func tcp(_ host: String, port: Int, count: Int = 5, interface: String? = nil, timeout: Double = 2.5) async -> Ping {
        guard let address = await resolve(host, port: port) else { return Ping(method: .tcp, sent: count, times: []) }
        // A proxy on this Mac isn't reached through any network card.
        let index = isLoopback(address) ? 0 : interface.map { if_nametoindex($0) } ?? 0
        var times: [Double] = []
        for attempt in 0..<count {
            if Task.isCancelled { break }
            if attempt > 0 { try? await Task.sleep(for: .milliseconds(120)) }
            if let time = await background({ connect(address, interface: index, timeout: timeout) }) { times.append(time) }
            // Two failures and no answer: more probes would only cost time.
            if attempt == 1, times.isEmpty { break }
        }
        return Ping(method: .tcp, sent: count, times: times)
    }

    /// Runs blocking socket work away from Swift's own thread pool.
    static func background<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async { continuation.resume(returning: work()) }
        }
    }

    /// A socket address for `host`, IPv4 first.
    static func resolve(_ host: String, port: Int) async -> Data? {
        await background {
            var hints = addrinfo()
            hints.ai_socktype = SOCK_STREAM
            var list: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(host, "\(port)", &hints, &list) == 0 else { return nil }
            defer { freeaddrinfo(list) }
            var found: [(Int32, Data)] = []
            var next = list
            while let info = next {
                found.append((info.pointee.ai_family, Data(bytes: info.pointee.ai_addr, count: Int(info.pointee.ai_addrlen))))
                next = info.pointee.ai_next
            }
            return (found.first { $0.0 == AF_INET } ?? found.first)?.1
        }
    }

    static func isLoopback(_ address: Data) -> Bool {
        address.withUnsafeBytes { bytes in
            switch Int32(bytes.loadUnaligned(as: sockaddr.self).sa_family) {
            case AF_INET: return UInt32(bigEndian: bytes.loadUnaligned(as: sockaddr_in.self).sin_addr.s_addr) >> 24 == 127
            case AF_INET6: var host = bytes.loadUnaligned(as: sockaddr_in6.self).sin6_addr; return memcmp(&host, [UInt8](repeating: 0, count: 15) + [1], 16) == 0
            default: return false
            }
        }
    }

    /// One handshake, in milliseconds, or nil when refused or too slow.
    private static func connect(_ address: Data, interface: UInt32, timeout: Double) -> Double? {
        let family = address.withUnsafeBytes { Int32($0.loadUnaligned(as: sockaddr.self).sa_family) }
        let handle = socket(family, SOCK_STREAM, 0)
        guard handle >= 0 else { return nil }
        defer { close(handle) }
        _ = fcntl(handle, F_SETFL, fcntl(handle, F_GETFL, 0) | O_NONBLOCK)
        if interface != 0 {
            var index = interface
            let size = socklen_t(MemoryLayout<UInt32>.size)
            if family == AF_INET { setsockopt(handle, IPPROTO_IP, IP_BOUND_IF, &index, size) }
            else { setsockopt(handle, IPPROTO_IPV6, IPV6_BOUND_IF, &index, size) }
        }
        let start = DispatchTime.now().uptimeNanoseconds
        let result = address.withUnsafeBytes {
            Darwin.connect(handle, $0.baseAddress!.assumingMemoryBound(to: sockaddr.self), socklen_t(address.count))
        }
        guard result == 0 || errno == EINPROGRESS else { return nil }
        var event = pollfd(fd: handle, events: Int16(POLLOUT), revents: 0)
        guard poll(&event, 1, Int32(timeout * 1000)) == 1 else { return nil }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000
        var failure: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(handle, SOL_SOCKET, SO_ERROR, &failure, &size) == 0, failure == 0 else { return nil }
        return elapsed
    }
}

/// Runs a system tool and collects what it prints.
public enum Command {
    public struct Result: Sendable {
        public let status: Int32
        public let output: String
    }

    public static func run(_ path: String, _ arguments: [String], timeout: Double = 15, environment: [String: String]? = nil) async -> Result {
        await Pinger.background {
            let process = Process(), pipe = Pipe()
            process.executableURL = URL(fileURLWithPath: path)
            process.arguments = arguments
            if let environment { process.environment = environment }
            process.standardOutput = pipe
            process.standardError = pipe
            process.standardInput = FileHandle.nullDevice
            do { try process.run() } catch { return Result(status: -1, output: error.localizedDescription) }
            let deadline = DispatchWorkItem { if process.isRunning { process.terminate() } }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: deadline)
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            deadline.cancel()
            return Result(status: process.terminationStatus, output: String(decoding: data, as: UTF8.self))
        }
    }
}
