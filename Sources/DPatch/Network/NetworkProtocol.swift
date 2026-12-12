import CryptoKit
import Foundation
import Network

/// How an admin copy and a shared Mac talk (docs/plans/network.md): Bonjour to find each other,
/// TLS 1.2 with their connection key as the pre-shared key, and length-prefixed JSON frames.
enum NetworkProtocol {
    /// Shared Macs advertise this; its TXT record carries the Mac key's fingerprint.
    static let serviceType = "_dpatch._tcp"
    /// An admin copy advertises this only while Add a Mac is open.
    static let pairingType = "_dpatch-pair._tcp"
    static let version = 1
    /// No frame is bigger than this (results.json for a Mac with thousands of findings is a few MB).
    static let maxFrame = 64 << 20

    /// The TLS settings for both ends. Only `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` is offered:
    /// it's forward-secret, and TLS 1.3 with a pre-shared key doesn't work in Network.framework.
    /// Session resumption is off, so a removed key stops working at once (the spike found a resumed
    /// session got past a wrong key).
    static func tls(keys: [(identity: String, key: SymmetricKey)]) -> NWProtocolTLS.Options {
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        for entry in keys {
            let key = entry.key.withUnsafeBytes { DispatchData(bytes: $0) }
            let identity = Data(entry.identity.utf8).withUnsafeBytes { DispatchData(bytes: $0) }
            sec_protocol_options_add_pre_shared_key(options, key as __DispatchData, identity as __DispatchData)
        }
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv12)
        sec_protocol_options_append_tls_ciphersuite(options, tls_ciphersuite_t(rawValue: 0xCCAC)!)
        sec_protocol_options_set_tls_resumption_enabled(options, false)
        return tls
    }

    static func parameters(keys: [(identity: String, key: SymmetricKey)]) -> NWParameters {
        let p = NWParameters(tls: tls(keys: keys))
        p.includePeerToPeer = false
        return p
    }

    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }()

    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()
}

// MARK: - Messages

/// What an admin copy asks a shared Mac for.
enum NetworkRequest: String, Codable {
    case status, results, audit
}

/// A shared Mac's answer: its status, or one of its saved files as it is on disk.
struct NetworkResponse: Codable {
    var error: String?
    var status: MacStatus?
    var file: Data?
}

/// A shared Mac at a glance, for the admin's list.
struct MacStatus: Codable, Equatable {
    var name: String
    var model: String
    var macOS: String
    var dpatchVersion: String
    var scannedAt: Date?
    var auditedAt: Date?
    /// Distinct CVEs, from the last scan.
    var cves: Int
    var fixable: Int
    var critical: Int
    var exploited: Int
    /// Audit results to act on: Recommended, then Worth considering.
    var recommended: Int
    var consider: Int
    var topRecommendation: String?

    static func make(name: String, result: ScanResult?, audit: AuditReport?) -> MacStatus {
        let findings = result?.findings ?? []
        func distinct(_ f: [Finding]) -> Int { Set(f.map(\.cve.id)).count }
        let active = audit?.active(ignoring: Prefs.auditIgnored) ?? []
        return MacStatus(
            name: name, model: Self.hardwareModel,
            macOS: ProcessInfo.processInfo.operatingSystemVersionString,
            dpatchVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?",
            scannedAt: result?.scannedAt, auditedAt: audit?.ranAt,
            cves: distinct(findings), fixable: distinct(findings.filter { $0.fix != nil }),
            critical: distinct(findings.filter { $0.cve.severity == .critical }),
            exploited: distinct(findings.filter(\.isKnownExploited)),
            recommended: active.filter { $0.status == .recommended }.count,
            consider: active.filter { $0.status == .consider }.count,
            topRecommendation: active.first { $0.status == .recommended }?.title)
    }

    /// e.g. "Mac16,10".
    static var hardwareModel: String {
        var size = 0
        sysctlbyname("hw.model", nil, &size, nil, 0)
        var buffer = [CChar](repeating: 0, count: max(size, 1))
        sysctlbyname("hw.model", &buffer, &size, nil, 0)
        return String(cString: buffer)
    }
}

/// Pairing (Add a Mac): the admin copy says who it is, the Mac answers with its own key, and the
/// admin's user confirms. This runs without TLS, because there's no shared key yet: each side
/// checks the other's fingerprint on screen instead.
struct PairingHello: Codable {
    var version: Int
    var name: String
    var publicKey: Data
}

struct PairingJoin: Codable {
    var name: String
    var publicKey: Data
}

struct PairingAnswer: Codable {
    var accepted: Bool
}

// MARK: - Framing

enum NetworkError: LocalizedError {
    case closed
    case tooBig
    case timedOut
    case connection(String)

    var errorDescription: String? {
        switch self {
        case .closed: return "The connection closed."
        case .tooBig: return "The other Mac sent more data than expected."
        case .timedOut: return "The other Mac didn't answer in time."
        case .connection(let why): return why
        }
    }
}

/// An `NWConnection` that sends and receives whole frames: a 4-byte big-endian length, then that
/// many bytes.
final class FramedConnection: @unchecked Sendable {
    let connection: NWConnection
    private let queue = DispatchQueue(label: "com.damonmatthews.dpatch.network")

    init(_ connection: NWConnection) { self.connection = connection }

    /// Starts the connection and waits until it's ready (TLS done), or fails after `timeout`.
    func open(timeout: TimeInterval = 10) async throws {
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            let once = Once()
            connection.stateUpdateHandler = { [connection] state in
                switch state {
                case .ready: once.run { done.resume() }
                case .failed(let e), .waiting(let e):
                    once.run { done.resume(throwing: NetworkError.connection(e.localizedDescription)) }
                    connection.cancel()
                case .cancelled: once.run { done.resume(throwing: NetworkError.closed) }
                default: break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { [connection] in
                once.run { done.resume(throwing: NetworkError.timedOut) }
                connection.cancel()
            }
        }
    }

    func send<T: Encodable>(_ value: T) async throws {
        try await send(frame: NetworkProtocol.encoder.encode(value))
    }

    func receive<T: Decodable>(_ type: T.Type) async throws -> T {
        try NetworkProtocol.decoder.decode(type, from: await receiveFrame())
    }

    func send(frame: Data) async throws {
        var length = UInt32(frame.count).bigEndian
        let data = Data(bytes: &length, count: 4) + frame
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            connection.send(
                content: data,
                completion: .contentProcessed { error in
                    if let error {
                        done.resume(throwing: NetworkError.connection(error.localizedDescription))
                    } else {
                        done.resume()
                    }
                })
        }
    }

    func receiveFrame() async throws -> Data {
        let header = try await receive(exactly: 4)
        let length = header.reduce(0) { ($0 << 8) | Int($1) }
        guard length <= NetworkProtocol.maxFrame else { throw NetworkError.tooBig }
        return length == 0 ? Data() : try await receive(exactly: length)
    }

    private func receive(exactly count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Data, Error>) in
            connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, isComplete, error in
                if let error {
                    done.resume(throwing: NetworkError.connection(error.localizedDescription))
                } else if let data, data.count == count {
                    done.resume(returning: data)
                } else {
                    done.resume(throwing: isComplete ? NetworkError.closed : NetworkError.connection("Short read."))
                }
            }
        }
    }

    func close() { connection.cancel() }
}

/// Runs its closure at most once, whichever callback gets there first.
final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func run(_ body: () -> Void) {
        lock.lock()
        let first = !done
        done = true
        lock.unlock()
        if first { body() }
    }
}
