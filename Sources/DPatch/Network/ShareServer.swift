import CryptoKit
import Foundation
import Network
import SystemConfiguration

/// Serves this Mac's saved scan and audit results to the admin keys it's shared with. Run by the
/// sharing LaunchAgent (`D-Patch --serve`) while a user is logged in.
final class ShareServer: @unchecked Sendable {
    /// What the server serves: the status, and the saved files.
    struct Source: Sendable {
        var status: @Sendable () -> MacStatus
        var file: @Sendable (NetworkRequest) -> Data?
        /// False while another user has the screen (fast user switching): only the console user's
        /// results are served.
        var isActive: @Sendable () -> Bool = { true }
    }

    private let macKey: NetworkKeys.PrivateKey
    private let source: Source
    private let name: String
    private let queue = DispatchQueue(label: "com.damonmatthews.dpatch.share-server")
    private var listener: NWListener?
    private(set) var admins: [NetworkPeer] = []
    /// The port it's listening on, once it's ready.
    private(set) var port: NWEndpoint.Port?
    /// Set to advertise with Bonjour; tests connect to the port directly.
    var advertise = true

    init(macKey: NetworkKeys.PrivateKey, name: String, source: Source) {
        self.macKey = macKey
        self.name = name
        self.source = source
    }

    var fingerprint: String { NetworkKeys.fingerprint(macKey.publicKey) }

    /// Starts listening with a pre-shared key for each admin, identified by the admin key's
    /// fingerprint. Restart it when the admins change: TLS settings are fixed per listener.
    func start(admins: [NetworkPeer], port: NWEndpoint.Port = .any) async throws {
        stop()
        self.admins = admins
        guard !admins.isEmpty else { return }
        let keys = try admins.compactMap { admin -> (identity: String, key: SymmetricKey)? in
            guard let theirs = admin.key else { return nil }
            return (admin.fingerprint, try NetworkKeys.connectionKey(mine: macKey, theirs: theirs))
        }
        let listener = try NWListener(using: NetworkProtocol.parameters(keys: keys), on: port)
        if advertise {
            listener.service = NWListener.Service(
                name: name, type: NetworkProtocol.serviceType,
                // The public key lets an admin whose key came from a configuration profile (so
                // there was no pairing) connect: it isn't secret, and it only works for that admin.
                txtRecord: NWTXTRecord([
                    "fp": fingerprint, "v": "\(NetworkProtocol.version)",
                    "pk": macKey.publicKey.rawRepresentation.base64EncodedString(),
                ]))
        }
        listener.newConnectionHandler = { [weak self] connection in self?.handle(connection) }
        self.listener = listener
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            let once = Once()
            listener.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    self?.port = listener.port
                    once.run { done.resume() }
                case .failed(let e):
                    once.run { done.resume(throwing: NetworkError.connection(e.localizedDescription)) }
                default: break
                }
            }
            listener.start(queue: queue)
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
        port = nil
    }

    /// Answers requests on one connection until the admin closes it, or after a minute idle.
    private func handle(_ nw: NWConnection) {
        let connection = FramedConnection(nw)
        Task {
            defer { connection.close() }
            do {
                try await connection.open()
                while true {
                    let request = try await withTimeout(60) { try await connection.receive(NetworkRequest.self) }
                    try await connection.send(respond(to: request))
                }
            } catch {}
        }
    }

    func respond(to request: NetworkRequest) -> NetworkResponse {
        guard source.isActive() else {
            return NetworkResponse(error: "Someone else is using this Mac at the moment.")
        }
        switch request {
        case .status: return NetworkResponse(status: source.status())
        case .results, .audit:
            guard let data = source.file(request) else {
                return NetworkResponse(
                    error: request == .results
                        ? "This Mac hasn't been scanned yet." : "This Mac hasn't been audited yet.")
            }
            return NetworkResponse(file: data)
        }
    }

    /// Serves this user's real results.
    static func localSource(name: String) -> Source {
        Source(
            status: {
                MacStatus.make(
                    name: name, result: Storage.load(ScanResult.self, from: Storage.resultsURL),
                    audit: Storage.load(AuditReport.self, from: Storage.auditURL))
            },
            file: { request in
                switch request {
                case .results: return try? Data(contentsOf: Storage.resultsURL)
                case .audit: return try? Data(contentsOf: Storage.auditURL)
                case .status: return nil
                }
            },
            isActive: { isConsoleUser })
    }

    /// True when this user has the screen.
    static var isConsoleUser: Bool {
        var uid: uid_t = 0
        guard SCDynamicStoreCopyConsoleUser(nil, &uid, nil) != nil else { return false }
        return uid == getuid()
    }

    /// This Mac's name, as in System Settings › General › Sharing.
    static var macName: String {
        (SCDynamicStoreCopyComputerName(nil, nil) as String?) ?? Host.current().localizedName ?? "Mac"
    }
}

/// Runs `body`, or throws `NetworkError.timedOut` after `seconds`.
func withTimeout<T: Sendable>(_ seconds: TimeInterval, _ body: @escaping @Sendable () async throws -> T) async throws
    -> T
{
    try await withThrowingTaskGroup(of: T.self) { group in
        group.addTask { try await body() }
        group.addTask {
            try await Task.sleep(for: .seconds(seconds))
            throw NetworkError.timedOut
        }
        defer { group.cancelAll() }
        return try await group.next()!
    }
}
