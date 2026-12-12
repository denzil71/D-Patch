import Foundation
import Network

/// The admin copy's side: asks an enrolled Mac for its status and results.
struct NetworkClient: Sendable {
    let adminKey: NetworkKeys.PrivateKey

    var fingerprint: String { NetworkKeys.fingerprint(adminKey.publicKey) }

    /// Connects to `mac` at `endpoint` with their connection key. Fails (as a closed or timed-out
    /// connection) unless the Mac has this admin key enrolled.
    func connect(to endpoint: NWEndpoint, mac: NetworkPeer, timeout: TimeInterval = 10) async throws -> FramedConnection
    {
        guard let theirs = mac.key else { throw NetworkError.connection("This Mac's key is damaged.") }
        let key = try NetworkKeys.connectionKey(mine: adminKey, theirs: theirs)
        let connection = FramedConnection(
            NWConnection(to: endpoint, using: NetworkProtocol.parameters(keys: [(fingerprint, key)])))
        try await connection.open(timeout: timeout)
        return connection
    }

    func request(_ request: NetworkRequest, on connection: FramedConnection) async throws -> NetworkResponse {
        try await connection.send(request)
        let response = try await withTimeout(30) { try await connection.receive(NetworkResponse.self) }
        if let error = response.error { throw NetworkError.connection(error) }
        return response
    }
}

/// Finds shared Macs with Bonjour, by the fingerprint in their TXT record.
final class SharedMacBrowser: @unchecked Sendable {
    private let browser = NWBrowser(
        for: .bonjourWithTXTRecord(type: NetworkProtocol.serviceType, domain: nil), using: .tcp)
    private let queue = DispatchQueue(label: "com.damonmatthews.dpatch.browser")
    /// A shared Mac on the network: where it is, and its public key when it advertises one.
    struct Found {
        var name: String
        var endpoint: NWEndpoint
        var publicKey: Data?
    }

    /// Called on the main queue with every shared Mac found, by fingerprint.
    var onChange: (@MainActor ([String: Found]) -> Void)?

    func start() {
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            var found: [String: Found] = [:]
            for result in results {
                guard case .bonjour(let txt) = result.metadata, let fp = txt["fp"] else { continue }
                var name = fp
                if case .service(let n, _, _, _) = result.endpoint { name = n }
                // Only a key that matches the advertised fingerprint is used.
                let key = txt["pk"].flatMap { Data(base64Encoded: $0) }.flatMap {
                    NetworkKeys.fingerprint(of: $0) == fp ? $0 : nil
                }
                found[fp] = Found(name: name, endpoint: result.endpoint, publicKey: key)
            }
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.onChange?(found) } }
        }
        browser.start(queue: queue)
    }

    func stop() { browser.cancel() }
}

// MARK: - Pairing

/// The admin copy's side of Add a Mac: advertises itself while the sheet is open, and asks the user
/// to confirm each Mac that asks to join.
final class PairingListener: @unchecked Sendable {
    private let hello: PairingHello
    private let queue = DispatchQueue(label: "com.damonmatthews.dpatch.pairing")
    private var listener: NWListener?
    /// Asks the user whether to add this Mac; true adds it.
    var confirm: @Sendable (PairingJoin) async -> Bool = { _ in false }
    private(set) var port: NWEndpoint.Port?
    var advertise = true

    init(name: String, adminKey: NetworkKeys.PrivateKey) {
        hello = PairingHello(
            version: NetworkProtocol.version, name: name, publicKey: adminKey.publicKey.rawRepresentation)
    }

    func start() async throws {
        let listener = try NWListener(using: .tcp)
        if advertise { listener.service = NWListener.Service(name: hello.name, type: NetworkProtocol.pairingType) }
        listener.newConnectionHandler = { [weak self] connection in self?.handle(connection) }
        self.listener = listener
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            let once = Once()
            listener.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    self?.port = listener.port
                    once.run { done.resume() }
                case .failed(let e): once.run { done.resume(throwing: NetworkError.connection(e.localizedDescription)) }
                default: break
                }
            }
            listener.start(queue: queue)
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handle(_ nw: NWConnection) {
        let connection = FramedConnection(nw)
        Task {
            defer { connection.close() }
            do {
                try await connection.open()
                try await connection.send(hello)
                let join = try await withTimeout(30) { try await connection.receive(PairingJoin.self) }
                guard (try? NetworkKeys.PublicKey(rawRepresentation: join.publicKey)) != nil else { return }
                let accepted = await confirm(join)
                try await connection.send(PairingAnswer(accepted: accepted))
            } catch {}
        }
    }
}

/// The shared Mac's side of pairing: connects to an admin copy, checks its fingerprint against the
/// one the user typed, and offers this Mac's key.
enum Pairing {
    enum Outcome: Equatable {
        /// The admin accepted: share with this admin.
        case accepted(NetworkPeer)
        case declined
        /// The fingerprint typed doesn't match the admin copy's key: maybe the wrong admin, or an
        /// impostor. Nothing was sent.
        case wrongFingerprint
    }

    static func join(
        _ endpoint: NWEndpoint, typedFingerprint: String, name: String, macKey: NetworkKeys.PrivateKey,
        waitForAdmin: TimeInterval = 120
    ) async throws -> Outcome {
        let connection = FramedConnection(NWConnection(to: endpoint, using: .tcp))
        defer { connection.close() }
        try await connection.open()
        let hello = try await withTimeout(15) { try await connection.receive(PairingHello.self) }
        guard (try? NetworkKeys.PublicKey(rawRepresentation: hello.publicKey)) != nil,
            NetworkKeys.normalise(typedFingerprint) == NetworkKeys.fingerprint(of: hello.publicKey)
        else { return .wrongFingerprint }
        try await connection.send(PairingJoin(name: name, publicKey: macKey.publicKey.rawRepresentation))
        let answer = try await withTimeout(waitForAdmin) { try await connection.receive(PairingAnswer.self) }
        guard answer.accepted else { return .declined }
        return .accepted(NetworkPeer(name: hello.name, publicKey: hello.publicKey, addedAt: Date()))
    }
}
