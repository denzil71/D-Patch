import CryptoKit
import Foundation
import Network
import SwiftUI

/// Network sharing for the app (docs/plans/network.md): the admin copy's enrolled Macs and what
/// they last reported, and which admins this Mac is shared with.
@MainActor
final class NetworkModel: ObservableObject {
    static let shared = NetworkModel()

    private let keys: KeyStore = KeychainKeyStore()
    private var isDemo: Bool { FixtureData.isActive }

    // MARK: Admin copy

    @Published private(set) var adminKey: NetworkKeys.PrivateKey?
    @Published private(set) var macs: [NetworkPeer] = []
    /// Enrolled Macs found on the network now, by fingerprint.
    @Published private(set) var endpoints: [String: NWEndpoint] = [:]
    /// What each Mac last reported, kept between launches so offline Macs still show something.
    @Published private(set) var reports: [String: MacReport] = [:]
    @Published private(set) var errors: [String: String] = [:]
    @Published private(set) var refreshing: Set<String> = []
    /// Macs on the network that aren't in the list but answer this admin key: shared with it by a
    /// configuration profile, so there was no pairing. The admin adds them.
    @Published private(set) var discovered: [String: Discovered] = [:]
    /// Unknown Macs already tried since the last full refresh, by fingerprint.
    private var probed: Set<String> = []
    /// Unknown Macs on the network and their advertised keys, by fingerprint.
    private var unknown: [String: SharedMacBrowser.Found] = [:]

    struct Discovered: Identifiable {
        var peer: NetworkPeer
        var status: MacStatus
        var id: String { peer.id }
    }

    /// A Mac asking to be added while Add a Mac is open; answered with `answerPairing`.
    @Published private(set) var pairingRequest: PairingJoin?

    struct MacReport: Codable {
        var status: MacStatus
        var lastSeen: Date
    }

    private var browser: SharedMacBrowser?
    private var pairingListener: PairingListener?
    private var pairingAnswer: CheckedContinuation<Bool, Never>?
    private var timer: Timer?

    var isAdmin: Bool { adminKey != nil || isDemo }
    var adminFingerprint: String? { adminKey.map { NetworkKeys.fingerprint($0.publicKey) } }
    var adminName: String { "\(NSFullUserName()) on \(ShareServer.macName)" }

    func isOnline(_ mac: NetworkPeer) -> Bool {
        isDemo ? mac.name != "Studio Mac mini" : endpoints[mac.fingerprint] != nil
    }

    // MARK: Shared Mac

    @Published private(set) var sharedWith: [NetworkPeer] = []
    /// Admin copies with Add a Mac open, found on the network.
    @Published private(set) var adminsNearby: [String: NWEndpoint] = [:]
    private var pairingBrowser: NWBrowser?
    var macFingerprint: String? { try? NetworkKeys.fingerprint(keys.key(.mac).publicKey) }

    private static var reportsURL: URL { Storage.base.appendingPathComponent("network-status.json") }

    func start() {
        guard timer == nil else { return }
        reloadSharing()
        if isDemo {
            loadDemo()
            return
        }
        adminKey = keys.load(.admin)
        macs = EnrolledMacs.load()
        reports = Storage.load([String: MacReport].self, from: Self.reportsURL) ?? [:]
        if isAdmin { startBrowsing() }
        // Asks every Mac for its status every 10 minutes while D-Patch is open.
        timer = Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { _ in
            Task { @MainActor in await NetworkModel.shared.refreshAll() }
        }
    }

    private func startBrowsing() {
        guard browser == nil else { return }
        let browser = SharedMacBrowser()
        browser.onChange = { [weak self] found in
            guard let self else { return }
            let appeared = found.keys.filter { self.endpoints[$0] == nil }
            self.endpoints = found.mapValues(\.endpoint)
            self.unknown = found.filter { fp, _ in !self.macs.contains { $0.fingerprint == fp } }
            self.discovered = self.discovered.filter { found[$0.key] != nil }
            for fp in appeared {
                if let mac = self.macs.first(where: { $0.fingerprint == fp }) { Task { await self.refresh(mac) } }
            }
            Task { await self.probeUnknown() }
        }
        browser.start()
        self.browser = browser
    }

    func becomeAdmin() throws {
        adminKey = try keys.key(.admin)
        startBrowsing()
    }

    func refreshAll() async {
        for mac in macs where isOnline(mac) { await refresh(mac) }
        // A Mac may have been given a profile since it was last tried.
        probed.removeAll()
        await probeUnknown()
    }

    /// Tries each unknown Mac that advertises its key; one that answers this admin key is shared
    /// with it, and is offered to add.
    private func probeUnknown() async {
        guard let adminKey else { return }
        for (fp, found) in unknown where !probed.contains(fp) && discovered[fp] == nil {
            guard let key = found.publicKey else { continue }
            probed.insert(fp)
            let peer = NetworkPeer(name: found.name, publicKey: key, addedAt: Date())
            let client = NetworkClient(adminKey: adminKey)
            guard let connection = try? await client.connect(to: found.endpoint, mac: peer, timeout: 5) else {
                continue
            }
            defer { connection.close() }
            if let status = try? await client.request(.status, on: connection).status {
                var named = peer
                named.name = status.name
                discovered[fp] = Discovered(peer: named, status: status)
            }
        }
    }

    /// Adds a Mac found on the network to the list.
    func add(_ found: Discovered) {
        guard !macs.contains(where: { $0.publicKey == found.peer.publicKey }) else { return }
        macs.append(found.peer)
        reports[found.id] = MacReport(status: found.status, lastSeen: Date())
        discovered[found.id] = nil
        unknown[found.id] = nil
        try? EnrolledMacs.save(macs)
        try? Storage.save(reports, to: Self.reportsURL)
    }

    /// Asks one Mac for its status.
    func refresh(_ mac: NetworkPeer) async {
        guard !isDemo, let adminKey, let endpoint = endpoints[mac.fingerprint], !refreshing.contains(mac.id) else {
            return
        }
        refreshing.insert(mac.id)
        defer { refreshing.remove(mac.id) }
        do {
            let client = NetworkClient(adminKey: adminKey)
            let connection = try await client.connect(to: endpoint, mac: mac)
            defer { connection.close() }
            guard let status = try await client.request(.status, on: connection).status else { return }
            reports[mac.id] = MacReport(status: status, lastSeen: Date())
            errors[mac.id] = nil
            try? Storage.save(reports, to: Self.reportsURL)
        } catch {
            errors[mac.id] = Self.explain(error)
        }
    }

    /// Fetches a Mac's last scan and audit to show them.
    func fetch(_ mac: NetworkPeer) async throws -> (ScanResult?, AuditReport?) {
        if isDemo {
            return (
                Storage.load(ScanResult.self, from: Storage.resultsURL),
                Storage.load(AuditReport.self, from: Storage.auditURL)
            )
        }
        guard let adminKey else { throw NetworkError.connection("This copy of D-Patch isn't a network admin.") }
        guard let endpoint = endpoints[mac.fingerprint] else {
            throw NetworkError.connection("\(mac.name) isn't on the network at the moment.")
        }
        let client = NetworkClient(adminKey: adminKey)
        let connection = try await client.connect(to: endpoint, mac: mac)
        defer { connection.close() }
        func load<T: Decodable>(_ request: NetworkRequest, _ type: T.Type) async throws -> T? {
            do {
                guard let data = try await client.request(request, on: connection).file else { return nil }
                return try NetworkProtocol.decoder.decode(type, from: data)
            } catch NetworkError.connection {
                return nil  // not scanned or audited yet
            }
        }
        return (try await load(.results, ScanResult.self), try await load(.audit, AuditReport.self))
    }

    func remove(_ mac: NetworkPeer) {
        macs.removeAll { $0.id == mac.id }
        reports[mac.id] = nil
        if !isDemo {
            try? EnrolledMacs.save(macs)
            try? Storage.save(reports, to: Self.reportsURL)
        }
    }

    // MARK: Pairing, admin side

    /// Advertises this admin copy while Add a Mac is open.
    func startPairing() async throws {
        guard let adminKey, pairingListener == nil else { return }
        let listener = PairingListener(name: adminName, adminKey: adminKey)
        listener.confirm = { join in
            await withCheckedContinuation { continuation in
                Task { @MainActor in
                    let model = NetworkModel.shared
                    model.pairingAnswer?.resume(returning: false)
                    model.pairingAnswer = continuation
                    model.pairingRequest = join
                }
            }
        }
        try await listener.start()
        pairingListener = listener
    }

    func stopPairing() {
        pairingListener?.stop()
        pairingListener = nil
        answerPairing(false)
    }

    func answerPairing(_ accept: Bool) {
        if accept, let join = pairingRequest {
            let mac = NetworkPeer(name: join.name, publicKey: join.publicKey, addedAt: Date())
            macs.removeAll { $0.publicKey == mac.publicKey }
            macs.append(mac)
            try? EnrolledMacs.save(macs)
            Task { await refresh(mac) }
        }
        pairingAnswer?.resume(returning: accept)
        pairingAnswer = nil
        pairingRequest = nil
    }

    // MARK: Sharing, Mac side

    func reloadSharing() {
        sharedWith = SharingConfig.admins()
    }

    func browseForAdmins() {
        guard pairingBrowser == nil else { return }
        let browser = NWBrowser(for: .bonjour(type: NetworkProtocol.pairingType, domain: nil), using: .tcp)
        browser.browseResultsChangedHandler = { results, _ in
            var found: [String: NWEndpoint] = [:]
            for result in results {
                if case .service(let name, _, _, _) = result.endpoint { found[name] = result.endpoint }
            }
            Task { @MainActor in NetworkModel.shared.adminsNearby = found }
        }
        browser.start(queue: .main)
        pairingBrowser = browser
    }

    func stopBrowsingForAdmins() {
        pairingBrowser?.cancel()
        pairingBrowser = nil
        adminsNearby = [:]
    }

    /// Asks an admin copy to add this Mac, then (once the admin accepts) shares with it, which
    /// asks for an administrator password.
    func share(with endpoint: NWEndpoint, typedFingerprint: String) async throws -> Pairing.Outcome {
        let macKey = try keys.key(.mac)
        let outcome = try await Pairing.join(
            endpoint, typedFingerprint: typedFingerprint, name: ShareServer.macName, macKey: macKey)
        guard case .accepted(let admin) = outcome else { return outcome }
        guard let list = SharingConfig.adding(admin, to: SharingConfig.fileAdmins()) else {
            throw SharingError.tooManyAdmins
        }
        try await saveSharing(list)
        return outcome
    }

    func stopSharing(with admin: NetworkPeer) async throws {
        try await saveSharing(SharingConfig.fileAdmins().filter { $0.publicKey != admin.publicKey })
    }

    private func saveSharing(_ list: [NetworkPeer]) async throws {
        // The password prompt blocks until it's answered, so keep it off the main thread.
        try await Task.detached { try SharingConfig.save(list) }.value
        reloadSharing()
        try ShareAgent.apply(shared: !sharedWith.isEmpty)
    }

    // MARK: -

    static func explain(_ error: Error) -> String {
        switch error {
        case NetworkError.timedOut, NetworkError.closed:
            return "Didn't answer. It may no longer be shared with this admin, or its network is blocking D-Patch."
        default:
            return error.localizedDescription
        }
    }

    /// Made-up Macs for demo data, so the Network section can be tried without another Mac.
    private func loadDemo() {
        func peer(_ name: String) -> NetworkPeer {
            NetworkPeer(
                name: name, publicKey: Data(SHA256.hash(data: Data(name.utf8))),
                addedAt: Date(timeIntervalSinceNow: -86400 * 30))
        }
        func status(_ name: String, cves: Int, fixable: Int, critical: Int, exploited: Int, rec: Int, top: String?)
            -> MacStatus
        {
            MacStatus(
                name: name, model: "Mac16,10", macOS: "Version 27.2 (Build 27C64)", dpatchVersion: "1.6.0",
                scannedAt: Date(timeIntervalSinceNow: -3600 * 5), auditedAt: Date(timeIntervalSinceNow: -86400 * 2),
                cves: cves, fixable: fixable, critical: critical, exploited: exploited, recommended: rec, consider: 2,
                topRecommendation: top)
        }
        let demo = [
            (
                peer("Reception iMac"),
                status(
                    "Reception iMac", cves: 14, fixable: 9, critical: 2, exploited: 1, rec: 2, top: "Turn on FileVault")
            ),
            (
                peer("Kitchen MacBook Air"),
                status("Kitchen MacBook Air", cves: 3, fixable: 3, critical: 0, exploited: 0, rec: 0, top: nil)
            ),
            (
                peer("Studio Mac mini"),
                status(
                    "Studio Mac mini", cves: 22, fixable: 4, critical: 5, exploited: 2, rec: 3,
                    top: "Turn on the firewall")
            ),
        ]
        macs = demo.map(\.0)
        let found = peer("Library iMac")
        discovered[found.id] = Discovered(
            peer: found,
            status: status(
                "Library iMac", cves: 6, fixable: 5, critical: 1, exploited: 0, rec: 1, top: "Turn on FileVault"))
        reports = Dictionary(
            uniqueKeysWithValues: demo.map {
                (
                    $0.0.id,
                    MacReport(
                        status: $0.1,
                        lastSeen: Date(timeIntervalSinceNow: $0.0.name == "Studio Mac mini" ? -86400 * 3 : -300))
                )
            })
    }
}
