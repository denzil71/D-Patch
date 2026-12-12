import CryptoKit
import Foundation
import Network
import Testing

@testable import DPatch

final class MemoryKeyStore: KeyStore {
    private var keys: [NetworkKeys.Role: Data] = [:]
    func load(_ role: NetworkKeys.Role) -> NetworkKeys.PrivateKey? {
        keys[role].flatMap { try? NetworkKeys.PrivateKey(rawRepresentation: $0) }
    }
    func save(_ key: NetworkKeys.PrivateKey, as role: NetworkKeys.Role) throws { keys[role] = key.rawRepresentation }
    func delete(_ role: NetworkKeys.Role) { keys[role] = nil }
}

@Suite struct NetworkKeyTests {
    @Test func bothEndsDeriveTheSameConnectionKeyAndNoOneElseDoes() throws {
        let admin = NetworkKeys.PrivateKey()
        let mac = NetworkKeys.PrivateKey()
        let other = NetworkKeys.PrivateKey()
        let atMac = try NetworkKeys.connectionKey(mine: mac, theirs: admin.publicKey)
        #expect(atMac == (try NetworkKeys.connectionKey(mine: admin, theirs: mac.publicKey)))
        #expect(atMac != (try NetworkKeys.connectionKey(mine: other, theirs: mac.publicKey)))
    }

    @Test func fingerprintsAreFourGroupsOfFour() {
        let fp = NetworkKeys.fingerprint(NetworkKeys.PrivateKey().publicKey)
        #expect(fp.count == 19)
        #expect(fp.split(separator: "-").map(\.count) == [4, 4, 4, 4])
        #expect(!fp.contains { "ILOU".contains($0) })
    }

    @Test func typedFingerprintsAreForgiving() {
        #expect(NetworkKeys.normalise("k7qm 3xwd p9rt h2vc") == "K7QM-3XWD-P9RT-H2VC")
        #expect(NetworkKeys.normalise("K7QM-3XWD-P9RT-H2VO") == "K7QM-3XWD-P9RT-H2V0")
        #expect(NetworkKeys.normalise("Il00-0000-0000-0000") == "1100-0000-0000-0000")
        #expect(NetworkKeys.normalise("K7QM-3XWD-P9RT") == nil)
        #expect(NetworkKeys.normalise("K7QM-3XWD-P9RT-H2V!") == nil)
    }

    @Test func aKeyIsMadeOnceThenKept() throws {
        let store = MemoryKeyStore()
        let first = try store.key(.admin)
        #expect(try store.key(.admin).rawRepresentation == first.rawRepresentation)
        #expect(try store.key(.mac).rawRepresentation != first.rawRepresentation)
    }
}

@Suite struct SharingConfigTests {
    private func peer(_ name: String) -> NetworkPeer {
        NetworkPeer(name: name, publicKey: NetworkKeys.PrivateKey().publicKey.rawRepresentation, addedAt: Date())
    }

    @Test func savesAndReadsBack() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("sharing-\(UUID()).plist")
        defer { try? FileManager.default.removeItem(at: url) }
        let admins = [peer("Office"), peer("Backup")]
        try SharingConfig.encode(admins).write(to: url)
        #expect(SharingConfig.admins(at: url).map(\.fingerprint) == admins.map(\.fingerprint))
        #expect(SharingConfig.admins(at: url.appendingPathExtension("missing")).isEmpty)
    }

    @Test func allowsUpToThreeAdminsAndReplacesTheSameKey() throws {
        let a = peer("A")
        var list = [a, peer("B")]
        list = try #require(SharingConfig.adding(peer("C"), to: list))
        #expect(list.count == 3)
        #expect(SharingConfig.adding(peer("D"), to: list) == nil)
        var renamed = a
        renamed.name = "A again"
        let replaced = try #require(SharingConfig.adding(renamed, to: list))
        #expect(replaced.count == 3)
        #expect(replaced.last?.name == "A again")
    }
}

/// A real server and client over loopback (no Bonjour, so no Local Network permission needed).
@Suite(.serialized) struct ShareConnectionTests {
    private let macKey = NetworkKeys.PrivateKey()
    private var macPeer: NetworkPeer {
        NetworkPeer(name: "Test Mac", publicKey: macKey.publicKey.rawRepresentation, addedAt: Date())
    }

    private func admin(_ name: String) -> (key: NetworkKeys.PrivateKey, peer: NetworkPeer) {
        let key = NetworkKeys.PrivateKey()
        return (key, NetworkPeer(name: name, publicKey: key.publicKey.rawRepresentation, addedAt: Date()))
    }

    private func server(active: Bool = true) -> ShareServer {
        let status = MacStatus(
            name: "Test Mac", model: "Mac16,10", macOS: "27.2", dpatchVersion: "1.6.0", scannedAt: nil,
            auditedAt: nil, cves: 3, fixable: 2, critical: 1, exploited: 0, recommended: 1, consider: 0,
            topRecommendation: "Turn on FileVault")
        let server = ShareServer(
            macKey: macKey, name: "Test Mac",
            source: .init(
                status: { status }, file: { $0 == .results ? Data("{\"results\":true}".utf8) : nil },
                isActive: { active }))
        server.advertise = false
        return server
    }

    private func endpoint(_ server: ShareServer) throws -> NWEndpoint {
        .hostPort(host: "127.0.0.1", port: try #require(server.port))
    }

    @Test func anEnrolledAdminGetsTheStatusAndResults() async throws {
        let office = admin("Office")
        let server = server()
        try await server.start(admins: [office.peer])
        defer { server.stop() }
        let client = NetworkClient(adminKey: office.key)
        let connection = try await client.connect(to: try endpoint(server), mac: macPeer)
        defer { connection.close() }
        #expect(try await client.request(.status, on: connection).status?.topRecommendation == "Turn on FileVault")
        #expect(try await client.request(.results, on: connection).file == Data("{\"results\":true}".utf8))
        await #expect(throws: NetworkError.self) { try await client.request(.audit, on: connection) }
    }

    @Test func anAdminThatIsntEnrolledGetsNothing() async throws {
        let server = server()
        try await server.start(admins: [admin("Office").peer])
        defer { server.stop() }
        let intruder = NetworkClient(adminKey: NetworkKeys.PrivateKey())
        await #expect(throws: NetworkError.self) {
            let c = try await intruder.connect(to: try endpoint(server), mac: macPeer, timeout: 5)
            _ = try await intruder.request(.status, on: c)
        }
    }

    @Test func eachOfSeveralAdminsCanConnect() async throws {
        let office = admin("Office")
        let backup = admin("Backup")
        let server = server()
        try await server.start(admins: [office.peer, backup.peer])
        defer { server.stop() }
        for key in [office.key, backup.key] {
            let client = NetworkClient(adminKey: key)
            let connection = try await client.connect(to: try endpoint(server), mac: macPeer)
            #expect(try await client.request(.status, on: connection).status?.name == "Test Mac")
            connection.close()
        }
    }

    @Test func aRemovedAdminIsRefused() async throws {
        let office = admin("Office")
        let backup = admin("Backup")
        let server = server()
        try await server.start(admins: [office.peer, backup.peer])
        // Restarted with the office admin removed, as the agent does when sharing.plist changes.
        // (On a new port: the old one may not be free again yet.)
        try await server.start(admins: [backup.peer])
        defer { server.stop() }
        let still = NetworkClient(adminKey: backup.key)
        let c = try await still.connect(to: try endpoint(server), mac: macPeer)
        #expect(try await still.request(.status, on: c).status != nil)
        c.close()
        let client = NetworkClient(adminKey: office.key)
        await #expect(throws: NetworkError.self) {
            let c = try await client.connect(to: try endpoint(server), mac: macPeer, timeout: 5)
            _ = try await client.request(.status, on: c)
        }
    }

    @Test func onlyTheConsoleUserIsServed() async throws {
        let office = admin("Office")
        let server = server(active: false)
        try await server.start(admins: [office.peer])
        defer { server.stop() }
        let client = NetworkClient(adminKey: office.key)
        let connection = try await client.connect(to: try endpoint(server), mac: macPeer)
        defer { connection.close() }
        await #expect(throws: NetworkError.self) { try await client.request(.status, on: connection) }
    }
}

@Suite(.serialized) struct PairingTests {
    private func listener(accept: Bool) async throws -> (PairingListener, NWEndpoint, NetworkKeys.PrivateKey) {
        let adminKey = NetworkKeys.PrivateKey()
        let listener = PairingListener(name: "Office", adminKey: adminKey)
        listener.advertise = false
        listener.confirm = { _ in accept }
        try await listener.start()
        return (listener, .hostPort(host: "127.0.0.1", port: try #require(listener.port)), adminKey)
    }

    @Test func joinsWhenTheFingerprintMatchesAndTheAdminAccepts() async throws {
        let (listener, endpoint, adminKey) = try await listener(accept: true)
        defer { listener.stop() }
        let typed = NetworkKeys.fingerprint(adminKey.publicKey).lowercased().replacingOccurrences(of: "-", with: " ")
        let outcome = try await Pairing.join(
            endpoint, typedFingerprint: typed, name: "Kitchen iMac", macKey: NetworkKeys.PrivateKey())
        guard case .accepted(let peer) = outcome else {
            Issue.record("Expected to be accepted, got \(outcome)")
            return
        }
        #expect(peer.name == "Office")
        #expect(peer.publicKey == adminKey.publicKey.rawRepresentation)
    }

    @Test func refusesTheWrongFingerprintWithoutSendingItsKey() async throws {
        let (listener, endpoint, _) = try await listener(accept: true)
        defer { listener.stop() }
        let other = NetworkKeys.fingerprint(NetworkKeys.PrivateKey().publicKey)
        let outcome = try await Pairing.join(
            endpoint, typedFingerprint: other, name: "Kitchen iMac", macKey: NetworkKeys.PrivateKey())
        #expect(outcome == .wrongFingerprint)
    }

    @Test func reportsADecline() async throws {
        let (listener, endpoint, adminKey) = try await listener(accept: false)
        defer { listener.stop() }
        let outcome = try await Pairing.join(
            endpoint, typedFingerprint: NetworkKeys.fingerprint(adminKey.publicKey), name: "Kitchen iMac",
            macKey: NetworkKeys.PrivateKey())
        #expect(outcome == .declined)
    }
}

/// What an admin sees of another Mac: a summary of its results, and its results read-only.
@MainActor @Suite struct RemoteResultsTests {
    private let curl = Fixtures.item(.formula, name: "curl", version: "8.4.0", aliases: ["curl"])
    private let vlc = Fixtures.item(.formula, name: "vlc", version: "3.0.20", aliases: ["vlc"])

    private var result: ScanResult {
        var critical = Fixtures.finding("CVE-1", item: curl, fix: Fixtures.fix(.brewFormula, "curl", to: "8.6.0"))
        critical.cve.severity = .critical
        critical.sources = [SourceChecker.nvdRecord("CVE-1"), SourceRecord(source: .kev, url: "https://cisa.gov")]
        let sameCVEOtherItem = Fixtures.finding(
            "CVE-1", item: vlc, fix: Fixtures.fix(.brewFormula, "vlc", to: "3.0.21"))
        let unfixed = Finding(cve: Fixtures.cve("CVE-2", ranges: []), item: vlc, fixedIn: "", fix: nil)
        return ScanResult(
            scannedAt: Date(), lookbackDays: 0, severities: nil, cvesChecked: 10, itemsChecked: 2,
            findings: [critical, sameCVEOtherItem, unfixed], warnings: [])
    }

    @Test func summarisesDistinctCVEs() {
        let status = MacStatus.make(name: "Reception iMac", result: result, audit: nil)
        #expect(status.cves == 2)
        #expect(status.fixable == 1)
        #expect(status.critical == 1)
        #expect(status.exploited == 1)
        #expect(status.auditedAt == nil)
    }

    @Test func anotherMacsResultsAreReadOnly() throws {
        let status = MacStatus.make(name: "Reception iMac", result: result, audit: nil)
        let model = AppModel(remote: RemoteMac(name: "Reception iMac", status: status), result: result, audit: nil)
        #expect(model.isRemote)
        #expect(model.findings.count == 3)
        let fix = try #require(model.findings.first?.fix)
        model.setTicked(fix, true)
        model.setAllVisible(true)
        #expect(model.ticked.isEmpty)
        model.updateTicked()
        model.update(model.findings)
        #expect(model.patchRequest == nil)
        model.setIgnored("filevault", true)
        #expect(model.ignored.isEmpty)
        model.scan()
        #expect(!model.isScanning)
    }
}

/// Admin keys from a configuration profile (MDM), for sharing many Macs without pairing.
@Suite struct ManagedSharingTests {
    private func key() -> Data { NetworkKeys.PrivateKey().publicKey.rawRepresentation }

    @Test func readsKeysAsBase64OrData() {
        let a = key()
        let b = key()
        let admins = SharingConfig.parseManaged([
            ["Name": "IT", "PublicKey": a.base64EncodedString()],
            ["PublicKey": b],
            ["Name": "Broken", "PublicKey": "not a key"],
            ["Name": "Twice", "PublicKey": a.base64EncodedString()],
        ])
        #expect(admins.map(\.publicKey) == [a, b])
        #expect(admins.map(\.name) == ["IT", "Network admin"])
        #expect(admins.allSatisfy { $0.managed == true })
        #expect(SharingConfig.parseManaged("nonsense").isEmpty)
    }

    @Test func ignoresAPreferenceThatIsntManaged() throws {
        // Anyone can write an ordinary preference; only one forced by a profile counts.
        let suite = "dpatch-test-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set([["Name": "Me", "PublicKey": key().base64EncodedString()]], forKey: SharingConfig.managedKey)
        #expect(SharingConfig.managedAdmins(defaults).isEmpty)
    }

    @Test func combinesManagedAndPairedAdminsWithoutDuplicates() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("sharing-\(UUID()).plist")
        defer { try? FileManager.default.removeItem(at: url) }
        let shared = key()
        let paired = NetworkPeer(name: "Office", publicKey: key(), addedAt: Date())
        let pairedToo = NetworkPeer(name: "IT (paired)", publicKey: shared, addedAt: Date())
        try SharingConfig.encode([paired, pairedToo]).write(to: url)
        let managed = SharingConfig.parseManaged([["Name": "IT", "PublicKey": shared]])
        let all = SharingConfig.admins(at: url, managed: managed)
        #expect(all.map(\.name) == ["IT", "Office"])
        #expect(SharingConfig.fileAdmins(at: url).count == 2)
    }

    @Test func exportsAProfileThatReadsBack() throws {
        let admin = NetworkPeer(name: "Damon on Mac mini", publicKey: key(), addedAt: Date())
        let data = try SharingConfig.profile(admins: [admin], organisation: "Example School")
        let profile = try #require(
            try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        #expect(profile["PayloadType"] as? String == "Configuration")
        #expect(profile["PayloadScope"] as? String == "System")
        let payload = try #require((profile["PayloadContent"] as? [[String: Any]])?.first)
        #expect(payload["PayloadType"] as? String == "com.damonmatthews.dpatch")
        let read = SharingConfig.parseManaged(payload[SharingConfig.managedKey])
        #expect(read.map(\.publicKey) == [admin.publicKey])
        #expect(read.first?.name == "Damon on Mac mini")
    }
}
