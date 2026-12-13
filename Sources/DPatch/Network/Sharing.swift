import Foundation

/// An admin key a Mac is shared with, or an enrolled Mac in an admin's list: a name and a public key.
struct NetworkPeer: Codable, Hashable, Identifiable {
    var name: String
    /// The Curve25519 public key, raw (32 bytes).
    var publicKey: Data
    var addedAt: Date
    /// True for an admin key from a configuration profile (MDM): it can't be removed in D-Patch.
    var managed: Bool?

    var id: String { fingerprint }
    var fingerprint: String { NetworkKeys.fingerprint(of: publicKey) }
    var key: NetworkKeys.PublicKey? { try? NetworkKeys.PublicKey(rawRepresentation: publicKey) }
}

/// Which admin keys this Mac is shared with. Kept in /Library/Application Support/D-Patch/sharing.plist,
/// owned by root and readable by everyone (public keys aren't secret), so changing it takes an
/// administrator password and a standard user can't stop sharing or enrol their own key.
enum SharingConfig {
    static let maxAdmins = 3
    static let systemURL = URL(fileURLWithPath: "/Library/Application Support/D-Patch/sharing.plist")

    /// `$DPATCH_SHARING` replaces the system file, for tests and demo data.
    static var url: URL {
        ProcessInfo.processInfo.environment["DPATCH_SHARING"].map { URL(fileURLWithPath: $0) } ?? systemURL
    }

    private struct File: Codable {
        var admins: [NetworkPeer]
    }

    /// Every admin key this Mac is shared with: those from a configuration profile, then those
    /// added by pairing.
    static func admins(at url: URL = url, managed: [NetworkPeer] = managedAdmins()) -> [NetworkPeer] {
        let added = fileAdmins(at: url).filter { peer in !managed.contains { $0.publicKey == peer.publicKey } }
        return managed + added
    }

    /// The admin keys added by pairing, in sharing.plist.
    static func fileAdmins(at url: URL = url) -> [NetworkPeer] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = PropertyListDecoder()
        return (try? decoder.decode(File.self, from: data))?.admins.filter { $0.key != nil } ?? []
    }

    // MARK: Configuration profiles (MDM)

    /// The managed preference (domain com.damonmatthews.dpatch) listing admin keys: an array of
    /// dictionaries with `Name` and `PublicKey` (the key, base64).
    static let managedKey = "NetworkAdminKeys"

    /// Admin keys from a configuration profile. Only a forced (managed) value counts: anyone can
    /// `defaults write` an ordinary preference, which would let a standard user add their own key.
    static func managedAdmins(_ defaults: UserDefaults = .standard) -> [NetworkPeer] {
        guard defaults.objectIsForced(forKey: managedKey) else { return [] }
        return parseManaged(defaults.object(forKey: managedKey))
    }

    static func parseManaged(_ value: Any?) -> [NetworkPeer] {
        guard let list = value as? [[String: Any]] else { return [] }
        var seen = Set<Data>()
        return list.compactMap { entry -> NetworkPeer? in
            let raw: Data? =
                (entry["PublicKey"] as? Data)
                ?? (entry["PublicKey"] as? String).flatMap {
                    Data(base64Encoded: $0.trimmingCharacters(in: .whitespacesAndNewlines))
                }
            guard let raw, (try? NetworkKeys.PublicKey(rawRepresentation: raw)) != nil, seen.insert(raw).inserted else {
                return nil
            }
            let name = (entry["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "Network admin"
            return NetworkPeer(name: name, publicKey: raw, addedAt: .distantPast, managed: true)
        }
    }

    /// A configuration profile that shares Macs with these admin keys, for an MDM to install.
    /// Unsigned: MDMs sign the profiles they deliver.
    static func profile(admins: [NetworkPeer], organisation: String) throws -> Data {
        let payload: [String: Any] = [
            "PayloadType": "com.damonmatthews.dpatch",
            "PayloadIdentifier": "com.damonmatthews.dpatch.network.settings",
            "PayloadUUID": UUID().uuidString,
            "PayloadVersion": 1,
            "PayloadDisplayName": "D-Patch network admins",
            managedKey: admins.map { ["Name": $0.name, "PublicKey": $0.publicKey.base64EncodedString()] },
        ]
        let profile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadIdentifier": "com.damonmatthews.dpatch.network",
            "PayloadUUID": UUID().uuidString,
            "PayloadVersion": 1,
            "PayloadScope": "System",
            "PayloadDisplayName": "D-Patch: share results with the network admin",
            "PayloadDescription":
                "Lets the D-Patch network admins named here see this Mac's D-Patch scan and audit results on the local network, read-only.",
            "PayloadOrganization": organisation,
            "PayloadContent": [payload],
        ]
        return try PropertyListSerialization.data(fromPropertyList: profile, format: .xml, options: 0)
    }

    static func encode(_ admins: [NetworkPeer]) throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .xml
        return try encoder.encode(File(admins: admins))
    }

    /// The list with `admin` added, replacing one with the same key; nil if the Mac is already
    /// shared with as many admins as it can be.
    static func adding(_ admin: NetworkPeer, to admins: [NetworkPeer]) -> [NetworkPeer]? {
        var list = admins.filter { $0.publicKey != admin.publicKey }
        guard list.count < maxAdmins else { return nil }
        list.append(admin)
        return list
    }

    /// Saves the list, asking for an administrator password. An empty list removes the file.
    /// Throws `SharingError.cancelled` when the user cancels the password prompt.
    static func save(_ admins: [NetworkPeer]) throws {
        if url != systemURL {
            // Tests and demo data: an ordinary file, no password.
            if admins.isEmpty {
                try? FileManager.default.removeItem(at: url)
            } else {
                try encode(admins).write(to: url)
            }
            return
        }
        let dir = shellQuote(systemURL.deletingLastPathComponent().path)
        let dest = shellQuote(systemURL.path)
        let command: String
        var temp: URL?
        if admins.isEmpty {
            command = "rm -f \(dest)"
        } else {
            let file = FileManager.default.temporaryDirectory.appendingPathComponent(
                "dpatch-sharing-\(UUID().uuidString).plist")
            try encode(admins).write(to: file)
            temp = file
            command = "mkdir -p \(dir) && install -m 0644 -o root -g wheel \(shellQuote(file.path)) \(dest)"
        }
        defer { temp.map { try? FileManager.default.removeItem(at: $0) } }
        try runAsAdmin(command, prompt: "D-Patch wants to change which network admins can see this Mac's results.")
    }

    /// Runs a shell command as root after macOS asks for an administrator password.
    private static func runAsAdmin(_ command: String, prompt: String) throws {
        let script =
            "do shell script \(appleScriptQuote(command)) with prompt \(appleScriptQuote(prompt)) with administrator privileges"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", script]
        let err = Pipe()
        p.standardError = err
        p.standardOutput = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            let message = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            // AppleScript error -128: the user cancelled.
            if message.contains("-128") { throw SharingError.cancelled }
            throw SharingError.failed(message.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }

    static func shellQuote(_ s: String) -> String { ScriptGenerator.shellQuote(s) }

    static func appleScriptQuote(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
}

enum SharingError: LocalizedError, Equatable {
    case cancelled
    case failed(String)
    case tooManyAdmins

    var errorDescription: String? {
        switch self {
        case .cancelled: return "Cancelled."
        case .failed(let why): return "Couldn't change the sharing settings: \(why)"
        case .tooManyAdmins:
            return "This Mac is already shared with \(SharingConfig.maxAdmins) admins. Stop sharing with one first."
        }
    }
}

/// The admin copy's list of enrolled Macs, in network-macs.json in D-Patch's folder.
enum EnrolledMacs {
    static var url: URL { Storage.base.appendingPathComponent("network-macs.json") }

    static func load(from url: URL = url) -> [NetworkPeer] {
        Storage.load([NetworkPeer].self, from: url) ?? []
    }

    static func save(_ macs: [NetworkPeer], to url: URL = url) throws {
        try Storage.save(macs, to: url)
    }
}
