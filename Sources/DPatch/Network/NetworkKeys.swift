import CryptoKit
import Foundation
import Security

/// The keys behind network sharing (docs/plans/network.md). An admin copy holds an admin key; a
/// shared Mac holds a Mac key. Each admin and Mac pair derive the same connection key, which is the
/// TLS pre-shared key between them: no one else can work it out.
enum NetworkKeys {
    typealias PrivateKey = Curve25519.KeyAgreement.PrivateKey
    typealias PublicKey = Curve25519.KeyAgreement.PublicKey

    enum Role: String {
        case admin = "admin-key"
        case mac = "mac-key"
    }

    /// The connection key between one side's private key and the other side's public key.
    static func connectionKey(mine: PrivateKey, theirs: PublicKey) throws -> SymmetricKey {
        try mine.sharedSecretFromKeyAgreement(with: theirs).hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: Data("D-Patch network".utf8), sharedInfo: Data("tls-psk v1".utf8),
            outputByteCount: 32)
    }

    /// A short code that identifies a public key, for people to compare or type: 16 characters in
    /// four groups (80 bits of its SHA-256), e.g. "K7QM-3XWD-P9RT-H2VC". Letters that are easy to
    /// misread (I, L, O, U) aren't used, and typing is forgiving (see `normalise`).
    static func fingerprint(_ key: PublicKey) -> String {
        fingerprint(of: key.rawRepresentation)
    }

    static func fingerprint(of raw: Data) -> String {
        let digest = Array(SHA256.hash(data: raw).prefix(10))
        var bits = 0
        var value = 0
        var out = ""
        for byte in digest {
            value = (value << 8) | Int(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[(value >> bits) & 31])
            }
        }
        return stride(from: 0, to: out.count, by: 4).map { i in
            String(out.dropFirst(i).prefix(4))
        }.joined(separator: "-")
    }

    /// Crockford's base 32.
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    /// A typed fingerprint in the canonical form: upper case, with I and L read as 1, O as 0, and
    /// spaces and dashes ignored. Nil if it isn't 16 characters of the alphabet.
    static func normalise(_ typed: String) -> String? {
        let mapped = typed.uppercased().compactMap { c -> Character? in
            switch c {
            case " ", "-": return nil
            case "I", "L": return "1"
            case "O": return "0"
            default: return c
            }
        }
        guard mapped.count == 16, mapped.allSatisfy(alphabet.contains) else { return nil }
        return stride(from: 0, to: 16, by: 4).map { String(mapped[$0..<$0 + 4]) }.joined(separator: "-")
    }
}

/// Where the private keys are kept. The real store is the login Keychain; tests use memory.
protocol KeyStore {
    func load(_ role: NetworkKeys.Role) -> NetworkKeys.PrivateKey?
    func save(_ key: NetworkKeys.PrivateKey, as role: NetworkKeys.Role) throws
    func delete(_ role: NetworkKeys.Role)
}

extension KeyStore {
    /// The key for `role`, made and saved the first time it's needed.
    func key(_ role: NetworkKeys.Role) throws -> NetworkKeys.PrivateKey {
        if let key = load(role) { return key }
        let key = NetworkKeys.PrivateKey()
        try save(key, as: role)
        return key
    }
}

/// Keeps each private key as a generic password item in the login Keychain, available only to
/// this user while the Mac is unlocked, and never synced to iCloud.
struct KeychainKeyStore: KeyStore {
    static let service = "com.damonmatthews.dpatch.network"

    private func query(_ role: NetworkKeys.Role) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: role.rawValue,
        ]
    }

    func load(_ role: NetworkKeys.Role) -> NetworkKeys.PrivateKey? {
        var q = query(role)
        q[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return try? NetworkKeys.PrivateKey(rawRepresentation: data)
    }

    func save(_ key: NetworkKeys.PrivateKey, as role: NetworkKeys.Role) throws {
        delete(role)
        var q = query(role)
        q[kSecValueData as String] = key.rawRepresentation
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        q[kSecAttrLabel as String] = "D-Patch network \(role == .admin ? "admin" : "Mac") key"
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(
                domain: NSOSStatusErrorDomain, code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "Couldn't save the key in the Keychain (\(status))."])
        }
    }

    func delete(_ role: NetworkKeys.Role) {
        SecItemDelete(query(role) as CFDictionary)
    }
}
