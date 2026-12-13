import Foundation

/// Post-quantum readiness: SSH's key exchange, SSH keys, Homebrew's OpenSSL, and macOS's own TLS.
/// "Harvest now, decrypt later": traffic recorded today could be decrypted by a future quantum
/// computer, so the key exchange that protects it matters now.
enum PostQuantumChecks {
    static let all: [AuditCheck] = [sshKeyExchange, sshKeys, openSSL, systemTLS]

    /// Post-quantum hybrid key exchanges OpenSSH offers.
    static let pqKex = ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "sntrup761x25519-sha512"]

    static func isPQ(_ kex: String) -> Bool { pqKex.contains { kex.hasPrefix($0) } }

    static let appleTLSGuide =
        "Apple: Quantum-secure cryptography in Apple devices (support.apple.com/guide/security/secc7c82e533)"
}

// MARK: SSH

extension PostQuantumChecks {
    static let sshKeyExchange = AuditCheck(id: "pqssh", title: "SSH key exchange") { runner in
        let cmd = "ssh -G <host>: kexalgorithms"
        guard let out = await runner.run("/usr/bin/ssh", ["-G", "example.com"]), out.status == 0,
            let line = out.text.split(separator: "\n").first(where: { $0.lowercased().hasPrefix("kexalgorithms ") })
        else {
            return AuditResult(
                id: "pqssh", group: .postQuantum, status: .couldntCheck, title: "SSH key exchange",
                finding: "D-Patch couldn't read SSH's settings.", why: "Run ssh -G example.com to see them.",
                checkedWith: cmd, returned: "no answer")
        }
        let kex = line.split(separator: " ").dropFirst().joined().split(separator: ",").map(String.init)
        let version = await runner.run("/usr/bin/ssh", ["-V"])?.text ?? ""
        let returned = "first: \(kex.first ?? "none")" + (version.isEmpty ? "" : " · \(version)")
        if let first = kex.first, isPQ(first) {
            return AuditResult(
                id: "pqssh", group: .postQuantum, status: .passed, title: "SSH uses post-quantum key exchange",
                finding: "\(first) is preferred.", checkedWith: cmd, returned: returned,
                reference: "OpenSSH release notes: post-quantum key exchange")
        }
        if kex.contains(where: isPQ) {
            return AuditResult(
                id: "pqssh", group: .postQuantum, status: .consider,
                title: "Prefer post-quantum key exchange in SSH",
                finding: "SSH offers post-quantum key exchange, but prefers \(kex.first ?? "another") first.",
                why:
                    "Your SSH settings put a classical key exchange ahead of the post-quantum one, usually because of a KexAlgorithms line in ~/.ssh/config. Connections recorded today could be decrypted later by a quantum computer; the post-quantum hybrid protects against that and is just as fast.",
                steps: [
                    "Open ~/.ssh/config in a text editor.",
                    "Remove the KexAlgorithms line, or put mlkem768x25519-sha256 first in it.",
                    "Check with: ssh -G example.com | grep kexalgorithms",
                ],
                command: "open -e ~/.ssh/config", checkedWith: cmd, returned: returned,
                reference: "OpenSSH release notes: post-quantum key exchange")
        }
        return AuditResult(
            id: "pqssh", group: .postQuantum, status: .recommended, title: "Update SSH for post-quantum key exchange",
            finding: "This SSH doesn't offer any post-quantum key exchange.",
            why:
                "Newer OpenSSH versions protect connections with a post-quantum hybrid key exchange, so traffic recorded today can't be decrypted later by a quantum computer. This version predates that.",
            steps: [
                "Update macOS (System Settings › General › Software Update), which updates the built-in SSH.",
                "Or install a current OpenSSH with Homebrew: brew install openssh",
            ],
            pane: .softwareUpdate, command: "brew install openssh", checkedWith: cmd, returned: returned)
    }

    /// One `ssh-keygen -lf` line: "256 SHA256:… comment (ED25519)" → bits and type.
    static func keyInfo(_ line: String) -> (bits: Int, type: String)? {
        let parts = line.split(separator: " ")
        guard let bits = parts.first.flatMap({ Int($0) }), let last = parts.last, last.hasPrefix("("),
            last.hasSuffix(")")
        else { return nil }
        return (bits, String(last.dropFirst().dropLast()))
    }

    static let sshKeys = AuditCheck(id: "sshkeys", title: "SSH keys") { runner in
        let ssh = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh").path
        let cmd = "ssh-keygen -lf ~/.ssh/*.pub"
        let found = await runner.run("/usr/bin/find", [ssh, "-maxdepth", "1", "-name", "*.pub"])
        let keys = (found?.text ?? "").split(separator: "\n").map(String.init).filter { $0.hasSuffix(".pub") }.sorted()
        var weak: [(name: String, info: String, severe: Bool)] = []
        var fine: [String] = []
        for key in keys {
            guard let out = await runner.run("/usr/bin/ssh-keygen", ["-lf", key]), let info = keyInfo(out.text) else {
                continue
            }
            let name = (key as NSString).lastPathComponent
            let label = "\(name) (\(info.type) \(info.bits))"
            switch info.type {
            case "DSA": weak.append((name, label, true))
            case "RSA" where info.bits < 2048: weak.append((name, label, true))
            case "RSA" where info.bits < 3072: weak.append((name, label, false))
            default: fine.append(label)
            }
        }
        let quantumNote =
            "No SSH key type in use today is quantum-safe yet; the post-quantum protection for SSH comes from the key exchange, which protects the traffic itself."
        if keys.isEmpty {
            return AuditResult(
                id: "sshkeys", group: .postQuantum, status: .passed, title: "No SSH keys",
                finding: "There are no keys in ~/.ssh.", checkedWith: cmd, returned: "none")
        }
        if weak.isEmpty {
            return AuditResult(
                id: "sshkeys", group: .postQuantum, status: .passed,
                title: fine.count == 1 ? "Your SSH key is strong" : "Your SSH keys are strong",
                finding: fine.joined(separator: ", ") + ".", why: quantumNote, checkedWith: cmd,
                returned: fine.joined(separator: ", "), reference: "NIST SP 800-57: RSA 3072 for use beyond 2030")
        }
        let severe = weak.contains(where: \.severe)
        return AuditResult(
            id: "sshkeys", group: .postQuantum, status: severe ? .recommended : .consider,
            title: weak.count == 1 ? "Replace an older SSH key" : "Replace \(weak.count) older SSH keys",
            finding: weak.map(\.info).joined(separator: ", ") + (weak.count == 1 ? " is" : " are")
                + " below today's recommended strength.",
            why:
                "DSA keys and RSA keys under 3072 bits are below what's recommended today, and some servers already refuse DSA. Ed25519 is stronger and smaller. "
                + quantumNote,
            steps: [
                "Create a new key: ssh-keygen -t ed25519 (use a passphrase).",
                "Add the new public key (~/.ssh/id_ed25519.pub) to each server and service you use, such as GitHub.",
                "Remove the old key from them, then delete it from ~/.ssh.",
            ],
            command: "ssh-keygen -t ed25519", commandNote: "Asks where to save the key and for a passphrase. Use one.",
            checkedWith: cmd, returned: weak.map(\.info).joined(separator: ", "),
            reference: "NIST SP 800-57: RSA 3072 for use beyond 2030")
    }
}

// MARK: TLS

extension PostQuantumChecks {
    static let openSSL = AuditCheck(id: "pqssl", title: "OpenSSL") { runner in
        let cmd = "openssl list -kem-algorithms (Homebrew)"
        guard let (_, info) = await SoftwareHealthChecks.brewInfo(runner),
            let formulae = info["formulae"] as? [[String: Any]]
        else {
            return AuditResult(
                id: "pqssl", group: .postQuantum, status: .passed, title: "Homebrew isn't installed",
                finding: "No Homebrew OpenSSL to check.", checkedWith: cmd, returned: "brew not found")
        }
        let installed = formulae.compactMap { $0["name"] as? String }.filter {
            $0 == "openssl" || $0.hasPrefix("openssl@")
        }
        if installed.isEmpty {
            return AuditResult(
                id: "pqssl", group: .postQuantum, status: .passed, title: "No Homebrew OpenSSL installed",
                finding: "Nothing to check.", checkedWith: cmd, returned: "none installed")
        }
        var ready: [String] = []
        var old: [String] = []
        for name in installed {
            let tool = "/opt/homebrew/opt/\(name)/bin/openssl"
            let version = await runner.run(tool, ["version"])?.text ?? name
            let kems = await runner.run(tool, ["list", "-kem-algorithms"])?.text ?? ""
            let label = "\(name) (\(version.split(separator: " ").prefix(2).joined(separator: " ")))"
            if kems.uppercased().contains("ML-KEM") { ready.append(label) } else { old.append(label) }
        }
        if old.isEmpty {
            return AuditResult(
                id: "pqssl", group: .postQuantum, status: .passed,
                title: "Homebrew's OpenSSL supports post-quantum algorithms",
                finding: ready.joined(separator: ", ") + " include\(ready.count == 1 ? "s" : "") ML-KEM and ML-DSA.",
                checkedWith: cmd, returned: "ML-KEM listed")
        }
        return AuditResult(
            id: "pqssl", group: .postQuantum, status: .consider,
            title: "Upgrade OpenSSL for post-quantum algorithms",
            finding: old.joined(separator: ", ") + (old.count == 1 ? " doesn't" : " don't") + " include ML-KEM.",
            why:
                "Software built with this OpenSSL can't use post-quantum key exchange (ML-KEM), so its connections could be decrypted later by a quantum computer. OpenSSL 3.5 and later include it.",
            steps: [
                "Install a current OpenSSL: brew install openssl@3 (or the newest openssl@ listed by brew search openssl).",
                "Software that depends on the old one keeps using it until it's rebuilt; brew uses \(old.first.map { String($0.split(separator: " ")[0]) } ?? "openssl") lists what does.",
            ],
            command: "brew upgrade", checkedWith: cmd, returned: "no ML-KEM: " + old.joined(separator: ", "))
    }

    static let systemTLS = AuditCheck(id: "pqtls", title: "macOS TLS") { runner in
        let cmd = "sw_vers -productVersion; defaults read com.apple.network.tls AllowPQTLSFallback"
        guard let version = await runner.run("/usr/bin/sw_vers", ["-productVersion"])?.text,
            let major = Int(version.split(separator: ".").first ?? "")
        else {
            return AuditResult(
                id: "pqtls", group: .postQuantum, status: .couldntCheck, title: "macOS TLS",
                finding: "D-Patch couldn't read the macOS version.", why: "", checkedWith: cmd, returned: "no answer")
        }
        if major < 26 {
            return AuditResult(
                id: "pqtls", group: .postQuantum, status: .consider,
                title: "Update macOS for post-quantum TLS",
                finding: "macOS \(version) doesn't use post-quantum key exchange in TLS.",
                why:
                    "From macOS 26, Safari, Mail and apps that use Apple's networking protect HTTPS connections with a post-quantum hybrid key exchange (X25519MLKEM768) when the server supports it, so traffic recorded today can't be decrypted later.",
                steps: [
                    "Open System Settings › General › Software Update and install macOS 26 or later, if this Mac supports it."
                ],
                pane: .softwareUpdate, checkedWith: cmd, returned: "macOS \(version)", reference: appleTLSGuide)
        }
        var fallback = false
        for domain in ["com.apple.network.tls", "/Library/Preferences/com.apple.network.tls"] {
            if let out = await runner.run("/usr/bin/defaults", ["read", domain, "AllowPQTLSFallback"]), out.status == 0,
                ["1", "true", "YES"].contains(out.text)
            {
                fallback = true
            }
        }
        if fallback {
            return AuditResult(
                id: "pqtls", group: .postQuantum, status: .consider,
                title: "Turn off the post-quantum TLS fallback",
                finding: "AllowPQTLSFallback is on, so some connections drop post-quantum protection.",
                why:
                    "Apple added this temporary setting for old servers that can't handle post-quantum key exchange. "
                    + "With it on, macOS retries those connections without that protection. Apple says it will be "
                    + "removed in a future release; turn it off unless a server you need stops working without it.",
                steps: ["Run the command below in Terminal.", "Restart the apps that had trouble connecting."],
                command: "defaults delete com.apple.network.tls AllowPQTLSFallback", checkedWith: cmd,
                returned: "macOS \(version), AllowPQTLSFallback on", reference: appleTLSGuide)
        }
        return AuditResult(
            id: "pqtls", group: .postQuantum, status: .passed, title: "macOS uses post-quantum TLS",
            finding:
                "Safari, Mail and apps using Apple's networking offer X25519MLKEM768 to servers that support it. Command-line tools built on macOS's LibreSSL (curl, openssl) don't.",
            checkedWith: cmd, returned: "macOS \(version), no fallback", reference: appleTLSGuide)
    }
}
