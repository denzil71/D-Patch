import Foundation
import Testing

@testable import DPatch

private struct Recorded: CommandRunning {
    var answers: [String: CommandOutput]

    func run(_ path: String, _ args: [String]) async -> CommandOutput? {
        answers[([path] + args).joined(separator: " ")]
    }
}

private func ok(_ text: String) -> CommandOutput { CommandOutput(status: 0, text: text) }
private let sshG = "/usr/bin/ssh -G example.com"
private let ssh = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh").path

@Suite struct PostQuantumTests {
    private func kex(_ list: String) async -> AuditResult {
        await PostQuantumChecks.sshKeyExchange.runAll(
            Recorded(answers: [
                sshG: ok("user me\nkexalgorithms \(list)\nport 22"), "/usr/bin/ssh -V": ok("OpenSSH_10.5p1"),
            ])
        )[0]
    }

    @Test func sshKeyExchange() async {
        #expect(await kex("mlkem768x25519-sha256,curve25519-sha256").status == .passed)
        let second = await kex("curve25519-sha256,mlkem768x25519-sha256")
        #expect(second.status == .consider && second.finding.contains("curve25519-sha256"))
        #expect(await kex("curve25519-sha256,ecdh-sha2-nistp256").status == .recommended)
    }

    private func keys(_ lines: [String: String]) async -> AuditResult {
        var a: [String: CommandOutput] = [
            "/usr/bin/find \(ssh) -maxdepth 1 -name *.pub": ok(
                lines.keys.map { "\(ssh)/\($0)" }.joined(separator: "\n"))
        ]
        for (name, line) in lines { a["/usr/bin/ssh-keygen -lf \(ssh)/\(name)"] = ok(line) }
        return await PostQuantumChecks.sshKeys.runAll(Recorded(answers: a))[0]
    }

    @Test func sshKeyStrength() async {
        #expect(await keys(["id_ed25519.pub": "256 SHA256:x me (ED25519)"]).status == .passed)
        let rsa = await keys(["id_rsa.pub": "2048 SHA256:x me (RSA)", "id_ed25519.pub": "256 SHA256:y me (ED25519)"])
        #expect(rsa.status == .consider && rsa.finding.hasPrefix("id_rsa.pub (RSA 2048)"))
        #expect(await keys(["id_dsa.pub": "1024 SHA256:x me (DSA)"]).status == .recommended)
        #expect(await keys([:]).title == "No SSH keys")
        #expect(PostQuantumChecks.keyInfo("4096 SHA256:abc a b (RSA)")! == (4096, "RSA"))
    }

    private func openSSL(kems: String) async -> AuditResult {
        let tool = "/opt/homebrew/opt/openssl@3/bin/openssl"
        return await PostQuantumChecks.openSSL.runAll(
            Recorded(answers: [
                "/opt/homebrew/bin/brew info --json=v2 --installed": ok(
                    #"{"formulae":[{"name":"openssl@3","installed":[{"version":"3.5.1"}]}],"casks":[]}"#),
                "\(tool) version": ok("OpenSSL 3.5.1 1 Jul 2025"),
                "\(tool) list -kem-algorithms": ok(kems),
            ]))[0]
    }

    @Test func openSSLPostQuantumAlgorithms() async {
        #expect(await openSSL(kems: "{ id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default").status == .passed)
        let old = await openSSL(kems: "{ RSA } @ default")
        #expect(old.status == .consider && old.finding.contains("openssl@3"))
    }

    private func tls(_ version: String, fallback: Bool = false) async -> AuditResult {
        var a = ["/usr/bin/sw_vers -productVersion": ok(version)]
        if fallback { a["/usr/bin/defaults read com.apple.network.tls AllowPQTLSFallback"] = ok("1") }
        return await PostQuantumChecks.systemTLS.runAll(Recorded(answers: a))[0]
    }

    @Test func systemTLS() async {
        #expect(await tls("27.2.1").status == .passed)
        #expect(await tls("15.7").status == .consider)
        let fb = await tls("27.2.1", fallback: true)
        #expect(fb.status == .consider && fb.command == "defaults delete com.apple.network.tls AllowPQTLSFallback")
    }
}
