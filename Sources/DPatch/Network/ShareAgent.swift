import Foundation

/// The per-user LaunchAgent that serves this Mac's results to its network admins while the user is
/// logged in: it runs `D-Patch --serve`, and launchd keeps it running.
enum ShareAgent {
    static let label = "com.damonmatthews.dpatch.share"

    static var plistURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/\(label).plist")
    }

    static var logURL: URL { Storage.base.appendingPathComponent("share.log") }

    static func plist(executable: String) -> [String: Any] {
        [
            "Label": label,
            "ProgramArguments": [executable, "--serve"],
            "RunAtLoad": true,
            // Restarted if it crashes, but not after it exits because sharing was turned off.
            "KeepAlive": ["SuccessfulExit": false],
            "StandardOutPath": logURL.path,
            "StandardErrorPath": logURL.path,
        ]
    }

    /// Installs the agent when this Mac is shared with an admin, removes it when it isn't.
    static func apply(shared: Bool = !SharingConfig.admins().isEmpty) throws {
        if shared, let exe = Bundle.main.executablePath, let message = Scheduler.unsupportedLocation(exe) {
            throw NSError(domain: "ShareAgent", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
        }
        let uid = getuid()
        _ = try? Scheduler.launchctl(["bootout", "gui/\(uid)/\(label)"])
        guard shared, let exe = Bundle.main.executablePath else {
            try? FileManager.default.removeItem(at: plistURL)
            return
        }
        try FileManager.default.createDirectory(
            at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let data = try PropertyListSerialization.data(
            fromPropertyList: plist(executable: exe), format: .xml, options: 0)
        try data.write(to: plistURL, options: .atomic)
        let status = try Scheduler.launchctl(["bootstrap", "gui/\(uid)", plistURL.path])
        if status != 0 {
            throw NSError(
                domain: "ShareAgent", code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "launchctl bootstrap failed (\(status))"])
        }
    }

    /// True when sharing is on but the agent is missing or points at another copy of the app, or
    /// sharing is off (e.g. a configuration profile was removed) but the agent is still installed.
    static var needsRepair: Bool {
        let shared = !SharingConfig.admins().isEmpty
        if !shared { return FileManager.default.fileExists(atPath: plistURL.path) }
        guard let exe = Bundle.main.executablePath, Scheduler.unsupportedLocation(exe) == nil else { return false }
        guard let p = NSDictionary(contentsOf: plistURL), let args = p["ProgramArguments"] as? [String] else {
            return true
        }
        return args.first != exe
    }

    /// `D-Patch --serve`: serves until sharing is turned off, picking up changes to the admins.
    /// Never returns.
    static func runHeadless() -> Never {
        func log(_ message: String) {
            print("\(ISO8601DateFormatter().string(from: Date())) \(message)")
            fflush(stdout)
        }
        // Not shared (sharing turned off while it was stopped): nothing to do, and no key to make.
        if SharingConfig.admins().isEmpty {
            log("Not shared with any admin; stopping.")
            exit(0)
        }
        let macKey: NetworkKeys.PrivateKey
        do {
            macKey = try KeychainKeyStore().key(.mac)
        } catch {
            log("Can't read this Mac's sharing key: \(error.localizedDescription)")
            exit(1)
        }
        let name = ShareServer.macName
        let server = ShareServer(macKey: macKey, name: name, source: ShareServer.localSource(name: name))
        log("Serving as \"\(name)\" (\(server.fingerprint)).")

        // Checks the admins every 30 seconds; restarts the listener when they change, and exits
        // (so launchd leaves it stopped) once there are none.
        Task {
            var current: [NetworkPeer]?
            while true {
                let admins = SharingConfig.admins()
                if admins.isEmpty {
                    log("No longer shared with any admin; stopping.")
                    exit(0)
                }
                if admins.map(\.publicKey) != current?.map(\.publicKey) {
                    do {
                        try await server.start(admins: admins)
                        current = admins
                        log("Shared with \(admins.map(\.name).joined(separator: ", ")).")
                    } catch {
                        log("Couldn't start serving: \(error.localizedDescription)")
                    }
                }
                try? await Task.sleep(for: .seconds(30))
            }
        }
        dispatchMain()
    }
}
