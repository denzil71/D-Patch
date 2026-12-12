import AppKit
import SwiftUI

@main
enum Main {
    static func main() {
        if CommandLine.arguments.contains("--scan") {
            exit(Scanner.runHeadless())
        }
        if CommandLine.arguments.contains("--audit") {
            exit(Auditor.runHeadless())
        }
        if CommandLine.arguments.contains("--serve") {
            ShareAgent.runHeadless()
        }
        #if DEBUG
            if let i = CommandLine.arguments.firstIndex(of: "--snapshot"), i + 1 < CommandLine.arguments.count {
                MainActor.assumeIsolated { Snapshot.render(to: CommandLine.arguments[i + 1]) }
                exit(0)
            }
        #endif
        if CommandLine.arguments.contains("--script") {
            // Script for every finding of the last scan, e.g. `DPatch --script > patch.sh`.
            guard let r = Storage.load(ScanResult.self, from: Storage.resultsURL) else {
                FileHandle.standardError.write(Data("No scan results yet; run with --scan first.\n".utf8))
                exit(1)
            }
            let unattended = CommandLine.arguments.contains("--no-confirm")
            print(
                ScriptGenerator.script(
                    for: r.findings, confirm: !unattended,
                    rescan: unattended ? Bundle.main.executablePath : nil), terminator: "")
            exit(0)
        }
        DPatchApp.main()
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        // Keep the scheduled scan pointing at this copy of the app if it was moved.
        if Scheduler.needsRepair { try? Scheduler.apply() }
        if ShareAgent.needsRepair { try? ShareAgent.apply() }
        // Demo data is for trying the interface, so don't interrupt it with update notices.
        if !FixtureData.isActive { MainActor.assumeIsolated { UpdateChecker.shared.start() } }
        MainActor.assumeIsolated { NetworkModel.shared.start() }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    /// Updates run inside D-Patch, so quitting mid-run would end them part way through (a
    /// half-finished `brew upgrade` can leave a package broken). Ask first, and stop them cleanly.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        MainActor.assumeIsolated {
            guard TerminalRun.anyRunning else { return .terminateNow }
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "Updates are still running"
            alert.informativeText =
                "Quitting D-Patch stops them, and an update that is halfway through may be left incomplete. "
                + "You can run it again later."
            alert.addButton(withTitle: "Keep Running")
            let quit = alert.addButton(withTitle: "Stop Updates and Quit")
            quit.hasDestructiveAction = true
            guard alert.runModal() == .alertSecondButtonReturn else { return .terminateCancel }
            // Still running? The user may have stopped it while the alert was up.
            guard TerminalRun.anyRunning else { return .terminateNow }
            TerminalRun.stopAll { NSApp.reply(toApplicationShouldTerminate: true) }
            return .terminateLater
        }
    }
}

struct DPatchApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @ObservedObject private var updates = UpdateChecker.shared
    @StateObject private var model = AppModel()

    var body: some Scene {
        Window("D-Patch", id: "main") {
            ContentView()
                .environmentObject(model)
                .frame(minWidth: 1100, minHeight: 600)
        }
        .commands {
            CommandGroup(after: .appSettings) {
                Button("Audit This Mac's Security…") { model.runAudit() }
                    .keyboardShortcut("a", modifiers: [.command, .shift])
                    .disabled(model.isAuditing)
            }
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { UpdateChecker.shared.check() }
                    .disabled(!updates.canCheck)
            }
            CommandGroup(after: .newItem) {
                Button("Scan Now") { model.scan() }
                    .keyboardShortcut("r")
                    .disabled(model.isScanning)
            }
            CommandGroup(after: .toolbar) {
                Button("Overview") { model.sidebar = .overview }.keyboardShortcut("1")
                Button("Needs Attention") { model.sidebar = .attention }.keyboardShortcut("2")
                Button("All CVEs") { model.sidebar = .all }.keyboardShortcut("3")
                Button("Fixable Now") { model.sidebar = .fixable }.keyboardShortcut("4")
                Button("Exploited") { model.sidebar = .exploited }.keyboardShortcut("5")
                Divider()
            }
        }

        // Another Mac's results, read-only (network admins).
        WindowGroup("Network Mac", id: RemoteMacWindow.id, for: String.self) { $fingerprint in
            if let fingerprint { RemoteMacWindow(fingerprint: fingerprint).frame(minWidth: 1100, minHeight: 600) }
        }

        Settings {
            SettingsView()
        }
    }
}
