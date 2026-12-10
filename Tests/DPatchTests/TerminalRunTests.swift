import Foundation
import Testing

@testable import DPatch

@Suite struct TerminalRunTests {
    private let fixes = [
        Fix(method: .brewFormula, target: "openssl@3", toVersion: "3.5.1", summary: "Upgrade \"openssl@3\" to 3.5.1"),
        Fix(method: .brewCask, target: "firefox", toVersion: "141.0", summary: "Upgrade Firefox to 141.0"),
    ]

    /// Runs the demo simulation with the given answer to its question; returns exit status and output.
    private func runSimulation(answer: String) throws -> (Int32, String) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let script = dir.appendingPathComponent("sim.sh")
        try PatchSheet.simulation(of: fixes).write(to: script, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/bash")
        p.arguments = [script.path]
        let input = Pipe()
        let output = Pipe()
        p.standardInput = input
        p.standardOutput = output
        p.standardError = output
        try p.run()
        input.fileHandleForWriting.write(Data((answer + "\n").utf8))
        try input.fileHandleForWriting.close()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    @Test func simulationSucceedsAndNamesEachFix() throws {
        let (status, out) = try runSimulation(answer: "n")
        #expect(status == 0)
        #expect(out.contains("Upgrade \"openssl@3\" to 3.5.1"))
        #expect(out.contains("Upgrade Firefox to 141.0"))
        #expect(out.contains("100%"))
        #expect(out.contains("All updates applied."))
    }

    @Test func simulationCanFail() throws {
        let (status, out) = try runSimulation(answer: "y")
        #expect(status == 1)
        #expect(out.contains("simulated failure"))
    }

    @Test func findsTheFailedCommands() {
        let out = "==> brew upgrade a\n!! failed: /opt/homebrew/bin/brew upgrade --formula ffmpeg\nok\n!! failed: x y\n"
        #expect(PatchSheet.failures(in: out) == ["/opt/homebrew/bin/brew upgrade --formula ffmpeg", "x y"])
        #expect(PatchSheet.failures(in: "All updates applied.\n").isEmpty)
    }

    private func result(open ids: [String]) -> ScanResult {
        let curl = Fixtures.item(.formula, name: "curl", version: "8.5.0", aliases: ["curl"])
        let findings = ids.map {
            Fixtures.finding($0, item: curl, fix: Fixtures.fix(.brewFormula, "curl", to: "8.6.0"))
        }
        return ScanResult(
            scannedAt: Date(), lookbackDays: 90, cvesChecked: 1, itemsChecked: 1, findings: findings, warnings: [])
    }

    @Test func rescanConfirmsEveryTargetedCVEIsGone() {
        let s = RunOutcome.rescanSummary(targeted: ["CVE-1", "CVE-2"], after: result(open: ["CVE-9"]))
        #expect(s.allFixed)
        #expect(s.text == "All 2 CVEs these updates targeted are gone. 1 fixable CVE remains on this Mac.")
    }

    @Test func rescanListsTargetedCVEsStillOpen() {
        let s = RunOutcome.rescanSummary(targeted: ["CVE-1", "CVE-2"], after: result(open: ["CVE-2", "CVE-9"]))
        #expect(!s.allFixed)
        #expect(
            s.text == "Rescan: 1 of 2 targeted CVEs fixed. Still open: CVE-2. 2 fixable CVEs remain on this Mac.")
    }
}

/// The terminal soft-wraps long lines; the transcript must join them back, or a long failed
/// command is listed cut short and the saved log breaks lines part way through.
@MainActor @Suite struct TerminalTranscriptTests {
    @Test func joinsWrappedRows() {
        let rows: [(text: String, wrapped: Bool)] = [
            ("==> brew upgrade", false), ("!! failed: sudo softwareupdate", false), ("-i macOS", true), ("", false),
        ]
        #expect(
            TerminalRun.joinWrapped(rows, cols: 31)
                == "==> brew upgrade\n!! failed: sudo softwareupdate -i macOS\n")
    }
}

/// Runs real scripts in the terminal. Serialized, because quitting stops every run in progress.
@MainActor @Suite(.serialized) struct TerminalRunProcessTests {
    /// Quitting asks first while a run is going, then stops it before D-Patch quits.
    @Test func stopAllEndsRunningScripts() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let script = dir.appendingPathComponent("long.sh")
        try "sleep 30\n".write(to: script, atomically: true, encoding: .utf8)

        let run = TerminalRun()
        #expect(!TerminalRun.anyRunning)
        run.start(script: script)
        #expect(TerminalRun.anyRunning)

        let started = Date()
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            TerminalRun.stopAll { done.resume() }
        }
        #expect(!TerminalRun.anyRunning)
        #expect(run.stopRequested)
        if case .finished = run.phase {} else { Issue.record("Expected the run to finish, got \(run.phase)") }
        #expect(Date().timeIntervalSince(started) < 5)
    }

    /// A failed command longer than the terminal is wide is listed whole.
    @Test func longFailedCommandComesThroughWhole() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let command = "brew upgrade " + (1...40).map { "package-\($0)" }.joined(separator: " ")
        let script = dir.appendingPathComponent("fail.sh")
        try "echo \"!! failed: \(command)\"\nexit 1\n".write(to: script, atomically: true, encoding: .utf8)

        let run = TerminalRun()
        run.start(script: script)
        let deadline = Date().addingTimeInterval(10)
        while run.isRunning, Date() < deadline { try await Task.sleep(for: .milliseconds(50)) }
        #expect(run.phase == .finished(1))
        #expect(PatchSheet.failures(in: run.transcript) == [command])
    }
}
