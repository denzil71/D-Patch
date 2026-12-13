import Foundation
import Testing

@testable import DPatch

/// Answers commands from recorded output; anything else gets no answer.
private struct Recorded: CommandRunning {
    var answers: [String: CommandOutput]

    func run(_ path: String, _ args: [String]) async -> CommandOutput? {
        answers[([path] + args).joined(separator: " ")]
    }
}

private func ok(_ text: String) -> CommandOutput { CommandOutput(status: 0, text: text) }
private let brew = "/opt/homebrew/bin/brew info --json=v2 --installed"
private func eol(_ product: String) -> String {
    "/usr/bin/curl -sf --max-time 15 https://endoflife.date/api/\(product).json"
}

private let brewJSON = """
    {"formulae": [
      {"name": "python@3.9", "installed": [{"version": "3.9.21"}], "deprecated": false, "disabled": false},
      {"name": "node", "installed": [{"version": "22.4.0"}], "deprecated": false, "disabled": false},
      {"name": "icu4c@78", "installed": [{"version": "78.3"}], "deprecated": true, "deprecation_reason": "versioned_formula", "disabled": false},
      {"name": "old-tool", "installed": [{"version": "1.0"}], "deprecated": true, "disabled": true, "disable_reason": "unmaintained", "deprecation_replacement_formula": "new-tool"},
      {"name": "jq", "installed": [{"version": "1.7.1"}], "deprecated": false, "disabled": false}
    ], "casks": [{"token": "old-app", "deprecated": true}]}
    """

@Suite struct SoftwareHealthTests {
    @Test func endOfLifeFromEndoflifeDate() async {
        let future = { (days: Double) -> String in
            let f = DateFormatter()
            f.dateFormat = "yyyy-MM-dd"
            return f.string(from: Date().addingTimeInterval(days * 86_400))
        }
        let runner = Recorded(answers: [
            brew: ok(brewJSON),
            "/opt/homebrew/bin/brew uses --installed python@3.9": ok("legacy-tool"),
            "/usr/bin/sw_vers -productVersion": ok("27.2.1"),
            eol("python"): ok(#"[{"cycle":"3.15","eol":"2031-10-31"},{"cycle":"3.9","eol":"2025-10-31"}]"#),
            eol("nodejs"): ok(#"[{"cycle":"22","eol":"\#(future(30))"}]"#),
            eol("macos"): ok(#"[{"cycle":"27","eol":false}]"#),
        ])
        let results = await SoftwareHealthChecks.endOfLife.runAll(runner)
        let byID = Dictionary(uniqueKeysWithValues: results.map { ($0.id, $0) })
        #expect(byID["eol:python@3.9"]?.status == .recommended)
        #expect(byID["eol:python@3.9"]?.title == "Replace python@3.9: it no longer gets fixes")
        #expect(byID["eol:python@3.9"]?.steps.contains { $0.contains("legacy-tool") } == true)
        #expect(byID["eol:python@3.9"]?.command == nil)
        #expect(byID["eol:node"]?.steps.contains { $0.contains("couldn't check") } == true)
        #expect(byID["eol:node"]?.command == nil)
        #expect(byID["eol:node"]?.status == .consider)  // ends within 90 days
        #expect(byID["eol"]?.status == .passed)
        #expect(byID["eol"]?.finding.contains("macOS 27") == true)
        #expect(results.allSatisfy { SoftwareHealthChecks.endOfLife.produced($0.id) })
    }

    @Test func endOfLifeOfflineIsCouldntCheck() async {
        let runner = Recorded(answers: [brew: ok(brewJSON), "/usr/bin/sw_vers -productVersion": ok("27.2.1")])
        let results = await SoftwareHealthChecks.endOfLife.runAll(runner)
        #expect(results.map(\.status) == [.couldntCheck])
    }

    @Test func homebrewDeprecations() async {
        let intelBrew = "/usr/local/bin/brew"
        let runner = Recorded(answers: [
            "\(intelBrew) info --json=v2 --installed": ok(brewJSON),
            "\(intelBrew) uses --installed old-tool": ok("  \n"),
            "\(intelBrew) uses --installed icu4c@78": CommandOutput(status: 1, text: ""),
        ])
        let results = await SoftwareHealthChecks.deprecated.runAll(runner)
        let byID = Dictionary(uniqueKeysWithValues: results.map { ($0.id, $0) })
        #expect(byID["deprecated:icu4c@78"]?.status == .consider)
        #expect(byID["deprecated:icu4c@78"]?.finding.contains("versioned formula") == true)
        #expect(byID["deprecated:old-tool"]?.status == .recommended)
        #expect(byID["deprecated:old-tool"]?.steps.contains("Install the replacement: brew install new-tool") == true)
        #expect(byID["deprecated:old-tool"]?.command == "brew uninstall old-tool")
        #expect(byID["deprecated:icu4c@78"]?.command == nil)
        #expect(byID["deprecated:icu4c@78"]?.steps.contains { $0.contains("couldn't check") } == true)
        #expect(byID["deprecated:old-app"]?.steps.last == "Remove once you no longer need it.")
        #expect(byID["deprecated:old-app"]?.command == "brew uninstall --cask old-app")
        #expect(byID.count == 3)
    }

    @Test func notarizationTellsUnsignedFromSignedFromUnconfirmed() async {
        let apps =
            "/Applications/Good.app\n/Applications/Old.app\n/Applications/Mine.app\n/Applications/Unclear.app\n/Applications/Store.app"
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var a: [String: CommandOutput] = [
            "/usr/bin/find /Applications \(home)/Applications -maxdepth 1 -name *.app": ok(apps),
            "/bin/test -e /Applications/Store.app/Contents/_MASReceipt/receipt": ok(""),
            "/usr/sbin/spctl -a -t exec -vv /Applications/Good.app": ok("accepted\nsource=Notarized Developer ID"),
            "/usr/sbin/spctl -a -t exec -vv /Applications/Old.app": ok("accepted\nsource=Developer ID"),
            "/usr/sbin/spctl -a -t exec -vv /Applications/Mine.app": ok("accepted\noverride=security disabled"),
            "/usr/sbin/spctl -a -t exec -vv /Applications/Unclear.app": ok("accepted\noverride=security disabled"),
            "/usr/bin/codesign -dv --verbose=2 /Applications/Old.app": ok(
                "Authority=Developer ID Application: Old Co (ABC123)\nTeamIdentifier=ABC123"),
            "/usr/bin/codesign -dv --verbose=2 /Applications/Mine.app": ok("Signature=adhoc\nTeamIdentifier=not set"),
            "/usr/bin/codesign -dv --verbose=2 /Applications/Unclear.app": ok(
                "Authority=Developer ID Application: Unclear Ltd (XYZ789)"),
        ]
        for app in ["Good", "Old", "Mine", "Unclear"] {
            a["/bin/test -e /Applications/\(app).app/Contents/_MASReceipt/receipt"] = CommandOutput(status: 1, text: "")
        }
        let r = await SoftwareHealthChecks.notarization.runAll(Recorded(answers: a))[0]
        #expect(r.status == .info)
        #expect(r.title == "3 apps aren't confirmed as notarized")
        #expect(r.finding.contains("Not signed: Mine."))
        #expect(r.finding.contains("Signed but not notarized: Old (signed by Old Co)."))
        #expect(r.finding.contains("couldn't confirm notarization: Unclear (signed by Unclear Ltd)."))
        #expect(!r.finding.contains("Good") && !r.finding.contains("Store"))
    }

    @Test func signerNames() {
        #expect(
            SoftwareHealthChecks.signer("Authority=Developer ID Application: Oracle America, Inc. (VB5E2TV963)")
                == "Oracle America, Inc.")
        #expect(SoftwareHealthChecks.signer("Signature=adhoc") == nil)
        #expect(SoftwareHealthChecks.signer("TeamIdentifier=G847MC6JZ5") == "developer team G847MC6JZ5")
    }

    @Test func releaseLines() {
        #expect(SoftwareHealthChecks.cycle("3.9.21", parts: 2) == "3.9")
        #expect(SoftwareHealthChecks.cycle("22.4.0_1", parts: 1) == "22")
        #expect(SoftwareHealthChecks.listed(["A", "B", "C"]) == "A, B and C")
        #expect(SoftwareHealthChecks.listed(["A", "B", "C", "D", "E", "F"]) == "A, B, C, D and 2 more")
    }
}
