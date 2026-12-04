import Foundation
import Testing

@testable import DPatch

/// Answers each command from recorded output, keyed by the program and its arguments.
private struct RecordedRunner: CommandRunning {
    var answers: [String: CommandOutput]

    func run(_ path: String, _ args: [String]) async -> CommandOutput? {
        answers[([path] + args).joined(separator: " ")]
    }
}

private let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
private let swu = "/Library/Preferences/com.apple.SoftwareUpdate"
private let lw = "/Library/Preferences/com.apple.loginwindow"
private let xp = "/Library/Apple/System/Library/CoreServices/XProtect.bundle"
private let missing = CommandOutput(status: 1, text: "The domain/default pair does not exist")

private func ok(_ text: String) -> CommandOutput { CommandOutput(status: 0, text: text) }

/// A Mac set up the way the audit recommends.
private func wellSetUp(now: Date = Date()) -> [String: CommandOutput] {
    [
        "/usr/bin/fdesetup status": ok("FileVault is On."),
        "\(fw) --getglobalstate": ok("Firewall is enabled. (State = 1)"),
        "\(fw) --getstealthmode": ok("Firewall stealth mode is on"),
        "/usr/sbin/spctl --status": ok("assessments enabled"),
        "/usr/bin/csrutil status": ok("System Integrity Protection status: enabled."),
        "/usr/bin/defaults read \(swu) AutomaticCheckEnabled": missing,
        "/usr/bin/defaults read \(swu) CriticalUpdateInstall": ok("1"),
        "/usr/bin/defaults read \(swu) ConfigDataInstall": ok("1"),
        "/usr/bin/stat -f %m \(xp)": ok(String(Int(now.timeIntervalSince1970) - 3 * 86_400)),
        "/usr/bin/defaults read \(xp)/Contents/Info CFBundleShortVersionString": ok("5377"),
        "/usr/sbin/sysadminctl -screenLock status": ok(
            "2026-12-03 19:41:11.048 sysadminctl[1:2] screenLock delay is immediate"),
        "/usr/bin/defaults read \(lw) autoLoginUser": missing,
        "/usr/bin/defaults read \(lw) GuestEnabled": ok("0"),
        "/usr/bin/nc -z -G 1 127.0.0.1 22": CommandOutput(status: 1, text: ""),
        "/usr/bin/nc -z -G 1 127.0.0.1 5900": CommandOutput(status: 1, text: ""),
        "/usr/bin/nc -z -G 1 127.0.0.1 445": CommandOutput(status: 1, text: ""),
        "/usr/bin/dscl . -read /Groups/admin GroupMembership": ok("GroupMembership: root alex"),
        "/usr/sbin/lsof +c 0 -nP -iTCP -sTCP:LISTEN -F cn": ok("p1\ncDiscord\nf3\nn127.0.0.1:6463"),
    ]
}

@Suite struct AuditTests {
    @Test func aWellSetUpMacPassesEverything() async {
        let report = await Auditor.run(SecuritySettingsChecks.all, runner: RecordedRunner(answers: wellSetUp()))
        #expect(report.results.count == SecuritySettingsChecks.all.count)
        #expect(report.results.allSatisfy { $0.status == .passed }, "\(report.results.filter { $0.status != .passed })")
        #expect(report.summary == "15 passed")
    }

    @Test func recommendsWhatNeedsChanging() async {
        var a = wellSetUp()
        a["/usr/sbin/spctl --status"] = ok("assessments disabled")
        a["\(fw) --getstealthmode"] = ok("Firewall stealth mode is off")
        a["/usr/bin/fdesetup status"] = ok("FileVault is Off.")
        a["/usr/sbin/sysadminctl -screenLock status"] = ok("x sysadminctl[1:2] screenLock delay is 300 seconds")
        a["/usr/bin/defaults read \(lw) autoLoginUser"] = ok("alex")
        a["/usr/bin/defaults read \(lw) GuestEnabled"] = ok("1")
        a["/usr/bin/nc -z -G 1 127.0.0.1 22"] = ok("")
        a["/usr/bin/defaults read \(swu) CriticalUpdateInstall"] = ok("0")
        let report = await Auditor.run(SecuritySettingsChecks.all, runner: RecordedRunner(answers: a))
        func status(_ id: String) -> AuditStatus? { report.results.first { $0.id == id }?.status }
        #expect(status("gatekeeper") == .recommended)
        #expect(status("stealth") == .recommended)
        #expect(status("filevault") == .recommended)
        #expect(status("autologin") == .recommended)
        #expect(status("updates") == .recommended)
        #expect(status("screenlock") == .consider)
        #expect(status("guest") == .consider)
        #expect(status("remotelogin") == .consider)
        #expect(report.summary == "5 recommended · 3 to consider · 7 passed")

        let gk = report.results.first { $0.id == "gatekeeper" }!
        #expect(gk.pane == .privacySecurity && gk.command == "sudo spctl --master-enable")
        #expect(!gk.steps.isEmpty && gk.returned == "assessments disabled")
        #expect(gk.reference == "macOS Security Compliance Project: os_gatekeeper_enable")
        #expect(report.results.first { $0.id == "screenlock" }!.finding.contains("5 minutes"))
    }

    @Test func saysCouldntCheckRatherThanGuessing() async {
        var a = wellSetUp()
        a["/usr/sbin/spctl --status"] = ok("something unexpected")
        a.removeValue(forKey: "/usr/bin/csrutil status")
        a.removeValue(forKey: "/usr/bin/nc -z -G 1 127.0.0.1 5900")
        let report = await Auditor.run(SecuritySettingsChecks.all, runner: RecordedRunner(answers: a))
        for id in ["gatekeeper", "sip", "screensharing"] {
            let r = report.results.first { $0.id == id }!
            #expect(r.status == .couldntCheck, "\(id)")
            #expect(!r.why.isEmpty)
        }
    }

    @Test func listsOnlyServicesOthersCanReach() {
        let lsof = """
            p1
            crapportd
            f1
            n*:49153
            f2
            n*:49153
            p2
            cControlCenter
            n*:7000
            n*:5000
            p3
            cDiscord
            n127.0.0.1:6463
            p4
            cqbittorrent
            n[::1]:25612
            n[fe80:1::1]:25612
            n*:25612
            """
        let s = SecuritySettingsChecks.listeningServices(lsof)
        #expect(s.map(\.name) == ["Continuity (rapportd)", "AirPlay Receiver (ControlCenter)", "qbittorrent"])
        #expect(s[1].ports == ["5000", "7000"])
        #expect(s[2].ports == ["25612"])
    }

    @Test func recheckRunsOneCheck() async {
        var a = wellSetUp()
        a["/usr/sbin/spctl --status"] = ok("assessments disabled")
        let r = await Auditor.recheck("gatekeeper", runner: RecordedRunner(answers: a))
        #expect(r?.checkID == "gatekeeper" && r?.results.first?.status == .recommended)
        #expect(await Auditor.recheck("nonsense", runner: RecordedRunner(answers: a)) == nil)
    }
}

@Suite struct AuditReportTests {
    private func report() async -> AuditReport {
        await Auditor.run(runner: DemoAuditRunner(), now: Date(timeIntervalSince1970: 1_800_000_000))
    }

    @Test func demoDataExercisesEveryCheck() async {
        let r = await report()
        for check in Auditor.checks {
            #expect(r.results.contains { check.produced($0.id) }, "\(check.id)")
        }
        #expect(
            !r.results.contains { $0.status == .couldntCheck },
            "\(r.results.filter { $0.status == .couldntCheck }.map(\.id))")
        for status in [AuditStatus.recommended, .consider, .info, .passed] {
            #expect(r.results.contains { $0.status == status }, "\(status)")
        }
    }

    @Test func ignoredResultsLeaveTheSummary() async {
        let r = await report()
        let rec = r.recommendationCount()
        let gatekeeper = r.results.first { $0.id == "gatekeeper" }!
        #expect(gatekeeper.status == .recommended)
        #expect(r.recommendationCount(ignoring: ["gatekeeper"]) == rec - 1)
        #expect(r.summary(ignoring: ["gatekeeper"]).hasSuffix("1 ignored"))
        // A passed result can't be ignored.
        #expect(r.active(ignoring: ["filevault"]).contains { $0.id == "filevault" })
    }

    @Test func markdownReport() async {
        let md = await report().markdown(ignoring: ["guest"], computer: "Alex's Mac", macOS: "27.2.1")
        #expect(md.hasPrefix("# Security audit: Alex's Mac"))
        #expect(md.contains("## Recommended") && md.contains("## Passed") && md.contains("## Ignored"))
        #expect(md.contains("### Turn Gatekeeper back on"))
        #expect(md.contains("```\nsudo spctl --master-enable\n```"))
        #expect(md.contains("Checked with `spctl --status`: assessments disabled"))
        let ignoredAt = md.range(of: "## Ignored")!.lowerBound
        #expect(md.range(of: "### Turn off the guest account")!.lowerBound > ignoredAt)
    }
}
