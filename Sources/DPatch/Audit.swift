import Foundation

/// A result's place in the audit, most pressing first.
enum AuditStatus: String, Codable, CaseIterable, Comparable {
    case recommended, consider, info, couldntCheck, passed

    var label: String {
        switch self {
        case .recommended: "Recommended"
        case .consider: "Worth considering"
        case .info: "For your information"
        case .couldntCheck: "Couldn't check"
        case .passed: "Passed"
        }
    }

    /// Recommended and Worth considering ask the user to do something.
    var isRecommendation: Bool { self == .recommended || self == .consider }

    static func < (a: AuditStatus, b: AuditStatus) -> Bool {
        allCases.firstIndex(of: a)! < allCases.firstIndex(of: b)!
    }
}

enum AuditGroup: String, Codable, CaseIterable {
    case settings = "Settings"
    case software = "Software"
    case postQuantum = "Post-quantum"
}

/// A System Settings pane a recommendation's Open button goes to.
struct SettingsPane: Codable, Hashable {
    var name: String
    var url: String

    private static func pane(_ name: String, _ id: String) -> SettingsPane {
        SettingsPane(name: name, url: "x-apple.systempreferences:\(id)")
    }
    static let privacySecurity = pane("Privacy & Security", "com.apple.settings.PrivacySecurity.extension")
    static let fileVault = pane("FileVault", "com.apple.settings.PrivacySecurity.extension?FileVault")
    static let firewall = pane("Firewall", "com.apple.Network-Settings.extension?Firewall")
    static let lockScreen = pane("Lock Screen", "com.apple.Lock-Screen-Settings.extension")
    static let sharing = pane("Sharing", "com.apple.Sharing-Settings.extension")
    static let softwareUpdate = pane("Software Update", "com.apple.Software-Update-Settings.extension")
    static let usersGroups = pane("Users & Groups", "com.apple.Users-Groups-Settings.extension")
}

/// One check's outcome: what was found and, for a recommendation, how to act on it.
struct AuditResult: Codable, Identifiable, Hashable {
    var id: String
    var group: AuditGroup
    var status: AuditStatus
    var title: String
    var finding: String
    var why: String = ""
    var steps: [String] = []
    var pane: SettingsPane?
    var command: String?
    var commandNote: String?
    /// How D-Patch checked, and what that returned: the evidence.
    var checkedWith: String
    var returned: String
    var reference: String?
}

/// One run of the audit.
struct AuditReport: Codable {
    var ranAt: Date
    var results: [AuditResult]

    /// Results the user hasn't ignored. A passed result can't be ignored, so it always counts.
    func active(ignoring ignored: Set<String> = []) -> [AuditResult] {
        results.filter { $0.status == .passed || !ignored.contains($0.id) }
    }

    func count(_ status: AuditStatus, ignoring ignored: Set<String> = []) -> Int {
        active(ignoring: ignored).filter { $0.status == status }.count
    }

    func recommendationCount(ignoring ignored: Set<String> = []) -> Int {
        active(ignoring: ignored).filter(\.status.isRecommendation).count
    }

    /// Ignored results that are still in this report.
    func ignoredCount(_ ignored: Set<String>) -> Int { results.count - active(ignoring: ignored).count }

    /// "2 recommended · 1 to consider · 8 passed · 1 ignored".
    func summary(ignoring ignored: Set<String> = []) -> String {
        var parts: [String] = []
        let (rec, con, skip) = (
            count(.recommended, ignoring: ignored), count(.consider, ignoring: ignored),
            count(.couldntCheck, ignoring: ignored)
        )
        if rec > 0 { parts.append("\(rec) recommended") }
        if con > 0 { parts.append("\(con) to consider") }
        if skip > 0 { parts.append("\(skip) couldn't check") }
        parts.append("\(count(.passed)) passed")
        if ignoredCount(ignored) > 0 { parts.append("\(ignoredCount(ignored)) ignored") }
        return parts.joined(separator: " · ")
    }

    var summary: String { summary() }

    /// The whole audit as Markdown, to keep or share: every result with why it matters, how to fix it
    /// and how D-Patch checked; ignored ones last.
    func markdown(ignoring ignored: Set<String> = [], computer: String, macOS: String) -> String {
        let when = ranAt.formatted(date: .long, time: .shortened)
        var md = [
            "# Security audit: \(computer)", "",
            "macOS \(macOS) · audited \(when) by D-Patch · \(summary(ignoring: ignored))", "",
            "D-Patch read this Mac's settings without changing anything.", "",
        ]
        func section(_ title: String, _ rows: [AuditResult]) {
            guard !rows.isEmpty else { return }
            md += ["## \(title)", ""]
            for r in rows {
                md += ["### \(r.title)", "", "*\(r.group.rawValue)* · \(r.finding)", ""]
                if r.status != .passed {
                    if !r.why.isEmpty { md += [r.why, ""] }
                    if !r.steps.isEmpty {
                        md += r.steps.enumerated().map { "\($0.offset + 1). \($0.element)" } + [""]
                    }
                    if let pane = r.pane { md += ["System Settings: \(pane.name)", ""] }
                    if let command = r.command {
                        md += ["```", command, "```", ""]
                        if let note = r.commandNote { md += [note, ""] }
                    }
                }
                md += ["Checked with `\(r.checkedWith)`: \(r.returned)" + (r.reference.map { " · \($0)" } ?? ""), ""]
            }
        }
        let active = active(ignoring: ignored)
        for status in AuditStatus.allCases { section(status.label, active.filter { $0.status == status }) }
        section("Ignored", results.filter { $0.status != .passed && ignored.contains($0.id) })
        return md.joined(separator: "\n")
    }
}

/// What a command printed (stdout and stderr together) and its exit status.
struct CommandOutput {
    var status: Int32
    var text: String
}

/// Runs the audit's commands; tests use recorded output instead.
protocol CommandRunning: Sendable {
    func run(_ path: String, _ args: [String]) async -> CommandOutput?
}

struct SystemRunner: CommandRunning {
    func run(_ path: String, _ args: [String]) async -> CommandOutput? {
        guard let out = try? await Shell.run(path, args, timeout: 20) else { return nil }
        return CommandOutput(
            status: out.status, text: (out.text + out.stderr).trimmingCharacters(in: .whitespacesAndNewlines))
    }
}

/// One check. Most give one result; some give one per item they find (each end-of-life product, say),
/// with ids that start with the check's id and a colon ("eol:python@3.9").
struct AuditCheck: Sendable {
    var id: String
    var title: String
    var runAll: @Sendable (CommandRunning) async -> [AuditResult]

    init(id: String, title: String, run: @escaping @Sendable (CommandRunning) async -> AuditResult) {
        self.id = id
        self.title = title
        self.runAll = { [await run($0)] }
    }

    init(id: String, title: String, results: @escaping @Sendable (CommandRunning) async -> [AuditResult]) {
        self.id = id
        self.title = title
        self.runAll = results
    }

    /// Whether a result came from this check.
    func produced(_ resultID: String) -> Bool { resultID == id || resultID.hasPrefix(id + ":") }
}

/// Runs the checks. Everything is read-only: no command changes a setting or needs a password.
enum Auditor {
    /// The real Mac, or made-up answers while demo data is loaded.
    static var defaultRunner: CommandRunning { FixtureData.isActive ? DemoAuditRunner() : SystemRunner() }

    static var checks: [AuditCheck] { SecuritySettingsChecks.all + SoftwareHealthChecks.all + PostQuantumChecks.all }

    static func run(
        _ checks: [AuditCheck] = Auditor.checks, runner: CommandRunning = Auditor.defaultRunner, now: Date = Date(),
        progress: @escaping (Int, Int, String) -> Void = { _, _, _ in }
    ) async -> AuditReport {
        var results: [AuditResult] = []
        let all = checks
        for (i, check) in all.enumerated() {
            progress(i, all.count, check.title)
            results.append(contentsOf: await check.runAll(runner))
        }
        progress(all.count, all.count, "")
        return AuditReport(ranAt: now, results: results)
    }

    /// Entry point for `DPatch --audit`: runs the audit, saves it, and prints each result.
    static func runHeadless() -> Int32 {
        let done = DispatchSemaphore(value: 0)
        Task.detached {
            let report = await run()
            try? Storage.save(report, to: Storage.auditURL)
            for r in report.results.sorted(by: { $0.status < $1.status }) {
                print("[\(r.status.label)] \(r.title) — \(r.finding)")
            }
            print("Audit complete: \(report.summary).")
            done.signal()
        }
        done.wait()
        return 0
    }

    /// Runs again the check that produced a result (Check Again), returning its id and fresh results.
    static func recheck(_ resultID: String, runner: CommandRunning = Auditor.defaultRunner) async -> (
        checkID: String, results: [AuditResult]
    )? {
        guard let check = checks.first(where: { $0.produced(resultID) }) else { return nil }
        return (check.id, await check.runAll(runner))
    }
}
