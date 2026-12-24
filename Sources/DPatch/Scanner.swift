import Foundation

enum Scanner {
    static let completedNotification = Notification.Name("com.damonmatthews.dpatch.scanCompleted")

    /// Full scan: inventory, CVE download, matching, fix lookup. Saves and returns the result.
    /// With `--fixtures` or `$DPATCH_FIXTURES`, uses that demo data instead.
    static func run(progress: @escaping (String) -> Void) async throws -> ScanResult {
        let result: ScanResult
        if let directory = FixtureData.directory {
            result = try await FixtureData.makeResult(from: directory, progress: progress)
            // A made-up month of history the first time, so History has something to show. Only for a
            // demo scan, whose results are kept apart from the real ones (Storage.baseURL).
            if !FileManager.default.fileExists(atPath: ScanHistory.url.path) {
                try? Storage.save(ScanHistory.demo(for: result), to: ScanHistory.url)
            }
        } else {
            result = try await liveScan(progress: progress)
        }
        try Storage.save(result, to: Storage.resultsURL)
        ScanHistory.record(result)
        DistributedNotificationCenter.default().postNotificationName(
            completedNotification, object: nil,
            userInfo: nil, deliverImmediately: true)
        return result
    }

    private static func liveScan(progress: @escaping (String) -> Void) async throws -> ScanResult {
        var warnings: [String] = []
        progress("Taking inventory of installed software…")
        var items = await Inventory.collect(warnings: &warnings)
        if items.contains(where: { $0.component?.kind == .electron }) {
            progress("Checking the Chromium inside Electron apps…")
            let (releases, warning) = await ElectronReleases.load()
            if let releases { items += BundledComponents.chromium(in: items, releases: releases) }
            if let warning { warnings.append(warning) }
        }

        let lookback = min(max(Prefs.lookbackDays, 7), 365)
        let severities = Prefs.severities
        let cves = try await NVDClient(apiKey: Prefs.nvdAPIKey, severities: severities, progress: progress)
            .update(lookbackDays: lookback)

        progress("Matching \(cves.count) CVEs against \(items.count) installed items…")
        let matcher = Matcher(cves: cves)
        let resolver = FixResolver()
        var findings: [Finding] = []
        for item in items {
            let hits = matcher.hits(for: item).filter { BundledComponents.applies($0.cve, to: item) }
            guard !hits.isEmpty, let installed = Version(item.version) else { continue }
            progress("Looking for fixes for \(item.name)…")
            // A component is fixed by updating the app it's inside: any newer version of the app.
            let host = item.component.flatMap { c in items.first { $0.key == c.hostKey } }
            let hostFix = host == nil ? nil : await resolver.fix(for: host!, ranges: [])
            for hit in hits {
                let fix =
                    item.component == nil
                    ? await resolver.fix(for: item, ranges: hit.ranges, references: hit.cve.references) : hostFix
                if let f = finding(hit, item: item, installed: installed, fix: fix) { findings.append(f) }
            }
        }
        findings.sort(by: Finding.listOrder)

        let checker = SourceChecker(enabled: Prefs.cveSources, progress: progress)
        let sources = await checker.records(for: Array(Set(findings.map(\.cve.id))).sorted())
        for i in findings.indices { findings[i].sources = sources[findings[i].cve.id] }

        var epssWarning: String?
        if Prefs.epssEnabled {
            progress("Checking how likely each CVE is to be exploited (EPSS)…")
            let (scores, warning) = await EPSS.scores(for: Set(findings.map(\.cve.id)))
            for i in findings.indices { findings[i].epss = scores[findings[i].cve.id] }
            epssWarning = warning
        }

        // Listed at the top whether or not they fix a CVE (softwareupdate's list is loaded once per scan).
        progress("Checking for macOS updates…")
        let macOSUpdates = await resolver.macOSUpdates(installed: items.first { $0.kind == .macos }?.version)

        return ScanResult(
            scannedAt: Date(), lookbackDays: lookback, severities: severities, cvesChecked: cves.count,
            itemsChecked: items.count, findings: findings,
            warnings: warnings + resolver.warnings + checker.warnings + [epssWarning].compactMap { $0 },
            macOSUpdates: macOSUpdates, installed: Scanner.versions(items))
    }

    /// A CVE that affects the installed version, listed whether or not an update fixes it yet.
    static func finding(_ hit: Matcher.Hit, item: InventoryItem, installed: Version, fix: Fix?) -> Finding? {
        guard
            let range = hit.ranges.filter({ $0.contains(installed) }).min(by: { Version.isLess($0.end, $1.end) })
        else { return nil }
        return Finding(
            cve: hit.cve, item: item, fixedIn: ProductRange.fixedInDescription(range, among: hit.ranges), fix: fix)
    }

    /// One line for the log and the notification: "3 fixable CVEs (1 critical); 5 more affect this Mac but have no fix yet."
    static func summary(_ r: ScanResult, includeUnfixed: Bool = true) -> String {
        let fixable = Set(r.findings.filter { $0.fix != nil }.map(\.cve.id))
        let crit = Set(r.findings.filter { $0.fix != nil && $0.cve.severity == .critical }.map(\.cve.id)).count
        let unfixed = Set(r.findings.map(\.cve.id)).subtracting(fixable).count
        var s = "\(fixable.count) fixable CVE\(fixable.count == 1 ? "" : "s") (\(crit) critical)"
        if includeUnfixed, unfixed > 0 { s += "; \(unfixed) more affect this Mac but have no fix yet" }
        return s
    }

    /// Entry point for `DPatch --scan` (used by the scheduled LaunchAgent).
    static func runHeadless() -> Int32 {
        var status: Int32 = 0
        let done = DispatchSemaphore(value: 0)
        Task.detached {
            do {
                let previous = Storage.load(ScanResult.self, from: Storage.resultsURL)
                let r = try await run { print($0) }
                print(
                    "Scan complete: \(summary(r)), across \(r.itemsChecked) items, \(r.cvesChecked) CVEs checked.")
                for warning in r.warnings { print("warning: \(warning)") }
                if CommandLine.arguments.contains("--notify") {
                    let changes = ScanChanges(previous: previous, current: r, includeUnfixed: Prefs.showUnfixed)
                    for message in changes.messages(
                        newFindings: Prefs.notifyAfterAutoscan, fixesAvailable: Prefs.notifyFixAvailable)
                    {
                        notify(message)
                    }
                }
            } catch {
                print("Scan failed: \(error.localizedDescription)")
                status = 1
            }
            done.signal()
        }
        done.wait()
        return status
    }

    /// Item key → version, for history.
    static func versions(_ items: [InventoryItem]) -> [String: String] {
        Dictionary(items.map { ($0.key, $0.version) }) { a, _ in a }
    }

    static func notify(_ message: String) {
        let script = "display notification \"\(message)\" with title \"D-Patch\""
        _ = try? Process.run(URL(fileURLWithPath: "/usr/bin/osascript"), arguments: ["-e", script]).waitUntilExit()
    }
}

/// What a scan found that the one before it didn't: CVEs new to this Mac, and CVEs that had no fix
/// and now have one. The scheduled scan notifies about these, not about everything it finds.
struct ScanChanges {
    /// CVEs this scan lists that the previous one didn't (every CVE, on a first scan).
    var newCVEs: Set<String>
    /// Of those, the ones an update fixes.
    var newFixable: Set<String>
    /// CVEs the previous scan listed with no fix that now have one.
    var newlyFixable: Set<String>

    /// `includeUnfixed`: Show CVEs with no fix yet; when off, new CVEs without a fix aren't counted.
    init(previous: ScanResult?, current: ScanResult, includeUnfixed: Bool = true) {
        func fixable(_ r: ScanResult) -> Set<String> { Set(r.findings.filter { $0.fix != nil }.map(\.cve.id)) }
        let before = Set(previous?.findings.map(\.cve.id) ?? [])
        let nowFixable = fixable(current)
        var new = Set(current.findings.map(\.cve.id)).subtracting(before)
        if !includeUnfixed { new.formIntersection(nowFixable) }
        newCVEs = new
        newFixable = new.intersection(nowFixable)
        newlyFixable = previous.map { before.subtracting(fixable($0)).intersection(nowFixable) } ?? []
    }

    /// The notifications to post, given the two settings.
    func messages(newFindings: Bool, fixesAvailable: Bool) -> [String] {
        var out: [String] = []
        if newFindings, !newCVEs.isEmpty {
            let n = newCVEs.count
            var s = n == 1 ? "1 new CVE affects this Mac" : "\(n) new CVEs affect this Mac"
            if !newFixable.isEmpty {
                s +=
                    newFixable.count == n
                    ? (n == 1 ? ", and it's fixable" : ", all fixable") : ", \(newFixable.count) fixable"
            }
            out.append(s + ". Open D-Patch to review.")
        }
        if fixesAvailable, !newlyFixable.isEmpty {
            let n = newlyFixable.count
            out.append(
                n == 1
                    ? "A fix is now available for \(newlyFixable.first!). Open D-Patch to update."
                    : "Fixes are now available for \(n) CVEs that had none. Open D-Patch to update.")
        }
        return out
    }
}
