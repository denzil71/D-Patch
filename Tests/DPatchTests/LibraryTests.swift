import Foundation
import Testing

@testable import DPatch

@Suite struct LibraryTests {
    private let ssl3 = Fixtures.item(.formula, name: "openssl@3", version: "3.5.9", aliases: ["openssl"])
    private let ssl4 = Fixtures.item(.formula, name: "openssl@4", version: "4.1.0", aliases: ["openssl"])
    private let python = Fixtures.item(.formula, name: "python@3.14", version: "3.14.10", aliases: ["python"])
    private let outlook = InventoryItem(
        kind: .app, name: "Microsoft Outlook", version: "16.115.2", aliases: ["outlook"],
        bundleID: "com.microsoft.Outlook",
        path: "/Applications/Microsoft Outlook.app", isAppStore: true)

    private func finding(
        _ id: String, _ item: InventoryItem, _ severity: Severity, score: Double = 7.5, fix: Fix? = nil,
        exploited: Bool = false, day: Double = 0
    ) -> Finding {
        var cve = Fixtures.cve(id, severity: severity, ranges: [])
        cve.score = score
        cve.published = Date(timeIntervalSince1970: day * 86_400)
        var f = Finding(cve: cve, item: item, fixedIn: fix?.toVersion ?? "4.1.1", fix: fix)
        if exploited { f.sources = [SourceChecker.nvdRecord(id), SourceRecord(source: .kev, url: "https://cisa.gov")] }
        return f
    }

    private var findings: [Finding] {
        [
            finding("CVE-OSSL", ssl3, .high, score: 8.1),
            finding("CVE-OSSL", ssl4, .high, score: 8.1),
            finding(
                "CVE-PY", python, .high, score: 8.2, fix: Fixtures.fix(.brewFormula, "python@3.14", to: "3.14.11"),
                day: 2),
            finding(
                "CVE-OL", outlook, .high, score: 8.8, fix: Fixtures.fix(.appStore, "951937596", to: "16.116"),
                exploited: true, day: 1),
            finding("CVE-CRIT", ssl4, .critical, score: 9.3, day: 3),
        ]
    }

    @Test func listsACVEOnceWhateverItAffects() {
        let entries = CVEEntry.make(findings)
        #expect(entries.map(\.id) == ["CVE-OSSL", "CVE-PY", "CVE-OL", "CVE-CRIT"])
        let ossl = entries[0]
        #expect(ossl.itemNames == "openssl@3, openssl@4")
        #expect(!ossl.isFixable && ossl.fixes.isEmpty)
    }

    @Test func sortsBySeverityPackageOrDate() {
        let entries = CVEEntry.make(findings)
        #expect(CVEEntry.sorted(entries, by: .severity).map(\.id) == ["CVE-CRIT", "CVE-OL", "CVE-PY", "CVE-OSSL"])
        #expect(CVEEntry.sorted(entries, by: .package).map(\.id) == ["CVE-OL", "CVE-OSSL", "CVE-CRIT", "CVE-PY"])
        #expect(CVEEntry.sorted(entries, by: .published).map(\.id) == ["CVE-CRIT", "CVE-PY", "CVE-OL", "CVE-OSSL"])
    }

    @Test func sidebarViews() {
        let entries = CVEEntry.make(findings)
        func ids(_ v: SidebarItem) -> [String] { entries.filter(v.includes).map(\.id) }
        #expect(ids(.attention) == ["CVE-OL", "CVE-CRIT"])  // exploited, or critical
        #expect(ids(.fixable) == ["CVE-PY", "CVE-OL"])
        #expect(ids(.exploited) == ["CVE-OL"])
        #expect(ids(.item(ssl4.key)) == ["CVE-OSSL", "CVE-CRIT"])
        #expect(ids(.all).count == 4)
    }

    @Test func packagesForTheSidebar() {
        let packages = PackageSummary.make(findings)
        #expect(packages.map(\.item.name) == ["Microsoft Outlook", "openssl@3", "openssl@4", "python@3.14"])
        let ssl4Summary = packages.first { $0.item.name == "openssl@4" }!
        #expect(ssl4Summary.count == 2 && ssl4Summary.highest == .critical && !ssl4Summary.hasFix)
        #expect(packages.first { $0.item.name == "python@3.14" }!.hasFix)
        #expect(packages.filter(\.isHomebrew).count == 3)
    }

    @Test func oneUpdateCoversEveryCVEItFixes() {
        let a = Fixtures.fix(.brewFormula, "curl", to: "8.6.0")
        var b = a
        b.toVersion = "8.6.1"
        #expect(a.key == b.key)
        #expect(a.key != Fixtures.fix(.brewCask, "curl", to: "8.6.0").key)
    }

    @Test func oneAvailableUpdatePerFixMostSevereFirst() {
        let curl = Fixtures.item(.formula, name: "curl", version: "8.4.0", aliases: ["curl"])
        let fix = Fixtures.fix(.brewFormula, "curl", to: "8.6.0")
        let updates = AvailableUpdate.make(
            findings + [
                finding("CVE-C1", curl, .medium, score: 5, fix: fix),
                finding("CVE-C2", curl, .critical, score: 9.8, fix: fix),
            ])
        #expect(updates.map(\.item.name) == ["curl", "Microsoft Outlook", "python@3.14"])
        #expect(updates[0].cveIDs == ["CVE-C1", "CVE-C2"])
        #expect(updates[0].top.id == "CVE-C2")
        #expect(updates[1].fixesExploited)
    }

    @Test func overviewHeadlines() {
        let entries = CVEEntry.make(findings)
        let s = OverviewSummary(entries: entries, updates: 2)
        #expect(s.headline == "1 critical vulnerability on this Mac")
        #expect(
            s.detail
                == "4 CVEs affect software you have installed. 2 can be fixed by 2 updates now, including one being exploited in the wild."
        )
        #expect(s.tone == .critical)

        let none = OverviewSummary(entries: [], updates: 0)
        #expect(none.headline == "No known vulnerabilities" && none.tone == .clear)

        let py = CVEEntry.make([
            finding("CVE-PY", python, .high, fix: Fixtures.fix(.brewFormula, "python@3.14", to: "3.14.11"))
        ])
        #expect(OverviewSummary(entries: py, updates: 1).headline == "1 update available")

        let ossl = CVEEntry.make([finding("CVE-OSSL", ssl3, .high), finding("CVE-OSSL", ssl4, .high)])
        let waiting = OverviewSummary(entries: ossl, updates: 0)
        #expect(waiting.headline == "Nothing to update yet" && waiting.tone == .warning)
        #expect(
            waiting.detail
                == "1 CVE affects software you have installed. None can be fixed by an update yet; D-Patch checks again on every scan."
        )
    }
}
