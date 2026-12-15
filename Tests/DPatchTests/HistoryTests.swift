import Foundation
import Testing

@testable import DPatch

@Suite struct HistoryTests {
    private let day: TimeInterval = 86_400
    private let start = Date(timeIntervalSince1970: 1_796_000_000)  // a fixed day, so day boundaries don't vary

    private func item(_ name: String, _ version: String) -> InventoryItem {
        Fixtures.item(.formula, name: name, version: version, aliases: [name])
    }

    private func finding(_ cve: String, _ item: InventoryItem, severity: Severity = .high) -> Finding {
        Finding(cve: Fixtures.cve(cve, severity: severity, ranges: []), item: item, fixedIn: "", fix: nil)
    }

    private func scan(_ findings: [Finding], installed: [InventoryItem]?) -> ScanResult {
        ScanResult(
            scannedAt: Date(), lookbackDays: 90, severities: nil, cvesChecked: 0, itemsChecked: 0, findings: findings,
            warnings: [], installed: installed.map(Scanner.versions))
    }

    @Test func tellsUpdatedFromRemovedFromNoLongerListed() {
        let curl = item("curl", "8.4.0")
        let vlc = item("vlc", "3.0.20")
        let jq = item("jq", "1.7")
        var history = ScanHistory()
        history.add(
            scan([finding("CVE-A", curl), finding("CVE-B", vlc), finding("CVE-C", jq)], installed: [curl, vlc, jq]),
            at: start)
        #expect(history.open.count == 3)

        // curl was updated, vlc removed, jq unchanged but CVE-C dropped out of the scan.
        history.add(scan([], installed: [item("curl", "8.6.0"), jq]), at: start + 3 * day)
        let byCVE = Dictionary(uniqueKeysWithValues: history.records.map { ($0.cve, $0) })
        #expect(byCVE["CVE-A"]?.resolution == .updated)
        #expect(byCVE["CVE-B"]?.resolution == .removed)
        #expect(byCVE["CVE-C"]?.resolution == .noLongerListed)
        #expect(byCVE["CVE-A"]?.daysOpen() == 3)
        #expect(Set(history.fixed.map(\.cve)) == ["CVE-A", "CVE-B"])
        #expect(history.open.isEmpty)
    }

    @Test func aCVEThatComesBackGetsANewRecord() {
        let curl = item("curl", "8.4.0")
        var history = ScanHistory()
        history.add(scan([finding("CVE-A", curl)], installed: [curl]), at: start)
        history.add(scan([], installed: [item("curl", "8.6.0")]), at: start + day)
        history.add(scan([finding("CVE-A", curl)], installed: [curl]), at: start + 2 * day)
        #expect(history.records.count == 2)
        #expect(history.open.count == 1)
        #expect(history.firstSeen(cve: "CVE-A", item: curl.key) == start + 2 * day)
    }

    @Test func keepsOnePointPerDay() {
        let curl = item("curl", "8.4.0")
        var history = ScanHistory()
        history.add(scan([finding("CVE-A", curl, severity: .critical)], installed: [curl]), at: start)
        history.add(scan([], installed: [curl]), at: start + 3600)
        history.add(scan([finding("CVE-B", curl)], installed: [curl]), at: start + day)
        #expect(history.points.map(\.open) == [0, 1])
        #expect(history.points.first?.critical == 0)
    }

    @Test func scansWithoutVersionsArentCountedAsFixed() {
        let curl = item("curl", "8.4.0")
        var history = ScanHistory()
        history.add(scan([finding("CVE-A", curl)], installed: nil), at: start)
        history.add(scan([], installed: nil), at: start + day)
        #expect(history.records.first?.resolution == .noLongerListed)
        #expect(history.fixed.isEmpty)
    }

    @Test func mediansAndCSV() {
        func record(_ cve: String, open days: Double, name: String = "curl") -> ScanHistory.Record {
            ScanHistory.Record(
                cve: cve, item: "formula:\(name)", itemName: name, severity: .high, score: 8, version: "1.0",
                firstSeen: start, closed: start + days * day, resolution: .updated)
        }
        #expect(ScanHistory.medianDays([record("A", open: 1), record("B", open: 3), record("C", open: 10)]) == 3)
        #expect(ScanHistory.medianDays([record("A", open: 2), record("B", open: 4)]) == 3)
        #expect(ScanHistory.medianDays([]) == nil)

        let history = ScanHistory(records: [record("CVE-A", open: 2, name: "Acme, Inc. \"Tool\"")])
        let lines = history.csv().split(separator: "\n")
        #expect(lines.first == "cve,item,version,severity,score,first_seen,closed,resolution,days_open")
        #expect(lines.last?.contains("\"Acme, Inc. \"\"Tool\"\"\"") == true)
        #expect(lines.last?.hasSuffix(",updated,2") == true)
    }

    /// A macOS update shows many CVEs in the morning, and installing it clears them the same day: only
    /// one point a day is stored, but the chart still shows the rise and the fall.
    @Test func theTimelineKeepsASpikeFixedTheSameDay() {
        let macOS = item("macOS", "27.2")
        let jq = item("jq", "1.7")
        var history = ScanHistory()
        history.add(scan([finding("CVE-OLD", jq)], installed: [macOS, jq]), at: start)
        let morning = start + day
        history.add(
            scan(
                [finding("CVE-OLD", jq), finding("CVE-M1", macOS, severity: .critical), finding("CVE-M2", macOS)],
                installed: [macOS, jq]), at: morning)
        history.add(scan([finding("CVE-OLD", jq)], installed: [item("macOS", "27.3"), jq]), at: morning + 3600)

        #expect(history.points.map(\.open) == [1, 1])  // the morning point was replaced
        #expect(history.timeline.map(\.open) == [1, 3, 1])
        #expect(history.timeline.map(\.critical) == [0, 1, 0])
        #expect(history.timeline.map(\.date) == [start, morning, morning + 3600])
    }
}
