import Foundation
import Testing

@testable import DPatch

@Suite struct ScanChangesTests {
    private let curl = Fixtures.item(.formula, name: "curl", version: "8.4.0", aliases: ["curl"])

    private func finding(_ id: String, fixed: Bool) -> Finding {
        var f = Fixtures.finding(id, item: curl, fix: Fixtures.fix(.brewFormula, "curl", to: "8.6.0"))
        if !fixed { f.fix = nil }
        return f
    }

    private func result(_ findings: [Finding]) -> ScanResult {
        ScanResult(
            scannedAt: Date(), lookbackDays: 90, cvesChecked: 1, itemsChecked: 1, findings: findings, warnings: [])
    }

    @Test func nothingNewMeansNoNotification() {
        let r = result([finding("CVE-1", fixed: false)])
        #expect(ScanChanges(previous: r, current: r).messages(newFindings: true, fixesAvailable: true).isEmpty)
    }

    @Test func newCVEsAndFixesThatAppeared() {
        let before = result([finding("CVE-1", fixed: false), finding("CVE-2", fixed: false)])
        let after = result([
            finding("CVE-1", fixed: true), finding("CVE-2", fixed: false), finding("CVE-3", fixed: true),
            finding("CVE-4", fixed: false),
        ])
        let c = ScanChanges(previous: before, current: after)
        #expect(c.newCVEs == ["CVE-3", "CVE-4"] && c.newFixable == ["CVE-3"] && c.newlyFixable == ["CVE-1"])
        #expect(
            c.messages(newFindings: true, fixesAvailable: true) == [
                "2 new CVEs affect this Mac, 1 fixable. Open D-Patch to review.",
                "A fix is now available for CVE-1. Open D-Patch to update.",
            ])
        #expect(c.messages(newFindings: false, fixesAvailable: true).count == 1)
        #expect(c.messages(newFindings: true, fixesAvailable: false).count == 1)
    }

    @Test func hidingCVEsWithNoFixLeavesThemOutOfNewOnes() {
        let after = result([finding("CVE-3", fixed: true), finding("CVE-4", fixed: false)])
        let c = ScanChanges(previous: result([]), current: after, includeUnfixed: false)
        #expect(
            c.messages(newFindings: true, fixesAvailable: true) == [
                "1 new CVE affects this Mac, and it's fixable. Open D-Patch to review."
            ])
    }

    @Test func aFirstScanCountsEverythingAsNew() {
        let c = ScanChanges(previous: nil, current: result([finding("CVE-1", fixed: false)]))
        #expect(c.newCVEs == ["CVE-1"] && c.newlyFixable.isEmpty)
    }
}
