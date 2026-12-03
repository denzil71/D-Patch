import Testing

@testable import DPatch

@Suite struct FindingGroupTests {
    private let curl = Fixtures.item(.formula, name: "curl", version: "8.4.0", aliases: ["curl"])
    private let ffmpeg = Fixtures.item(.formula, name: "ffmpeg", version: "9.0.2", aliases: ["ffmpeg"])
    private let whatsApp = Fixtures.item(.app, name: "\u{200E}WhatsApp", version: "26.47", aliases: ["whatsapp"])

    private func finding(_ id: String, _ item: InventoryItem, _ severity: Severity, fixed: Bool = true) -> Finding {
        var f = Fixtures.finding(id, item: item, fix: Fixtures.fix(.brewFormula, item.name, to: "99"))
        f.cve.severity = severity
        if !fixed { f.fix = nil }
        return f
    }

    private var findings: [Finding] {
        [
            finding("A", ffmpeg, .low),
            finding("B", curl, .critical, fixed: false),
            finding("C", whatsApp, .high),
            finding("D", curl, .high),
            finding("E", ffmpeg, .critical),
            finding("F", curl, .unscored),
        ]
    }

    @Test func bySeverityThenNoFixYetBySeverity() {
        let groups = FindingGroup.make(findings + [finding("G", ffmpeg, .low, fixed: false)], by: .severity)
        #expect(groups.map(\.title) == ["Critical", "High", "Low", "Unscored", "Critical", "Low"])
        #expect(groups.map(\.detail) == [nil, nil, nil, nil, "No fix yet", "No fix yet"])
        #expect(groups.map { $0.findings.map(\.cve.id) } == [["E"], ["C", "D"], ["A"], ["F"], ["B"], ["G"]])
        #expect(groups.map(\.severity) == [.critical, .high, .low, .unscored, .critical, .low])
        #expect(Set(groups.map(\.id)).count == groups.count)
    }

    @Test func aMacWithOnlyUnfixedCVEsStillGetsALevelPerSeparator() {
        let unfixed = [finding("H", curl, .high, fixed: false), finding("M", curl, .medium, fixed: false)]
        #expect(FindingGroup.make(unfixed, by: .severity).map(\.title) == ["High", "Medium"])
    }

    @Test func byPackageAToZWithFixableFirst() {
        let groups = FindingGroup.make(findings, by: .package)
        // The invisible mark before WhatsApp doesn't sort it first.
        #expect(groups.map(\.title) == ["curl", "ffmpeg", "\u{200E}WhatsApp"])
        #expect(groups.map(\.detail) == ["8.4.0", "9.0.2", "26.47"])
        // curl: the fixable high, then the fixable unscored, then the critical with no fix.
        #expect(groups[0].findings.map(\.cve.id) == ["D", "F", "B"])
        #expect(groups[1].findings.map(\.cve.id) == ["E", "A"])
    }

    @Test func leavesOutEmptyGroups() {
        #expect(FindingGroup.make([], by: .severity).isEmpty)
        #expect(FindingGroup.make([finding("X", curl, .medium)], by: .severity).map(\.title) == ["Medium"])
    }
}
