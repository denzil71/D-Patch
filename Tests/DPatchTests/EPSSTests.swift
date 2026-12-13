import Foundation
import Testing

@testable import DPatch

@Suite struct EPSSTests {
    private let csv = """
        #model_version:v2026.06.15,score_date:2026-12-12T12:00:23Z
        cve,epss,percentile
        CVE-2026-0001,0.91200,0.99800
        CVE-2026-0002,0.00400,0.41200
        CVE-2026-0003,0.10000,0.95000
        CVE-2026-0004,not-a-number,0.5
        """

    @Test func readsOnlyTheCVEsAskedForWithTheScoringDate() {
        let scores = EPSS.parse(csv, ids: ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004", "CVE-2026-9999"])
        #expect(Set(scores.keys) == ["CVE-2026-0001", "CVE-2026-0002"])
        #expect(scores["CVE-2026-0001"] == ExploitLikelihood(probability: 0.912, percentile: 0.998, date: "2026-12-12"))
    }

    @Test func tenPercentOrMoreIsLikely() {
        let scores = EPSS.parse(csv, ids: ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"])
        #expect(scores["CVE-2026-0001"]?.isLikely == true)
        #expect(scores["CVE-2026-0003"]?.isLikely == true)
        #expect(scores["CVE-2026-0002"]?.isLikely == false)
    }

    @Test func describesTheScore() {
        let high = ExploitLikelihood(probability: 0.912, percentile: 0.998, date: "2026-12-12")
        #expect(high.percent == "91%")
        #expect(high.rank == "higher than 99% of CVEs")
        #expect(ExploitLikelihood(probability: 0.004, percentile: 0.41, date: "").percent == "<1%")
        #expect(CVEDetail.epssDate("2026-12-12").contains("2026"))
        #expect(CVEDetail.epssDate("nonsense") == "")
    }

    @Test func decompressesGzip() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let plain = dir.appendingPathComponent("e.csv")
        try csv.write(to: plain, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        p.arguments = ["-k", plain.path]
        try p.run()
        p.waitUntilExit()
        let gz = try Data(contentsOf: dir.appendingPathComponent("e.csv.gz"))
        #expect(EPSS.gunzip(gz) == csv)
        #expect(EPSS.gunzip(Data("not gzip".utf8)) == nil)
    }

    private func entry(_ id: String, _ severity: Severity, epss: Double?, kev: Bool = false) -> CVEEntry {
        let item = Fixtures.item(.formula, name: "tool", version: "1.0", aliases: ["tool"])
        var f = Finding(cve: Fixtures.cve(id, severity: severity, ranges: []), item: item, fixedIn: "1.1", fix: nil)
        f.epss = epss.map { ExploitLikelihood(probability: $0, percentile: 0.5, date: "2026-12-12") }
        if kev { f.sources = [SourceChecker.nvdRecord(id), SourceRecord(source: .kev, url: "https://cisa.gov")] }
        return CVEEntry(findings: [f])
    }

    @Test func aLikelyCVENeedsAttention() {
        #expect(entry("CVE-1", .high, epss: 0.26).needsAttention)
        #expect(!entry("CVE-2", .high, epss: 0.05).needsAttention)
        #expect(!entry("CVE-3", .medium, epss: nil).needsAttention)
    }

    @Test func sortsByLikelihoodWithKnownExploitedFirst() {
        let entries = [
            entry("CVE-LOW", .critical, epss: 0.01), entry("CVE-NONE", .critical, epss: nil),
            entry("CVE-KEV", .medium, epss: 0.2, kev: true), entry("CVE-HIGH", .high, epss: 0.6),
        ]
        #expect(CVEEntry.sorted(entries, by: .likelihood).map(\.id) == ["CVE-KEV", "CVE-HIGH", "CVE-LOW", "CVE-NONE"])
    }
}
