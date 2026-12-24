import Foundation
import Testing

@testable import DPatch

@Suite struct BundledComponentsTests {
    static let releasesJSON = """
        [{"version": "46.0.0-beta.5", "date": "2026-12-20", "chrome": "158.0.8150.0"},
         {"version": "45.8.2", "date": "2026-12-18", "chrome": "156.0.8078.159"},
         {"version": "45.5.0", "date": "2026-11-25", "chrome": "156.0.8078.109"},
         {"version": "44.13.3", "date": "2026-12-18", "chrome": "152.0.7977.169"},
         {"version": "44.10.0", "date": "2026-11-01", "chrome": "152.0.7977.120"},
         {"version": "43.10.1", "date": "2026-12-18", "chrome": "150.0.7871.250"},
         {"version": "39.8.4", "date": "2026-08-20", "chrome": "140.0.7339.249"},
         {"version": "39.8.1", "date": "2026-07-30", "chrome": "140.0.7339.214"},
         {"nightly": true}]
        """

    static let releases = (try? ElectronReleases(data: Data(releasesJSON.utf8)))!

    static let slack = InventoryItem(
        kind: .app, name: "Slack", version: "4.47.1", aliases: ["slack"], vendorHint: "tinyspeck",
        bundleID: "com.tinyspeck.slackmacgap", path: "/Applications/Slack.app")

    static func day(_ s: String) -> Date { ElectronReleases.day(s)! }

    static func chromium(electron: String) -> InventoryItem {
        let e = BundledComponents.item(.electron, version: electron, in: slack)
        return BundledComponents.chromium(in: [e], releases: releases)[0]
    }

    static func chromeCVE(published: String, summary: String = "Use after free in Google Chrome prior to 157.0")
        -> CVERecord
    {
        var c = Fixtures.cve(
            "CVE-2026-1", ranges: [Fixtures.range(vendor: "google", product: "chrome", end: "157.0.0.0")])
        c.published = day(published)
        c.summary = summary
        return c
    }

    @Test func leadingVersion() {
        #expect(BundledComponents.leadingVersion("2.6.1-3-gec74e416") == "2.6.1")
        #expect(BundledComponents.leadingVersion("1.16.0 git-24253-g6de05adcba") == "1.16.0")
        #expect(BundledComponents.leadingVersion("45.8.2") == "45.8.2")
        #expect(BundledComponents.leadingVersion("beta") == nil)
    }

    @Test func cefChromiumVersion() {
        #expect(
            BundledComponents.cefChromium(["CFBundleShortVersionString": "128.4.12+g1d7a1f9+chromium-128.0.6613.138"])
                == "128.0.6613.138")
        #expect(BundledComponents.cefChromium(["CFBundleVersion": "128.0.6613.138"]) == "128.0.6613.138")
        // A CEF version alone doesn't say which Chromium it has.
        #expect(BundledComponents.cefChromium(["CFBundleShortVersionString": "128.4.12"]) == nil)
    }

    @Test func releaseListKeepsStableReleases() {
        let r = Self.releases
        #expect(r.release("46.0.0-beta.5") == nil)
        #expect(r.supportedMajors == [45, 44, 43])
        #expect(r.release("44.10.0")?.chrome == "152.0.7977.120")
    }

    @Test func linesAndTheirStatus() throws {
        let r = Self.releases
        #expect(r.line(for: "45.5.0")?.status == .supported)
        #expect(r.line(for: "44.10.0")?.status == .supported)
        #expect(r.line(for: "43.10.1")?.status == .supported)
        #expect(r.line(for: "39.8.1")?.status == .unsupported)
        let line = try #require(r.line(for: "44.10.0"))
        #expect(line.newest == "44.13.3")
        #expect(line.released == Self.day("2026-11-01"))
        #expect(!line.isNewestOnLine)
        #expect(r.line(for: "44.13.3")?.isNewestOnLine == true)
    }

    @Test func chromiumComesFromTheReleaseList() throws {
        let c = Self.chromium(electron: "44.10.0")
        #expect(c.kind == .component)
        #expect(c.name == "Chromium in Slack")
        #expect(c.version == "152.0.7977.120")
        #expect(c.key == "component:com.tinyspeck.slackmacgap#chromium")
        #expect(c.component?.via == "Electron 44.10.0")
        #expect(c.component?.hostKey == Self.slack.key)
        // A custom Electron build the list doesn't have: its Chromium can't be known.
        let custom = BundledComponents.item(.electron, version: "44.10.7", in: Self.slack)
        #expect(BundledComponents.chromium(in: [custom], releases: Self.releases).isEmpty)
    }

    @Test func goesByTheInstalledReleasesDate() {
        // Electron 44.10.0 came out on 1 November; fixes for CVEs published before then are in it,
        // whatever its Chromium version says.
        let c = Self.chromium(electron: "44.10.0")
        #expect(!BundledComponents.applies(Self.chromeCVE(published: "2026-10-20"), to: c))
        #expect(BundledComponents.applies(Self.chromeCVE(published: "2026-11-15"), to: c))
        // The same on the newest line, and on one Electron no longer supports.
        #expect(
            !BundledComponents.applies(Self.chromeCVE(published: "2026-11-20"), to: Self.chromium(electron: "45.5.0")))
        #expect(
            BundledComponents.applies(Self.chromeCVE(published: "2026-12-01"), to: Self.chromium(electron: "45.5.0")))
        #expect(
            BundledComponents.applies(Self.chromeCVE(published: "2026-08-01"), to: Self.chromium(electron: "39.8.1")))
    }

    @Test func browserOnlyPartsAreSkipped() {
        let omnibox = Self.chromeCVE(
            published: "2026-12-20", summary: "Use after free in Omnibox in Google Chrome prior to 157.0 allowed…")
        let v8 = Self.chromeCVE(
            published: "2026-12-20", summary: "Type Confusion in V8 in Google Chrome prior to 157.0 allowed…")
        let c = Self.chromium(electron: "45.5.0")
        #expect(!BundledComponents.applies(omnibox, to: c))
        #expect(BundledComponents.applies(v8, to: c))
    }

    @Test func otherPlatformsAreSkipped() {
        let android = Self.chromeCVE(
            published: "2026-12-01", summary: "Use after free in Google Chrome on Android prior to 157.0")
        #expect(!BundledComponents.applies(android, to: Self.chromium(electron: "39.8.1")))
    }

    @Test func matcherFindsGoogleChromeOnly() {
        let chromium = Self.chromium(electron: "39.8.1")
        let google = Fixtures.cve(
            "CVE-2026-1", ranges: [Fixtures.range(vendor: "google", product: "chrome", end: "157.0.0.0")])
        let other = Fixtures.cve(
            "CVE-2026-2", ranges: [Fixtures.range(vendor: "someone", product: "chrome", end: "999")])
        let hits = Matcher(cves: [google, other]).hits(for: chromium).map(\.cve.id)
        #expect(hits == ["CVE-2026-1"])
    }

    @Test func sparkleMatchesItsOwnRanges() {
        let sparkle = BundledComponents.item(.sparkle, version: "2.6.1", in: Self.slack)
        let cve = Fixtures.cve(
            "CVE-2025-0509", ranges: [Fixtures.range(vendor: "sparkle-project", product: "sparkle", end: "2.6.4")])
        #expect(Matcher(cves: [cve]).hits(for: sparkle).count == 1)
        let fixed = BundledComponents.item(.sparkle, version: "2.9.2", in: Self.slack)
        #expect(Matcher(cves: [cve]).hits(for: fixed).isEmpty)
    }

    @Test func findsComponentsInAnAppBundle() throws {
        let app = FileManager.default.temporaryDirectory.appendingPathComponent("BundledTest-\(UUID()).app")
        defer { try? FileManager.default.removeItem(at: app) }
        func write(_ relative: String, _ plist: [String: String]) throws {
            let url = app.appendingPathComponent(relative)
            try FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            #expect((plist as NSDictionary).write(to: url, atomically: true))
        }
        try write(BundledComponents.electronPlist, ["CFBundleVersion": "44.10.0"])
        try write(BundledComponents.sparklePlist, ["CFBundleShortVersionString": "2.6.1-3-gec74e416"])
        var host = Self.slack
        host.path = app.path
        let found = BundledComponents.find(in: host)
        #expect(found.map(\.name) == ["Electron in Slack", "Sparkle in Slack"])
        #expect(found.map(\.version) == ["44.10.0", "2.6.1"])
    }

    @Test func chromiumCVEsAreGroupedPerApp() {
        let chromium = Self.chromium(electron: "39.8.1")
        let chrome = InventoryItem(
            kind: .app, name: "Google Chrome", version: "150.0", aliases: ["chrome"], vendorHint: "google")
        let fix = Fixtures.fix(.brewCask, "slack", to: "4.48.0")
        let onlyInside = Fixtures.finding("CVE-2026-1", item: chromium, fix: fix)
        let alsoChrome = [
            Fixtures.finding("CVE-2026-2", item: chromium, fix: fix),
            Fixtures.finding("CVE-2026-2", item: chrome, fix: Fixtures.fix(.brewCask, "google-chrome", to: "157.0")),
        ]
        let (rows, groups) = ComponentGroup.split(CVEEntry.make([onlyInside] + alsoChrome))
        #expect(rows.map(\.id) == ["CVE-2026-2"])
        #expect(groups.count == 1)
        #expect(groups[0].entries.map(\.id) == ["CVE-2026-1"])
        #expect(groups[0].fixes.map(\.target) == ["slack"])
        #expect(groups[0].id == "group:" + chromium.key)
    }

    @Test func updateIsNamedForTheHostApp() {
        let chromium = Self.chromium(electron: "39.8.1")
        #expect(chromium.updateName == "Slack")
        #expect(chromium.updateFromVersion == "4.47.1")
        #expect(Self.slack.updateName == "Slack")
    }

    @Test func auditRecommendsUpdatingAppsOnOldElectron() async throws {
        let results = await SoftwareHealthChecks.electron.runAll(DemoAuditRunner())
        let r = try #require(results.first)
        #expect(r.status == .recommended)
        #expect(r.finding.contains("Slack uses Electron 39.8.1"))
        #expect(r.finding.contains("(45, 44, 43)"))
    }

    @Test func groupsSayWhyTheCountIsHigh() throws {
        let note = try #require(Self.chromium(electron: "44.10.0").component?.countNote)
        #expect(note.contains("published since Electron 44.10.0 came out on"))
        #expect(BundledComponents.item(.sparkle, version: "2.6.1", in: Self.slack).component?.countNote == nil)
    }
}
