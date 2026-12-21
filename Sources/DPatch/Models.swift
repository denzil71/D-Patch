import Foundation

/// CVSS v3 severity, lowest first. `unscored` is a CVE no one (NVD, CISA or the vendor) has scored yet.
enum Severity: String, Codable, Comparable, CaseIterable {
    case unscored = "UNSCORED"
    case low = "LOW"
    case medium = "MEDIUM"
    case high = "HIGH"
    case critical = "CRITICAL"

    static let defaults: [Severity] = [.critical, .high]
    /// The levels that can be chosen in Settings; unscored CVEs are always included.
    static let scored: [Severity] = [.low, .medium, .high, .critical]

    static func < (a: Severity, b: Severity) -> Bool {
        allCases.firstIndex(of: a)! < allCases.firstIndex(of: b)!
    }

    var label: String { rawValue.capitalized }
}

/// One affected-version range for a product, as published by NVD (CPE) or the CNA.
/// Only ranges with an upper bound are kept; a single listed version is a range from and to itself.
struct ProductRange: Codable, Hashable {
    /// From NVD's analysed CPE data (true) or the CNA's affected list (false).
    var nvd: Bool
    var vendor: String
    var product: String
    var start: String?
    var startInclusive: Bool
    var end: String
    var endInclusive: Bool

    func contains(_ v: Version) -> Bool {
        if let s = start, let sv = Version(s) {
            if startInclusive ? v < sv : v <= sv { return false }
        }
        guard let ev = Version(end) else { return false }
        return endInclusive ? v <= ev : v < ev
    }

    /// One listed version ("affects 6.0.3") rather than a range.
    var isExact: Bool { start == end && startInclusive && endInclusive }

    var fixedInDescription: String { endInclusive ? "after \(end)" : end }

    /// "Fixed in" for the range that contains the installed version. Vendors that list affected
    /// versions one by one don't name a fixed one, so say which is the newest they list.
    static func fixedInDescription(_ range: ProductRange, among ranges: [ProductRange]) -> String {
        guard range.isExact else { return range.fixedInDescription }
        let newest = ranges.filter(\.isExact).map(\.end).max(by: Version.isLess) ?? range.end
        return "not stated (affected versions listed up to \(newest))"
    }
}

/// Compact form of an NVD CVE record, kept in the local cache.
struct CVERecord: Codable, Identifiable {
    var id: String
    var published: Date
    var lastModified: Date
    var severity: Severity
    var score: Double
    var vector: String
    var summary: String
    var references: [String]
    var ranges: [ProductRange]
}

enum ItemKind: String, Codable {
    case formula, cask, app, macos
}

/// Something installed on this Mac that a CVE can apply to.
/// Why Homebrew disabled a formula or cask ("unsupported", "deprecated upstream"…), and what it
/// suggests instead, if anything.
struct HomebrewDisabled: Codable, Hashable {
    var reason: String?
    var replacement: String?
}

struct InventoryItem: Codable, Hashable {
    var kind: ItemKind
    var name: String
    var version: String
    /// Normalized names this item may appear under in CVE product data.
    var aliases: [String]
    var vendorHint: String?
    var bundleID: String?
    var path: String?
    var caskToken: String?
    /// Newest version Homebrew offers, for formulae and brew-managed casks.
    var latestVersion: String?
    var isAppStore: Bool = false
    /// Homebrew's homepage for a formula or cask, which names its vendor ("github.com/google/brotli").
    var homepage: String?
    /// The app's Sparkle update feed (`SUFeedURL` in its Info.plist), when it has one.
    var updateFeed: String?
    /// Set when Homebrew has disabled this formula or cask: it can't be installed or upgraded any
    /// more, so Homebrew offers no fix even if its list shows a newer version.
    var homebrewDisabled: HomebrewDisabled?

    var key: String { "\(kind.rawValue):\(caskToken ?? bundleID ?? name)" }
}

enum FixMethod: String, Codable {
    case brewFormula, brewCask, brewCaskReplace, appStore, softwareUpdate
    /// From the app's developer, through the app's own Sparkle updater; `target` is the app's path.
    case vendor
}

struct Fix: Codable, Hashable {
    var method: FixMethod
    /// Formula name, cask token, App Store ID, softwareupdate label, or (from the developer) the app's path.
    var target: String
    var toVersion: String
    var summary: String
    /// Apple's security notes for the update ("About the security content of macOS Tahoe 26.7").
    var notesURL: String?
    var notesTitle: String?

    static let appleSecurityReleases = "https://support.apple.com/en-us/100100"

    /// Where to read about an Apple update: its own notes, or Apple's index of security releases.
    var notesLink: (url: URL, title: String)? {
        switch method {
        case .softwareUpdate:
            if let u = notesURL.flatMap(URL.init(string:)) { return (u, notesTitle ?? "Apple security notes") }
            return URL(string: Self.appleSecurityReleases).map { ($0, "Apple security releases") }
        case .vendor:
            // The developer's release notes, from the app's update feed (HTTPS only).
            guard let u = notesURL.flatMap(URL.init(string:)), u.scheme == "https" else { return nil }
            return (u, notesTitle ?? "Release notes")
        default:
            return nil
        }
    }
}

struct Finding: Codable, Identifiable {
    var cve: CVERecord
    var item: InventoryItem
    var fixedIn: String
    /// nil when no update that fixes it is available yet from Homebrew, the App Store or Apple.
    var fix: Fix?
    /// The databases this CVE appears in; nil for scans made before D-Patch recorded them (NVD only).
    var sources: [SourceRecord]?
    /// How likely the CVE is to be exploited soon (EPSS); nil when EPSS is off, has no score for it,
    /// or the scan predates it.
    var epss: ExploitLikelihood?

    var id: String { "\(cve.id)|\(item.key)" }

    /// Databases listing this CVE, NVD first.
    var databases: [SourceRecord] { (sources ?? [SourceChecker.nvdRecord(cve.id)]).sorted { $0.source < $1.source } }

    /// List order: fixable CVEs first, then those with no fix yet; each by severity (critical
    /// first, unscored last), then CVSS score, then newest.
    static func listOrder(_ a: Finding, _ b: Finding) -> Bool {
        if (a.fix != nil) != (b.fix != nil) { return a.fix != nil }
        if a.cve.severity != b.cve.severity { return a.cve.severity > b.cve.severity }
        if a.cve.score != b.cve.score { return a.cve.score > b.cve.score }
        if a.cve.published != b.cve.published { return a.cve.published > b.cve.published }
        return a.id < b.id
    }

    /// CISA lists it as exploited in the wild.
    var isKnownExploited: Bool { sources?.contains { $0.source == .kev } ?? false }
    /// EPSS gives it at least a 10% chance of being exploited in the next 30 days.
    var isLikelyExploited: Bool { epss?.isLikely ?? false }

    /// The only fix is a new major macOS version (26.x -> 27).
    var isMajorUpgrade: Bool {
        guard item.kind == .macos, let fix, fix.method == .softwareUpdate else { return false }
        let major = { (v: String) in v.split(separator: ".").first.map(String.init) }
        return major(fix.toVersion) != major(item.version)
    }
}

/// A macOS update that Apple Software Update offers, listed whether or not it fixes a CVE.
struct MacOSUpdate: Codable, Hashable, Identifiable {
    /// The softwareupdate label, e.g. "macOS Tahoe 26.8-25I12".
    var label: String
    var title: String
    var version: String
    /// A new major version (26.x → 27) rather than an update to the installed one.
    var isMajor: Bool

    var id: String { label }
}

struct ScanResult: Codable {
    var scannedAt: Date
    var lookbackDays: Int
    /// Levels this scan covered; nil for scans made before the preference existed (critical and high).
    var severities: [Severity]?
    var cvesChecked: Int
    var itemsChecked: Int
    var findings: [Finding]
    var warnings: [String]
    /// macOS updates available when the scan ran, smallest first; nil for scans made before this was recorded.
    var macOSUpdates: [MacOSUpdate]?
    /// Every item checked, by `InventoryItem.key`, with its version, so history can tell an update
    /// from a CVE that only dropped out of the scan; nil for scans made before 1.7.
    var installed: [String: String]?
}
