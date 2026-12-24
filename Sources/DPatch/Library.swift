import Foundation

/// What the sidebar can show: the Overview, one of the CVE views, or one installed package.
enum SidebarItem: Hashable {
    /// The home screen: a summary and what to do next.
    case overview
    /// Critical, being exploited, or likely to be (EPSS).
    case attention
    case all
    case fixable
    /// On CISA's Known Exploited Vulnerabilities list.
    case exploited
    /// One installed item, by `InventoryItem.key`.
    case item(String)
    /// This Mac › Security audit.
    case audit
    /// This Mac › History: CVEs over time.
    case history
    /// An enrolled Mac in the Network section, by its key's fingerprint (admin copies only).
    case network(String)
}

/// How the CVE list is sorted (the Sort and Filter menu).
enum ListOrder: String, CaseIterable, Identifiable {
    case severity = "Severity"
    case package = "Package"
    case published = "Date Published"
    case likelihood = "Exploit Likelihood"

    var id: String { rawValue }
}

extension Fix {
    /// Fixes with the same key are one update: ticking it covers every CVE it fixes.
    var key: String { "\(method.rawValue)|\(target)" }
}

/// One CVE in the list. A CVE that affects several installed items (openssl@3 and openssl@4) is one
/// entry with a finding per item.
struct CVEEntry: Identifiable {
    var findings: [Finding]

    var id: String { cve.id }
    var cve: CVERecord { findings[0].cve }
    var items: [InventoryItem] { findings.map(\.item) }
    /// The distinct updates that fix it, one per affected item that has one.
    var fixes: [Fix] {
        var seen = Set<String>()
        return findings.compactMap(\.fix).filter { seen.insert($0.key).inserted }
    }
    var isFixable: Bool { findings.contains { $0.fix != nil } }
    var isExploited: Bool { findings.contains(where: \.isKnownExploited) }
    /// EPSS's score, the same for every finding of the CVE.
    var epss: ExploitLikelihood? { findings.lazy.compactMap(\.epss).first }
    var isLikelyExploited: Bool { epss?.isLikely ?? false }
    var needsAttention: Bool { cve.severity == .critical || isExploited || isLikelyExploited }
    var databases: [SourceRecord] { findings[0].databases }

    /// "openssl@3, openssl@4": the affected items' names.
    var itemNames: String { items.map(\.name).joined(separator: ", ") }

    /// Groups findings into one entry per CVE, keeping the findings' order within each.
    static func make(_ findings: [Finding]) -> [CVEEntry] {
        var order: [String] = []
        var byID: [String: [Finding]] = [:]
        for f in findings {
            if byID[f.cve.id] == nil { order.append(f.cve.id) }
            byID[f.cve.id, default: []].append(f)
        }
        return order.map { CVEEntry(findings: byID[$0]!) }
    }

    /// Sorts entries for the list: by severity (then score, then newest), by package A to Z, or newest first.
    static func sorted(_ entries: [CVEEntry], by order: ListOrder) -> [CVEEntry] {
        func bySeverity(_ a: CVEEntry, _ b: CVEEntry) -> Bool {
            if a.cve.severity != b.cve.severity { return a.cve.severity > b.cve.severity }
            if a.cve.score != b.cve.score { return a.cve.score > b.cve.score }
            if a.cve.published != b.cve.published { return a.cve.published > b.cve.published }
            return a.id < b.id
        }
        switch order {
        case .severity:
            return entries.sorted(by: bySeverity)
        case .package:
            return entries.sorted { a, b in
                let c = sortName(a.itemNames).localizedStandardCompare(sortName(b.itemNames))
                return c == .orderedSame ? bySeverity(a, b) : c == .orderedAscending
            }
        case .published:
            return entries.sorted { a, b in
                a.cve.published == b.cve.published ? bySeverity(a, b) : a.cve.published > b.cve.published
            }
        case .likelihood:
            // Known exploited first (they're past "likely"), then by EPSS; unscored last.
            func key(_ e: CVEEntry) -> Double { e.isExploited ? 2 : e.epss?.probability ?? -1 }
            return entries.sorted { a, b in key(a) == key(b) ? bySeverity(a, b) : key(a) > key(b) }
        }
    }

    /// App names can start with invisible marks ("\u{200E}WhatsApp") that would sort them first.
    static func sortName(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.filter { !$0.properties.isDefaultIgnorableCodePoint }))
    }
}

/// The Chromium CVEs inside one app, as one row of the list: an app on an old Electron can have
/// dozens. Its package page lists them one by one.
struct ComponentGroup: Identifiable {
    var item: InventoryItem
    var entries: [CVEEntry]

    static let prefix = "group:"
    var id: String { Self.prefix + item.key }
    var findings: [Finding] { entries.flatMap(\.findings).filter { $0.item.key == item.key } }
    var fixes: [Fix] {
        var seen = Set<String>()
        return findings.compactMap(\.fix).filter { seen.insert($0.key).inserted }
    }
    var isFixable: Bool { !fixes.isEmpty }
    var exploited: Int { entries.filter(\.isExploited).count }
    /// The most severe CVE in it.
    var top: CVERecord { entries.map(\.cve).max { ($0.severity, $0.score) < ($1.severity, $1.score) }! }

    static func isGrouped(_ finding: Finding) -> Bool { finding.item.component?.kind == .chromium }

    /// Splits the list: CVEs found only in bundled Chromium go into one group per app; the rest
    /// stay rows. A CVE that also affects something else (Google Chrome itself) stays a row.
    static func split(_ entries: [CVEEntry]) -> (rows: [CVEEntry], groups: [ComponentGroup]) {
        var rows: [CVEEntry] = []
        var byItem: [String: (item: InventoryItem, entries: [CVEEntry])] = [:]
        for e in entries {
            guard e.findings.allSatisfy(isGrouped) else {
                rows.append(e)
                continue
            }
            for f in e.findings { byItem[f.item.key, default: (f.item, [])].entries.append(e) }
        }
        let groups = byItem.values.map { ComponentGroup(item: $0.item, entries: $0.entries) }
            .sorted {
                ($0.top.severity, $0.entries.count, $1.item.name) > ($1.top.severity, $1.entries.count, $0.item.name)
            }
        return (rows, groups)
    }
}

/// An installed item in the sidebar's Homebrew or Applications section.
struct PackageSummary: Identifiable {
    var item: InventoryItem
    /// Distinct CVEs that affect it.
    var count: Int
    var highest: Severity
    var hasFix: Bool

    var id: String { item.key }
    /// Homebrew formulae and casks without an app; apps (Homebrew-managed or not) and macOS go under Applications.
    var isHomebrew: Bool { item.kind == .formula || item.kind == .cask }

    /// One summary per affected item, A to Z.
    static func make(_ findings: [Finding]) -> [PackageSummary] {
        Dictionary(grouping: findings, by: \.item.key).values.map { found in
            PackageSummary(
                item: found[0].item, count: Set(found.map(\.cve.id)).count,
                highest: found.map(\.cve.severity).max() ?? .unscored,
                hasFix: found.contains { $0.fix != nil })
        }
        .sorted {
            CVEEntry.sortName($0.item.name).localizedStandardCompare(CVEEntry.sortName($1.item.name))
                == .orderedAscending
        }
    }
}

extension SidebarItem {
    /// Whether a CVE belongs in this view.
    func includes(_ entry: CVEEntry) -> Bool {
        switch self {
        case .overview, .all: true
        case .attention: entry.needsAttention
        case .fixable: entry.isFixable
        case .exploited: entry.isExploited
        case .item(let key): entry.items.contains { $0.key == key }
        case .audit, .network, .history: false
        }
    }
}

/// One update that can be installed now, and the CVEs it fixes on the items it upgrades.
struct AvailableUpdate: Identifiable {
    var fix: Fix
    var findings: [Finding]

    var id: String { fix.key }
    /// The item it upgrades (the first, if one update covers several).
    var item: InventoryItem { findings[0].item }
    var cveIDs: [String] {
        var seen = Set<String>()
        return findings.map(\.cve.id).filter { seen.insert($0).inserted }
    }
    /// The most severe CVE it fixes.
    var top: CVERecord {
        findings.map(\.cve).max { ($0.severity, $0.score) < ($1.severity, $1.score) }!
    }
    var fixesExploited: Bool { findings.contains(where: \.isKnownExploited) }

    /// One per update, most severe first.
    static func make(_ findings: [Finding]) -> [AvailableUpdate] {
        Dictionary(grouping: findings.filter { $0.fix != nil }, by: { $0.fix!.key })
            .map { AvailableUpdate(fix: $0.value[0].fix!, findings: $0.value) }
            .sorted { a, b in
                let (x, y) = (a.top, b.top)
                if x.severity != y.severity { return x.severity > y.severity }
                if x.score != y.score { return x.score > y.score }
                return CVEEntry.sortName(a.item.name).localizedStandardCompare(CVEEntry.sortName(b.item.name))
                    == .orderedAscending
            }
    }
}

/// The Overview's headline and the sentence under it.
struct OverviewSummary: Equatable {
    enum Tone { case critical, warning, clear }

    var headline: String
    var detail: String
    var tone: Tone

    init(entries: [CVEEntry], updates: Int) {
        let n = entries.count
        let critical = entries.filter { $0.cve.severity == .critical }.count
        let exploited = entries.filter(\.isExploited)
        let fixable = entries.filter(\.isFixable).count
        func plural(_ k: Int, _ one: String, _ many: String) -> String { "\(k) \(k == 1 ? one : many)" }

        if n == 0 {
            headline = "No known vulnerabilities"
            detail = "No CVEs at the chosen severity levels affect the software on this Mac."
            tone = .clear
            return
        }
        if critical > 0 {
            headline = plural(critical, "critical vulnerability", "critical vulnerabilities") + " on this Mac"
            tone = .critical
        } else if !exploited.isEmpty {
            headline = plural(exploited.count, "vulnerability", "vulnerabilities") + " being exploited on this Mac"
            tone = .critical
        } else if updates > 0 {
            headline = plural(updates, "update", "updates") + " available"
            tone = .warning
        } else {
            headline = "Nothing to update yet"
            tone = .warning
        }
        var s = plural(n, "CVE affects", "CVEs affect") + " software you have installed. "
        if fixable == 0 {
            s += "None can be fixed by an update yet; D-Patch checks again on every scan."
        } else {
            s += (fixable == n ? (n == 1 ? "It" : "All") : "\(fixable)") + " can be fixed by "
            s += updates == 1 ? "an update now" : "\(updates) updates now"
            let exploitedFixable = exploited.filter(\.isFixable).count
            if exploitedFixable > 0 {
                s +=
                    exploitedFixable == 1 && fixable > 1
                    ? ", including one being exploited in the wild"
                    : exploitedFixable == fixable
                        ? ", and \(fixable == 1 ? "it's" : "they're") being exploited in the wild"
                        : ", including \(exploitedFixable) being exploited in the wild"
            }
            s += "."
        }
        detail = s
    }
}
