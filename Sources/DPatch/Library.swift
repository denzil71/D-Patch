import Foundation

/// What the sidebar can show: one of the CVE views, or one installed package.
enum SidebarItem: Hashable {
    /// Critical, or being exploited.
    case attention
    case all
    case fixable
    /// On CISA's Known Exploited Vulnerabilities list.
    case exploited
    /// One installed item, by `InventoryItem.key`.
    case item(String)
}

/// How the CVE list is sorted (the Sort and Filter menu).
enum ListOrder: String, CaseIterable, Identifiable {
    case severity = "Severity"
    case package = "Package"
    case published = "Date Published"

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
    var needsAttention: Bool { cve.severity == .critical || isExploited }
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
        }
    }

    /// App names can start with invisible marks ("\u{200E}WhatsApp") that would sort them first.
    static func sortName(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.filter { !$0.properties.isDefaultIgnorableCodePoint }))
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
        case .all: true
        case .attention: entry.needsAttention
        case .fixable: entry.isFixable
        case .exploited: entry.isExploited
        case .item(let key): entry.items.contains { $0.key == key }
        }
    }
}
