import Foundation

/// The record of every scan's CVEs over time (docs/plans/next-three.md), kept in history.json and
/// updated after each scan, by the app or the scheduled scan. Nothing leaves the Mac.
struct ScanHistory: Codable {
    var records: [Record] = []
    var points: [Point] = []

    /// One CVE on one installed item, from the scan that first found it until it went.
    struct Record: Codable, Identifiable, Hashable {
        var cve: String
        /// `InventoryItem.key`.
        var item: String
        var itemName: String
        var severity: Severity
        var score: Double
        /// The item's version when the CVE was first found.
        var version: String
        var firstSeen: Date
        /// The first scan that no longer listed it; nil while it's open.
        var closed: Date?
        var resolution: Resolution?

        var id: String { "\(cve)|\(item)|\(firstSeen.timeIntervalSince1970)" }
        var key: String { "\(cve)|\(item)" }
        var isOpen: Bool { closed == nil }
        /// Updated or removed, rather than only dropping out of the scan.
        var isFixed: Bool { resolution == .updated || resolution == .removed }

        /// Whole days from first seen until closed (or until `now` while open).
        func daysOpen(now: Date = Date()) -> Int {
            max(0, Calendar.current.dateComponents([.day], from: firstSeen, to: closed ?? now).day ?? 0)
        }
    }

    /// Why a CVE stopped being listed.
    enum Resolution: String, Codable {
        /// The item's version changed: an update went in.
        case updated
        /// The item isn't installed any more.
        case removed
        /// Neither: it fell outside the scan's window or severity levels, or the databases changed.
        /// Not counted as fixed.
        case noLongerListed

        var label: String {
            switch self {
            case .updated: "Updated"
            case .removed: "Removed"
            case .noLongerListed: "No longer listed"
            }
        }
    }

    /// The scan's counts, one per day (a later scan that day replaces it), for the chart.
    struct Point: Codable, Hashable {
        var date: Date
        var open: Int
        var critical: Int
        var fixable: Int
    }

    /// Records closed more than this long ago are dropped, so the file stays small.
    static let keep: TimeInterval = 2 * 365 * 24 * 60 * 60

    // MARK: Updating

    /// Adds a scan: opens a record for each CVE and item it lists that wasn't open, and closes the
    /// open ones it doesn't list, saying why from the installed versions.
    mutating func add(_ result: ScanResult, at date: Date) {
        let listed = Dictionary(result.findings.map { ("\($0.cve.id)|\($0.item.key)", $0) }) { a, _ in a }
        let installed = result.installed ?? [:]
        for i in records.indices where records[i].isOpen && listed[records[i].key] == nil {
            records[i].closed = date
            if let now = installed[records[i].item] {
                records[i].resolution = now == records[i].version ? .noLongerListed : .updated
            } else {
                // Scans made before installed versions were recorded can't tell.
                records[i].resolution = result.installed == nil ? .noLongerListed : .removed
            }
        }
        let open = Set(records.filter(\.isOpen).map(\.key))
        for (key, f) in listed where !open.contains(key) {
            records.append(
                Record(
                    cve: f.cve.id, item: f.item.key, itemName: f.item.name, severity: f.cve.severity,
                    score: f.cve.score, version: f.item.version, firstSeen: date))
        }
        let cves = Set(result.findings.map(\.cve.id))
        let point = Point(
            date: date, open: cves.count,
            critical: Set(result.findings.filter { $0.cve.severity == .critical }.map(\.cve.id)).count,
            fixable: Set(result.findings.filter { $0.fix != nil }.map(\.cve.id)).count)
        if let last = points.last, Calendar.current.isDate(last.date, inSameDayAs: date) {
            points[points.count - 1] = point
        } else {
            points.append(point)
        }
        let cutoff = date.addingTimeInterval(-Self.keep)
        records.removeAll { ($0.closed ?? .distantFuture) < cutoff }
        points.removeAll { $0.date < cutoff }
    }

    // MARK: Reading

    /// The chart's points: the open and critical CVEs at every scan that changed anything, worked
    /// out from the records' exact first-seen and closed times, plus the daily points in between.
    /// So a spike and its fix on the same day both show, though only one point a day is stored.
    var timeline: [Point] {
        let times = Set(points.map(\.date) + records.map(\.firstSeen) + records.compactMap(\.closed)).sorted()
        return times.map { t in
            let open = records.filter { $0.firstSeen <= t && ($0.closed.map { $0 > t } ?? true) }
            let stored = points.first { $0.date == t }
            return Point(
                date: t, open: Set(open.map(\.cve)).count,
                critical: Set(open.filter { $0.severity == .critical }.map(\.cve)).count,
                fixable: stored?.fixable ?? 0)
        }
    }

    var open: [Record] { records.filter(\.isOpen) }
    var fixed: [Record] { records.filter(\.isFixed).sorted { $0.closed! > $1.closed! } }

    /// When an open CVE on this item was first seen.
    func firstSeen(cve: String, item: String) -> Date? {
        records.first { $0.isOpen && $0.cve == cve && $0.item == item }?.firstSeen
    }

    /// CVEs fixed in the last `days` days.
    func fixed(inLast days: Int, now: Date = Date()) -> [Record] {
        let since = now.addingTimeInterval(-Double(days) * 86_400)
        return fixed.filter { $0.closed! >= since }
    }

    /// The median number of days fixed CVEs were open, or nil with none fixed.
    static func medianDays(_ records: [Record]) -> Int? {
        let days = records.map { $0.daysOpen() }.sorted()
        guard !days.isEmpty else { return nil }
        return days.count % 2 == 1 ? days[days.count / 2] : (days[days.count / 2 - 1] + days[days.count / 2]) / 2
    }

    /// The history as CSV, one row per record, for a spreadsheet or an auditor.
    func csv(now: Date = Date()) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withFullDate]
        func field(_ s: String) -> String {
            s.contains(where: { ",\"\n".contains($0) })
                ? "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\"" : s
        }
        var lines = ["cve,item,version,severity,score,first_seen,closed,resolution,days_open"]
        for r in records.sorted(by: { $0.firstSeen < $1.firstSeen }) {
            lines.append(
                [
                    r.cve, field(r.itemName), field(r.version), r.severity.rawValue, String(format: "%.1f", r.score),
                    f.string(from: r.firstSeen), r.closed.map { f.string(from: $0) } ?? "",
                    r.resolution?.rawValue ?? "open", String(r.daysOpen(now: now)),
                ].joined(separator: ","))
        }
        return lines.joined(separator: "\n") + "\n"
    }
}

extension ScanHistory {
    static var url: URL { Storage.base.appendingPathComponent("history.json") }

    static func load() -> ScanHistory { Storage.load(ScanHistory.self, from: url) ?? ScanHistory() }

    /// Adds a scan to the saved history.
    static func record(_ result: ScanResult) {
        var history = load()
        history.add(result, at: result.scannedAt)
        try? Storage.save(history, to: url)
    }
}

extension ScanHistory {
    /// A made-up month for demo data: today's CVEs already open four weeks ago, plus more that were
    /// fixed along the way, so the chart (worked out from the records) falls to today's count.
    static func demo(for result: ScanResult, now: Date = Date()) -> ScanHistory {
        var history = ScanHistory()
        let day: TimeInterval = 86_400
        for f in result.findings {
            history.records.append(
                Record(
                    cve: f.cve.id, item: f.item.key, itemName: f.item.name, severity: f.cve.severity,
                    score: f.cve.score, version: f.item.version,
                    firstSeen: now.addingTimeInterval(-28 * day)))
        }
        // Fixed CVEs: found `opened` days ago, updated `closed` days ago.
        func fixed(_ cve: String, _ item: String, _ severity: Severity, _ score: Double, opened: Double, closed: Double)
            -> Record
        {
            Record(
                cve: cve, item: "demo:\(item)", itemName: item, severity: severity, score: score, version: "1.0",
                firstSeen: now.addingTimeInterval(-opened * day), closed: now.addingTimeInterval(-closed * day),
                resolution: .updated)
        }
        history.records += [
            fixed("CVE-2026-49910", "Google Chrome", .critical, 9.6, opened: 27, closed: 26),
            fixed("CVE-2026-49871", "git", .high, 8.1, opened: 25, closed: 22),
            fixed("CVE-2026-49855", "Zoom", .high, 7.8, opened: 21, closed: 14),
            fixed("CVE-2026-49820", "python@3.13", .medium, 6.5, opened: 18, closed: 17),
            fixed("CVE-2026-49802", "macOS", .high, 8.4, opened: 16, closed: 9),
            fixed("CVE-2026-49790", "Microsoft Edge", .critical, 9.1, opened: 8, closed: 7),
            fixed("CVE-2026-49760", "Docker Desktop", .high, 7.5, opened: 28, closed: 24),
            fixed("CVE-2026-49744", "Visual Studio Code", .medium, 6.1, opened: 28, closed: 20),
            fixed("CVE-2026-49731", "openssl@3", .high, 7.4, opened: 27, closed: 18),
            fixed("CVE-2026-49718", "Spotify", .medium, 5.9, opened: 28, closed: 15),
            fixed("CVE-2026-49702", "Firefox", .critical, 9.3, opened: 27, closed: 12),
            fixed("CVE-2026-49695", "node", .high, 7.9, opened: 28, closed: 10),
            fixed("CVE-2026-49681", "Slack", .medium, 6.4, opened: 26, closed: 5),
            fixed("CVE-2026-49670", "curl", .high, 8.2, opened: 28, closed: 3),
        ]
        let total = Set(result.findings.map(\.cve.id)).count
        for d in stride(from: 28, through: 0, by: -1) {
            let open = total + d / 3  // nine more four weeks ago, falling to today's count
            history.points.append(
                Point(
                    date: now.addingTimeInterval(-Double(d) * day), open: open, critical: max(2, open / 5),
                    fixable: max(0, open - 2)))
        }
        return history
    }
}
