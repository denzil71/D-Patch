import AppKit
import Foundation
import SwiftUI

/// Fix sources the list can be filtered by, and CVEs with no fix yet.
enum FixKind: String, CaseIterable, Identifiable {
    case homebrew = "Homebrew"
    case appStore = "App Store"
    case apple = "Apple Software Update"
    case developer = "App developer"
    case none = "No fix yet"

    var id: String { rawValue }

    init(_ fix: Fix?) {
        guard let method = fix?.method else {
            self = .none
            return
        }
        switch method {
        case .brewFormula, .brewCask, .brewCaskReplace: self = .homebrew
        case .appStore: self = .appStore
        case .softwareUpdate: self = .apple
        case .vendor: self = .developer
        }
    }
}

/// Another Mac on the network whose results an admin copy is showing (docs/plans/network.md).
struct RemoteMac {
    var name: String
    var status: MacStatus
}

@MainActor
final class AppModel: ObservableObject {
    /// Set when this model shows another Mac's results, read-only: nothing can be scanned,
    /// audited, ticked, updated or ignored, and nothing is saved.
    let remote: RemoteMac?
    var isRemote: Bool { remote != nil }
    @Published var result: ScanResult?
    @Published var isScanning = false
    @Published var status = ""
    @Published var errorMessage: String?
    /// The sidebar view or package being shown.
    @Published var sidebar: SidebarItem? = .overview {
        didSet { if sidebar != oldValue { selection = [] } }
    }
    /// CVEs selected in the list (by CVE ID), shown in the details pane. Selecting doesn't tick anything.
    @Published var selection: Set<String> = []
    /// Updates ticked for the next update, by `Fix.key`.
    @Published var ticked: Set<String> = []
    @Published var search = ""
    /// The update sheet, when it's open.
    @Published var patchRequest: PatchRequest?
    /// Every scan's CVEs over time (history.json).
    @Published var history = ScanHistory.load()
    /// The last security audit, run only when asked.
    @Published var audit: AuditReport? = Storage.load(AuditReport.self, from: Storage.auditURL)
    @Published var isAuditing = false
    /// While auditing: checks done, out of how many, and the one running.
    @Published var auditProgress = (done: 0, total: 0, current: "")
    /// The audit result shown in the details pane.
    @Published var auditSelection: String?
    /// Results being checked again.
    @Published var rechecking: Set<String> = []
    /// Audit results the user chose to ignore (remembered between audits).
    @Published var ignored: Set<String> = Prefs.auditIgnored {
        didSet { if !isRemote { Prefs.auditIgnored = ignored } }
    }
    /// List filters; an empty severity set shows every level.
    @Published var severityFilter: Set<Severity> = []
    @Published var fixFilter: FixKind?
    @Published var hideMajorUpgrades = false
    @Published var order: ListOrder = Prefs.listOrder {
        didSet { Prefs.listOrder = order }
    }
    /// Settings › Display › Show CVEs with no fix yet.
    @Published var showUnfixed = Prefs.showUnfixed {
        didSet { if !showUnfixed, fixFilter == FixKind.none { fixFilter = nil } }
    }

    private var observer: NSObjectProtocol?
    private var defaultsObserver: NSObjectProtocol?

    init() {
        remote = nil
        load()
        // A scheduled scan runs in a separate process; reload when it finishes.
        observer = DistributedNotificationCenter.default().addObserver(
            forName: Scanner.completedNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in if self?.isScanning == false { self?.load() } }
        }
        // The setting is changed in the Settings window.
        defaultsObserver = NotificationCenter.default.addObserver(
            forName: UserDefaults.didChangeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                if self?.showUnfixed != Prefs.showUnfixed { self?.showUnfixed = Prefs.showUnfixed }
            }
        }
    }

    /// Shows another Mac's results, read-only. Its ignored audit results aren't shared, so every
    /// result shows.
    init(remote: RemoteMac, result: ScanResult?, audit: AuditReport?) {
        self.remote = remote
        self.result = result
        self.audit = audit
        ignored = []
    }

    func load() {
        result = Storage.load(ScanResult.self, from: Storage.resultsURL)
        if !isRemote { history = ScanHistory.load() }
        pruneToResult()
    }

    /// Drops ticks, selections and a package view that the latest results no longer have.
    private func pruneToResult() {
        ticked.formIntersection(Set(findings.compactMap(\.fix?.key)))
        selection.formIntersection(Set(findings.map(\.cve.id)))
        if case .item(let key)? = sidebar, !findings.contains(where: { $0.item.key == key }) { sidebar = .all }
    }

    func scan() {
        guard !isScanning, !isRemote else { return }
        isScanning = true
        errorMessage = nil
        status = "Starting scan…"
        Task.detached {
            do {
                let r = try await Scanner.run { msg in Task { @MainActor in self.status = msg } }
                await MainActor.run {
                    self.result = r
                    self.history = ScanHistory.load()
                    self.pruneToResult()
                    self.status = ""
                    self.isScanning = false
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = error.localizedDescription
                    self.status = ""
                    self.isScanning = false
                }
            }
        }
    }

    var findings: [Finding] { result?.findings ?? [] }
    /// Findings with an update to install.
    var fixable: [Finding] { findings.filter { $0.fix != nil } }
    /// The findings the app shows: all of them, or only fixable ones when the setting is off.
    var shown: [Finding] { showUnfixed ? findings : fixable }
    /// CVEs with no fix that the setting hides.
    var hiddenUnfixedCount: Int {
        showUnfixed ? 0 : Set(findings.map(\.cve.id)).subtracting(fixable.map(\.cve.id)).count
    }
    /// macOS updates from the last scan, shown above the list whatever the CVEs.
    var macOSUpdates: [MacOSUpdate] { result?.macOSUpdates ?? [] }

    // MARK: Sidebar

    /// Every shown CVE, one entry each.
    var entries: [CVEEntry] { CVEEntry.make(shown) }
    /// The sidebar's Homebrew and Applications sections.
    var packages: [PackageSummary] { PackageSummary.make(shown) }

    func count(_ item: SidebarItem) -> Int { entries.filter(item.includes).count }

    func package(_ key: String) -> PackageSummary? { packages.first { $0.id == key } }

    /// Updates that can be installed now, most severe first.
    var availableUpdates: [AvailableUpdate] { AvailableUpdate.make(shown) }

    /// Shows one CVE in the list: its view, with it selected.
    func show(_ entry: CVEEntry, in view: SidebarItem) {
        sidebar = view
        selection = [entry.id]
    }

    /// Shows All CVEs at one severity level.
    func showLevel(_ level: Severity) {
        clearFilters()
        severityFilter = [level]
        sidebar = .all
    }

    // MARK: List

    var filtersActive: Bool { !severityFilter.isEmpty || fixFilter != nil || hideMajorUpgrades }

    func clearFilters() {
        severityFilter = []
        fixFilter = nil
        hideMajorUpgrades = false
    }

    /// Severity levels present in the results, highest first.
    var severitiesFound: [Severity] { Set(shown.map(\.cve.severity)).sorted(by: >) }

    func toggleSeverityFilter(_ s: Severity) {
        if severityFilter.contains(s) { severityFilter.remove(s) } else { severityFilter.insert(s) }
    }

    /// The CVEs in the list: the sidebar's view, through the filters and search, in the chosen order.
    var visibleEntries: [CVEEntry] {
        let q = search.trimmingCharacters(in: .whitespaces)
        let list = entries.filter { e in
            (sidebar ?? .all).includes(e)
                && (severityFilter.isEmpty || severityFilter.contains(e.cve.severity))
                && (fixFilter == nil || e.findings.contains { FixKind($0.fix) == fixFilter })
                && !(hideMajorUpgrades && e.isFixable && e.findings.allSatisfy { $0.fix == nil || $0.isMajorUpgrade })
                && (q.isEmpty || e.cve.id.localizedCaseInsensitiveContains(q)
                    || e.items.contains { $0.name.localizedCaseInsensitiveContains(q) }
                    || e.cve.summary.localizedCaseInsensitiveContains(q))
        }
        return CVEEntry.sorted(list, by: order)
    }

    /// The selected CVEs, in list order, even if a filter has since hidden them.
    var selectedEntries: [CVEEntry] {
        CVEEntry.sorted(entries.filter { selection.contains($0.id) }, by: order)
    }

    // MARK: Ticking updates

    /// Findings whose update is ticked: what Update runs.
    var tickedFindings: [Finding] { findings.filter { $0.fix.map { ticked.contains($0.key) } ?? false } }

    func isTicked(_ entry: CVEEntry) -> Bool {
        let keys = entry.fixes.map(\.key)
        return !keys.isEmpty && keys.allSatisfy(ticked.contains)
    }

    /// Ticks or unticks every update that fixes this CVE.
    func setTicked(_ entry: CVEEntry, _ on: Bool) {
        guard !isRemote else { return }
        let keys = entry.fixes.map(\.key)
        if on { ticked.formUnion(keys) } else { ticked.subtract(keys) }
    }

    func setTicked(_ fix: Fix, _ on: Bool) {
        guard !isRemote else { return }
        if on { ticked.insert(fix.key) } else { ticked.remove(fix.key) }
    }

    /// The updates that fix the CVEs in the list.
    var visibleFixKeys: Set<String> { Set(visibleEntries.flatMap(\.fixes).map(\.key)) }

    /// Ticks or unticks every update for the CVEs in the list.
    func setAllVisible(_ on: Bool) {
        guard !isRemote else { return }
        if on { ticked.formUnion(visibleFixKeys) } else { ticked.subtract(visibleFixKeys) }
    }

    // MARK: Security audit

    /// Runs the audit (never on its own: only when asked) and shows its results.
    func runAudit() {
        sidebar = .audit
        guard !isAuditing, !isRemote else { return }
        isAuditing = true
        auditProgress = (0, Auditor.checks.count, "")
        Task.detached {
            let report = await Auditor.run { done, total, current in
                Task { @MainActor in self.auditProgress = (done, total, current) }
            }
            try? Storage.save(report, to: Storage.auditURL)
            await MainActor.run {
                self.audit = report
                self.isAuditing = false
                let first = report.results.sorted { $0.status < $1.status }.first
                self.auditSelection = first?.id
            }
        }
    }

    /// Runs one check again, after the user has made the change it recommended.
    func recheck(_ id: String) {
        guard !rechecking.contains(id), !isRemote else { return }
        rechecking.insert(id)
        Task.detached {
            let fresh = await Auditor.recheck(id)
            await MainActor.run {
                self.rechecking.remove(id)
                guard let fresh, var report = self.audit,
                    let check = Auditor.checks.first(where: { $0.id == fresh.checkID }),
                    let at = report.results.firstIndex(where: { check.produced($0.id) })
                else { return }
                // Replace that check's results where they were, so the list doesn't jump.
                report.results.removeAll { check.produced($0.id) }
                report.results.insert(contentsOf: fresh.results, at: min(at, report.results.count))
                self.audit = report
                if !fresh.results.contains(where: { $0.id == id }) {
                    self.auditSelection = fresh.results.first?.id
                }
                try? Storage.save(report, to: Storage.auditURL)
            }
        }
    }

    func setIgnored(_ id: String, _ on: Bool) {
        guard !isRemote else { return }
        if on { ignored.insert(id) } else { ignored.remove(id) }
    }

    /// Saves the audit as a Markdown report, wherever the user chooses.
    func saveAuditReport() {
        guard let audit else { return }
        let panel = NSSavePanel()
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd"
        panel.nameFieldStringValue = "Security audit \(df.string(from: audit.ranAt)).md"
        panel.allowedContentTypes = [.init(filenameExtension: "md") ?? .plainText]
        panel.directoryURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let text = audit.markdown(
            ignoring: ignored, computer: remote?.name ?? Host.current().localizedName ?? "This Mac",
            macOS: remote?.status.macOS ?? ProcessInfo.processInfo.operatingSystemVersionString)
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            NSAlert(error: error).runModal()
        }
    }

    /// Opens a System Settings pane.
    func open(_ pane: SettingsPane) {
        if let url = URL(string: pane.url) { NSWorkspace.shared.open(url) }
    }

    /// Opens the update sheet for the ticked updates.
    func updateTicked() {
        guard !isRemote else { return }
        let f = tickedFindings
        if !f.isEmpty { patchRequest = PatchRequest(findings: f) }
    }

    /// Opens the update sheet for these findings' updates (a package's own Update button).
    func update(_ findings: [Finding]) {
        guard !isRemote else { return }
        let f = findings.filter { $0.fix != nil }
        if !f.isEmpty { patchRequest = PatchRequest(findings: f) }
    }

    /// Ticked updates for CVEs the list doesn't show.
    var hiddenTickedCount: Int { ticked.subtracting(visibleFixKeys).count }
}
