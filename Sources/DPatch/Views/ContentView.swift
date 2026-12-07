import SwiftUI

/// The main window: the library sidebar, then the Overview, or the CVE list beside the selected
/// CVE's details.
struct ContentView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject private var updates = UpdateChecker.shared
    @AppStorage("dockBadge") private var dockBadge = true

    var body: some View {
        NavigationSplitView {
            LibrarySidebar()
                .navigationSplitViewColumnWidth(min: 200, ideal: 236, max: 320)
        } detail: {
            if model.sidebar == .overview {
                OverviewView()
            } else if model.sidebar == .audit {
                AuditView()
            } else {
                HSplitView {
                    CVEListPane().frame(minWidth: 360, idealWidth: 460, maxWidth: 640)
                    DetailPane()
                }
            }
        }
        .navigationTitle(title)
        .navigationSubtitle(subtitle)
        .searchable(text: $model.search, placement: .toolbar, prompt: "CVE, app or keyword")
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    model.scan()
                } label: {
                    Label("Scan Now", systemImage: "arrow.clockwise")
                }
                .disabled(model.isScanning)
                .help("Scan this Mac against the CVE databases (⌘R)")

                SortFilterMenu()

                PatchButton(count: model.ticked.count) { model.updateTicked() }
            }
        }
        .alert(
            updates.notice?.title ?? "",
            isPresented: Binding(get: { updates.notice != nil }, set: { if !$0 { updates.notice = nil } }),
            presenting: updates.notice
        ) { notice in
            if let update = notice.update {
                Button("View Release") { NSWorkspace.shared.open(update.page) }
                Button("Skip This Version") { updates.skip(update.version) }
                Button("Later", role: .cancel) {}
            } else {
                Button("OK", role: .cancel) {}
            }
        } message: { notice in
            Text(notice.message)
        }
        .sheet(item: $model.patchRequest) { PatchSheet(request: $0) { model.ticked.removeAll() } }
        // The Dock icon shows how many CVEs affect this Mac; it follows every scan, scheduled ones too.
        .onAppear { updateDockBadge() }
        .onChange(of: model.entries.count) { updateDockBadge() }
        .onChange(of: dockBadge) { updateDockBadge() }
        .alert(
            "Scan failed",
            isPresented: Binding(
                get: { model.errorMessage != nil },
                set: { if !$0 { model.errorMessage = nil } })
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.errorMessage ?? "")
        }
    }

    private func updateDockBadge() {
        NSApp.dockTile.badgeLabel = Self.dockBadge(count: model.entries.count, enabled: dockBadge)
    }

    /// The Dock icon's badge: the number of CVEs listed, or none when there are none or it's turned off.
    static func dockBadge(count: Int, enabled: Bool) -> String? {
        enabled && count > 0 ? "\(count)" : nil
    }

    private var title: String {
        switch model.sidebar ?? .all {
        case .overview: "Overview"
        case .audit: "Security Audit"
        case .attention: "Needs Attention"
        case .all: "All CVEs"
        case .fixable: "Fixable Now"
        case .exploited: "Exploited in the Wild"
        case .item(let key): model.package(key)?.item.name ?? "D-Patch"
        }
    }

    /// "72 CVEs · 2 fixable now · 70 waiting for a fix", for what the view holds (before filters).
    private var subtitle: String {
        guard let result = model.result else { return "" }
        let view = model.sidebar ?? .all
        if view == .overview {
            return "Last scan \(result.scannedAt.formatted(date: .abbreviated, time: .shortened))"
        }
        if view == .audit {
            guard let audit = model.audit else { return "Not run yet" }
            return
                "\(audit.ranAt.formatted(date: .abbreviated, time: .shortened)) · \(audit.summary(ignoring: model.ignored))"
        }
        let inView = model.entries.filter(view.includes)
        let n = inView.count
        let fixable = inView.filter(\.isFixable).count
        let cves = "\(n) CVE\(n == 1 ? "" : "s")"
        switch view {
        case .overview, .all: return "\(cves) · \(fixable) fixable now · \(n - fixable) waiting for a fix"
        case .audit: return ""
        case .fixable:
            let updates = Set(inView.flatMap(\.fixes).map(\.key)).count
            return "\(cves) · \(updates) update\(updates == 1 ? "" : "s") available"
        case .attention, .exploited: return "\(cves) · \(fixable) fixable now"
        case .item(let key):
            let source = model.package(key)?.item.sourceName ?? ""
            return "\(source) · \(cves) · " + (fixable > 0 ? "update available" : "no update available yet")
        }
    }
}

/// Sort order, and the severity, fix-source and major-upgrade filters.
private struct SortFilterMenu: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Menu {
            Picker("Sort By", selection: $model.order) {
                ForEach(ListOrder.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.inline)
            Divider()
            Section("Severity") {
                ForEach(model.severitiesFound, id: \.self) { level in
                    Toggle(
                        level.label,
                        isOn: Binding(
                            get: { model.severityFilter.isEmpty || model.severityFilter.contains(level) },
                            set: { on in toggle(level, on) }))
                }
            }
            Section("Fix") {
                Picker("Fix", selection: $model.fixFilter) {
                    Text("All Fixes").tag(FixKind?.none)
                    ForEach(FixKind.allCases.filter { $0 != FixKind.none || model.showUnfixed }) {
                        Text($0.rawValue).tag(FixKind?.some($0))
                    }
                }
                .pickerStyle(.inline)
                .labelsHidden()
                Toggle("Hide Major macOS Upgrades", isOn: $model.hideMajorUpgrades)
                    .disabled(!model.findings.contains(where: \.isMajorUpgrade))
            }
            Divider()
            Button("Clear Filters") { model.clearFilters() }.disabled(!model.filtersActive)
        } label: {
            Label(
                "Sort and Filter",
                systemImage: model.filtersActive
                    ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .help("Sort the CVEs, or filter them by severity or fix")
    }

    /// Every level starts shown; hiding one keeps the rest, and the last shown level stays.
    private func toggle(_ level: Severity, _ on: Bool) {
        let found = Set(model.severitiesFound)
        var shown = model.severityFilter.isEmpty ? found : model.severityFilter
        if on { shown.insert(level) } else { shown.remove(level) }
        guard !shown.isEmpty else { return }
        model.severityFilter = shown == found ? [] : shown
    }
}

/// The toolbar's Update button. Its width is fixed, sized for "Update 99+ Items…", so it doesn't
/// grow as updates are ticked; above 99 the count shows as 99+ (the tooltip has the exact number).
struct PatchButton: View {
    var count: Int
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            Label {
                ZStack {
                    Text(Self.title(100)).hidden()
                    Text(Self.title(count))
                }
                .monospacedDigit()
            } icon: {
                Image(systemName: "arrow.up")
            }
            .labelStyle(.titleAndIcon)
        }
        .buttonStyle(.borderedProminent)
        .disabled(count == 0)
        .help(
            count == 0
                ? "Tick the updates you want, then install them"
                : "Install the \(count) ticked update\(count == 1 ? "" : "s")")
    }

    static func title(_ count: Int) -> String {
        switch count {
        case 0: return "Update"
        case 1: return "Update 1 Item…"
        case 2...99: return "Update \(count) Items…"
        default: return "Update 99+ Items…"
        }
    }
}
