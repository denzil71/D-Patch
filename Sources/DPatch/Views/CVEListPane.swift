import AppKit
import SwiftUI

/// The middle column: a package's header or the macOS updates banner, Select all fixable, the
/// view's explanation, the CVEs under Fixable now and No fix yet, and the bar for ticked updates.
struct CVEListPane: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let entries = model.visibleEntries
        let fixable = entries.filter(\.isFixable)
        let waiting = entries.filter { !$0.isFixable }
        // A package's page lists every CVE; elsewhere bundled Chromium's are one row per app.
        let isPackage: Bool = {
            if case .item? = model.sidebar { return true }
            return false
        }()
        let split = isPackage ? (rows: entries, groups: []) : ComponentGroup.split(entries)
        VStack(spacing: 0) {
            if case .item(let key)? = model.sidebar, let package = model.package(key) {
                PackageHeader(package: package)
                Divider()
            } else if !model.macOSUpdates.isEmpty {
                MacOSUpdatesBanner(updates: model.macOSUpdates)
                Divider()
            }
            if model.result == nil {
                ContentUnavailableView {
                    Label("No scan yet", systemImage: "shield.lefthalf.filled")
                } description: {
                    Text(
                        "D-Patch checks the software on this Mac against known CVEs, at the severity levels chosen in Settings, and lists the ones that affect it, with a fix where one is available."
                    )
                } actions: {
                    if !model.isRemote {
                        Button("Scan Now") { model.scan() }.disabled(model.isScanning)
                    }
                }
            } else {
                ListHeader(entries: entries)
                Divider()
                if entries.isEmpty {
                    emptyState.frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List(selection: $model.selection) {
                        if let banner = ViewBanner(view: model.sidebar ?? .all) {
                            banner.listRowSeparator(.hidden).selectionDisabled()
                        }
                        if !fixable.isEmpty {
                            Section {
                                ForEach(split.groups.filter(\.isFixable)) { ComponentGroupRow(group: $0).tag($0.id) }
                                ForEach(split.rows.filter(\.isFixable)) { CVERow(entry: $0).tag($0.id) }
                            } header: {
                                SectionTitle(title: "Fixable now", count: fixable.count)
                            }
                        }
                        if !waiting.isEmpty {
                            Section {
                                ForEach(split.groups.filter { !$0.isFixable }) {
                                    ComponentGroupRow(group: $0).tag($0.id)
                                }
                                ForEach(split.rows.filter { !$0.isFixable }) { CVERow(entry: $0).tag($0.id) }
                            } header: {
                                SectionTitle(title: "No fix yet", count: waiting.count)
                            } footer: {
                                Text(
                                    "CVEs marked No fix yet can't be ticked: no update that fixes them is in Homebrew, the App Store or Apple Software Update. Each scan checks again."
                                )
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(nil)
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.top, 4)
                            }
                        }
                    }
                    .listStyle(.inset)
                    .onChange(of: model.selection) {
                        // A group row opens its app's Chromium page, which lists the CVEs one by one.
                        if let group = model.selection.first(where: { $0.hasPrefix(ComponentGroup.prefix) }) {
                            model.sidebar = .item(String(group.dropFirst(ComponentGroup.prefix.count)))
                        }
                    }
                }
                if !model.ticked.isEmpty { SelectionBar() }
            }
        }
        .frame(minWidth: 360)
    }

    @ViewBuilder private var emptyState: some View {
        if !model.search.trimmingCharacters(in: .whitespaces).isEmpty {
            ContentUnavailableView.search(text: model.search)
        } else if model.filtersActive {
            ContentUnavailableView {
                Label("No CVEs match the filters", systemImage: "line.3.horizontal.decrease.circle")
            } actions: {
                Button("Clear Filters") { model.clearFilters() }
            }
        } else if model.hiddenUnfixedCount > 0 && model.sidebar != .fixable {
            let n = model.hiddenUnfixedCount
            ContentUnavailableView(
                "Nothing to patch", systemImage: "checkmark.shield",
                description: Text(
                    "No fixable CVEs here. \(n) CVE\(n == 1 ? "" : "s") with no fix yet \(n == 1 ? "is" : "are") hidden (Settings › Display)."
                ))
        } else {
            ContentUnavailableView(
                emptyTitle, systemImage: "checkmark.shield",
                description: Text("No CVEs at the chosen severity levels belong here."))
        }
    }

    private var emptyTitle: String {
        switch model.sidebar ?? .all {
        case .attention: "Nothing needs attention"
        case .fixable: "Nothing to update"
        case .exploited: "Nothing exploited"
        case .overview, .all, .item, .audit, .network, .history: "No CVEs"
        }
    }
}

/// Select all fixable, and how the list is sorted.
private struct ListHeader: View {
    @EnvironmentObject var model: AppModel
    var entries: [CVEEntry]

    var body: some View {
        let keys = Set(entries.flatMap(\.fixes).map(\.key))
        let allOn = !keys.isEmpty && keys.isSubset(of: model.ticked)
        HStack(spacing: 8) {
            if !model.isRemote {
                Toggle(
                    "Select all fixable",
                    isOn: Binding(get: { allOn }, set: { model.setAllVisible($0) })
                )
                .toggleStyle(.checkbox)
                .disabled(keys.isEmpty)
                .help("Tick every update for the CVEs listed")
            }
            if model.hiddenUnfixedCount > 0 {
                Text("· \(model.hiddenUnfixedCount) with no fix hidden")
                    .foregroundStyle(.secondary)
                    .help("Show them with Settings › Display › Show CVEs with no fix yet")
            }
            Spacer()
            Text("Sorted by \(model.order.rawValue.lowercased())").foregroundStyle(.secondary)
        }
        .font(.callout)
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
    }
}

private struct SectionTitle: View {
    var title: String
    var count: Int

    var body: some View {
        HStack(spacing: 6) {
            Text(title)
            Text("\(count)").foregroundStyle(.secondary)
        }
    }
}

/// What a view lists and why, above its CVEs.
private struct ViewBanner: View {
    var title: String
    var text: String
    var systemImage: String
    var tint: Color

    init?(view: SidebarItem) {
        switch view {
        case .attention:
            title = "Critical, or being exploited"
            text =
                "CVEs scored Critical, plus any on CISA's Known Exploited Vulnerabilities list or with at least a 10% chance of being exploited in the next 30 days (EPSS). Deal with these first."
            systemImage = "exclamationmark"
            tint = .red
        case .fixable:
            title = "Updates are available"
            text =
                "A newer version that fixes each of these is in Homebrew, the App Store or Apple Software Update. Tick the ones you want and choose Update."
            systemImage = "arrow.up"
            tint = .accentColor
        case .exploited:
            title = "Known exploited (CISA KEV)"
            text =
                "CISA has evidence these are being used in real attacks. D-Patch downloads CISA's public list, so nothing about this Mac is sent."
            systemImage = "flame.fill"
            tint = .orange
        case .overview, .all, .item, .audit, .network, .history:
            return nil
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: systemImage)
                .font(.caption.weight(.bold))
                .foregroundStyle(.white)
                .frame(width: 22, height: 22)
                .background(tint, in: RoundedRectangle(cornerRadius: 6))
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.callout.weight(.semibold))
                Text(text).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
        .padding(.vertical, 4)
    }
}

/// One CVE: its tick box (for the updates that fix it), the affected software or CVE ID, KEV,
/// severity, and the fix or No fix yet.
struct CVERow: View {
    @EnvironmentObject var model: AppModel
    let entry: CVEEntry

    var body: some View {
        let packageView: InventoryItem? = {
            if case .item(let key)? = model.sidebar { return entry.items.first { $0.key == key } }
            return nil
        }()
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            if !model.isRemote {
                Toggle(
                    "", isOn: Binding(get: { model.isTicked(entry) }, set: { model.setTicked(entry, $0) })
                )
                .toggleStyle(.checkbox)
                .labelsHidden()
                .disabled(!entry.isFixable)
                .help(entry.isFixable ? "Include the update for \(entry.id)" : "No fix published yet")
            }
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Group {
                        if packageView != nil {
                            Text(entry.id).font(.body.monospaced())
                        } else {
                            Text(entry.items.count == 1 ? entry.items[0].nameAndVersion : entry.itemNames)
                        }
                    }
                    .fontWeight(.semibold)
                    .lineLimit(1)
                    Spacer(minLength: 6)
                    if entry.isExploited {
                        ExploitedBadge(short: true)
                    } else if let e = entry.epss, e.isLikely {
                        LikelyExploitedBadge(likelihood: e, short: true)
                    }
                    SeverityCapsule(severity: entry.cve.severity, score: entry.cve.score)
                }
                HStack(spacing: 8) {
                    Group {
                        if let item = packageView {
                            let others = entry.items.filter { $0.key != item.key }
                            Text(
                                others.isEmpty
                                    ? entry.databases.map(\.source.name).joined(separator: " · ")
                                    : "also affects \(others.map(\.nameAndVersion).joined(separator: ", "))")
                        } else {
                            Text(entry.id).font(.callout.monospaced())
                        }
                    }
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    Spacer(minLength: 6)
                    // On a package's page, its own update, not another affected item's.
                    if let fix = packageView.flatMap({ item in entry.findings.first { $0.item.key == item.key }?.fix })
                        ?? entry.fixes.first
                    {
                        FixCapsule(fix: fix)
                    } else {
                        NoFixCapsule()
                    }
                }
            }
        }
        .padding(.vertical, 4)
    }
}

/// The Chromium CVEs inside one app, as one row: how many, how many exploited, the worst, and
/// the app update that fixes them. Selecting it opens the app's Chromium page.
private struct ComponentGroupRow: View {
    @EnvironmentObject var model: AppModel
    let group: ComponentGroup

    var body: some View {
        let keys = group.fixes.map(\.key)
        let n = group.entries.count
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            if !model.isRemote {
                Toggle(
                    "",
                    isOn: Binding(
                        get: { !keys.isEmpty && keys.allSatisfy(model.ticked.contains) },
                        set: { on in for fix in group.fixes { model.setTicked(fix, on) } })
                )
                .toggleStyle(.checkbox)
                .labelsHidden()
                .disabled(!group.isFixable)
                .help(group.isFixable ? "Include the update for \(group.item.updateName)" : "No fix published yet")
            }
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Label(group.item.name, systemImage: "shippingbox").fontWeight(.semibold).lineLimit(1)
                    Spacer(minLength: 6)
                    if group.exploited > 0 { ExploitedBadge(short: true) }
                    SeverityCapsule(severity: group.top.severity, score: group.top.score)
                }
                HStack(spacing: 8) {
                    Text(
                        "\(n) CVE\(n == 1 ? "" : "s")"
                            + (group.exploited > 0 ? ", \(group.exploited) exploited" : "")
                            + (group.item.component?.via.map { " · \($0)" } ?? "")
                    )
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    Spacer(minLength: 6)
                    if let fix = group.fixes.first { FixCapsule(fix: fix) } else { NoFixCapsule() }
                }
                if n > 1, let note = group.item.component?.countNote {
                    Label(note, systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(.vertical, 4)
        .help("Show each CVE in \(group.item.name)")
    }
}

/// The ticked updates' count, Deselect All and Update, at the foot of the list.
private struct SelectionBar: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let n = model.ticked.count
        let hidden = model.hiddenTickedCount
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 10) {
                Text("\(n) selected for update" + (hidden > 0 ? " (\(hidden) not shown)" : ""))
                    .fontWeight(.medium)
                    .help(
                        hidden > 0
                            ? "Some ticked updates are for CVEs this view or the filters hide; Update still includes them."
                            : "")
                Spacer()
                Button("Deselect All") { model.ticked.removeAll() }.buttonStyle(.link)
                Button(n == 1 ? "Update 1 Item" : "Update \(n) Items") { model.updateTicked() }
                    .buttonStyle(.borderedProminent)
            }
            .font(.callout)
            .padding(.horizontal, 14)
            .padding(.vertical, 9)
            .background(.bar)
        }
    }
}

/// A package's page: its icon, name, version and source, a summary, and its update.
private struct PackageHeader: View {
    @EnvironmentObject var model: AppModel
    var package: PackageSummary

    var body: some View {
        let item = package.item
        let found = model.shown.filter { $0.item.key == item.key }
        let fixes = found.compactMap(\.fix)
        // The update button or No fix tag goes under the summary, not beside it, so the header fits
        // the list column however narrow it gets when a CVE is selected.
        HStack(alignment: .top, spacing: 14) {
            PackageIcon(item: item).frame(width: 44, height: 44)
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(item.name).font(.title2.weight(.bold)).lineLimit(1).truncationMode(.tail)
                        .layoutPriority(1)
                    Text(item.version).font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                    Text(item.sourceName)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                        .fixedSize()
                }
                Text(summary(found))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if Set(found.map(\.cve.id)).count > 1, let note = item.component?.countNote {
                    Label(note, systemImage: "info.circle")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 8) {
                    if let fix = fixes.first {
                        Button("Update \(item.updateName)…") { model.update(found) }
                            .buttonStyle(.borderedProminent)
                            .help(fix.summary)
                        FixCapsule(fix: fix)
                    } else {
                        NoFixCapsule(text: noUpdateText(item))
                    }
                }
                .padding(.top, 2)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .background(.background.secondary)
    }

    private func summary(_ found: [Finding]) -> String {
        let n = Set(found.map(\.cve.id)).count
        var s = "\(n) CVE\(n == 1 ? "" : "s")"
        if let top = found.max(by: { ($0.cve.severity, $0.cve.score) < ($1.cve.severity, $1.cve.score) }) {
            s +=
                top.cve.severity == .unscored
                ? ", none scored yet" : ", highest \(top.cve.severity.label) \(String(format: "%.1f", top.cve.score))"
        }
        s += "."
        if let path = package.item.path { s += " Installed at \(path)." }
        return s
    }

    private func noUpdateText(_ item: InventoryItem) -> String {
        switch item.kind {
        case .formula, .cask: "No newer version in Homebrew yet"
        case .macos: "No fixing update from Apple yet"
        case .component: "No newer version of \(item.component?.hostName ?? "the app") yet"
        case .app:
            item.caskToken != nil
                ? "No newer version in Homebrew yet"
                : item.isAppStore ? "No fixed version in the App Store yet" : "No fixed version available yet"
        }
    }
}

/// An app's own icon; a box for Homebrew; the Apple logo for macOS.
struct PackageIcon: View {
    var item: InventoryItem

    var body: some View {
        Group {
            if let path = item.path {
                Image(nsImage: NSWorkspace.shared.icon(forFile: path)).resizable().scaledToFit()
            } else {
                Image(systemName: item.kind == .macos ? "apple.logo" : "shippingbox")
                    .font(.system(size: 22))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(.background, in: RoundedRectangle(cornerRadius: 10))
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator))
            }
        }
    }
}
