import SwiftUI

/// The home screen: a headline, what needs attention, the updates ready to install, CVEs by
/// severity, and how scanning is set up.
struct OverviewView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                if !model.macOSUpdates.isEmpty {
                    MacOSUpdatesBanner(updates: model.macOSUpdates)
                        .clipShape(RoundedRectangle(cornerRadius: 11))
                }
                Hero()
                if !model.isRemote { SharedWithNote() }
                if model.result != nil {
                    NeedsAttention()
                    ReadyToUpdate()
                    BySeverity()
                }
                ThisMac()
                Scanning()
            }
            .padding(.horizontal, 32)
            .padding(.vertical, 24)
            .frame(maxWidth: 760)
            .frame(maxWidth: .infinity)
        }
        .background(.background.secondary)
    }
}

/// The headline, the sentence under it, and Update / Scan Now.
private struct Hero: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let updates = model.availableUpdates
        let summary = OverviewSummary(entries: model.entries, updates: updates.count)
        VStack(spacing: 10) {
            Image(systemName: icon(summary.tone))
                .font(.system(size: 34, weight: .light))
                .foregroundStyle(color(summary.tone))
                .frame(width: 64, height: 64)
                .background(.background, in: RoundedRectangle(cornerRadius: 15))
                .overlay(RoundedRectangle(cornerRadius: 15).stroke(.separator, lineWidth: 0.5))
                .shadow(color: .black.opacity(0.08), radius: 4, y: 2)
            if model.result == nil {
                Text("Not scanned yet").font(.title2.weight(.bold))
                Text(
                    "D-Patch checks the software on this Mac against known CVEs and lists the ones that affect it, with the update that fixes each one where there is one."
                )
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            } else {
                Text(summary.headline).font(.title2.weight(.bold)).multilineTextAlignment(.center)
                Text(summary.detail)
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: 480)
                if model.hiddenUnfixedCount > 0 {
                    Text(
                        "\(model.hiddenUnfixedCount) more with no fix yet \(model.hiddenUnfixedCount == 1 ? "is" : "are") hidden (Settings › Display)."
                    )
                    .font(.callout)
                    .foregroundStyle(.secondary)
                }
                // Progress from History: what's been fixed lately, and how quickly.
                let fixed = model.isRemote ? [] : model.history.fixed(inLast: 30)
                if !fixed.isEmpty {
                    Button {
                        model.sidebar = .history
                    } label: {
                        Label(
                            "Fixed in the last 30 days: \(fixed.count)"
                                + (ScanHistory.medianDays(fixed).map {
                                    ", typically within \(HistoryView.days(max($0, 1)))"
                                } ?? ""),
                            systemImage: "checkmark.circle")
                    }
                    .buttonStyle(.link)
                    .font(.callout)
                    .help("Show History")
                }
            }
            HStack(spacing: 10) {
                if !model.isRemote {
                    if !updates.isEmpty {
                        Button(updates.count == 1 ? "Update 1 Item…" : "Update \(updates.count) Items…") {
                            model.update(updates.flatMap(\.findings))
                        }
                        .buttonStyle(.borderedProminent)
                        .help("Install every available update")
                    }
                    Button(model.isScanning ? "Scanning…" : "Scan Now") { model.scan() }
                        .disabled(model.isScanning)
                    Button(model.isAuditing ? "Auditing…" : "Audit This Mac…") { model.runAudit() }
                        .disabled(model.isAuditing)
                        .help("Check how this Mac is set up (⇧⌘A)")
                }
            }
            .controlSize(.large)
            .padding(.top, 6)
            if model.isScanning {
                Text(model.status).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 8)
    }

    private func icon(_ tone: OverviewSummary.Tone) -> String {
        if model.result == nil { return "shield" }
        switch tone {
        case .critical: return "exclamationmark.shield"
        case .warning: return "shield.lefthalf.filled"
        case .clear: return "checkmark.shield"
        }
    }

    private func color(_ tone: OverviewSummary.Tone) -> Color {
        if model.result == nil { return .secondary }
        switch tone {
        case .critical: return .red
        case .warning: return .orange
        case .clear: return .green
        }
    }
}

/// The CVEs to deal with first: Critical, or being exploited. Five at most, then a link to the rest.
private struct NeedsAttention: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let list = CVEEntry.sorted(model.entries.filter(\.needsAttention), by: .severity)
        if !list.isEmpty {
            OverviewSection(title: "Needs attention", trailing: list.count > 5 ? "Show All \(list.count)" : nil) {
                model.sidebar = .attention
            } content: {
                ForEach(Array(list.prefix(5).enumerated()), id: \.element.id) { index, entry in
                    if index > 0 { Divider() }
                    Button {
                        model.show(entry, in: .attention)
                    } label: {
                        HStack(spacing: 12) {
                            SeverityCapsule(severity: entry.cve.severity, score: entry.cve.score)
                                .frame(width: 96, alignment: .leading)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.items.count == 1 ? entry.items[0].nameAndVersion : entry.itemNames)
                                    .fontWeight(.medium)
                                    .lineLimit(1)
                                Text(
                                    entry.id
                                        + (entry.isExploited
                                            ? " · being exploited in the wild (CISA KEV)"
                                            : entry.epss.map {
                                                $0.isLikely ? " · \($0.percent) likely to be exploited (EPSS)" : ""
                                            } ?? "")
                                )
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            }
                            Spacer(minLength: 8)
                            if let fix = entry.fixes.first { FixCapsule(fix: fix) } else { NoFixCapsule() }
                            Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                        }
                        .padding(.vertical, 10)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("Show \(entry.id)")
                }
            }
        }
    }
}

/// Each update that can be installed now, with a tick box, and Update for the ticked ones.
private struct ReadyToUpdate: View {
    @EnvironmentObject var model: AppModel
    @AppStorage("rescanAfterUpdate") private var rescan = true

    var body: some View {
        let updates = model.availableUpdates
        if !updates.isEmpty {
            let ticked = updates.filter { model.ticked.contains($0.id) }.count
            OverviewSection(
                title: "Ready to update",
                trailing: ticked == updates.count ? "Deselect All" : "Select All",
                trailingNote: "\(ticked) of \(updates.count) selected"
            ) {
                let on = ticked != updates.count
                for u in updates { model.setTicked(u.fix, on) }
            } content: {
                ForEach(Array(updates.enumerated()), id: \.element.id) { index, u in
                    if index > 0 { Divider() }
                    Toggle(
                        isOn: Binding(get: { model.ticked.contains(u.id) }, set: { model.setTicked(u.fix, $0) })
                    ) {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(u.item.updateName).fontWeight(.medium).lineLimit(1)
                                Text(detail(u)).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                            }
                            Spacer(minLength: 8)
                            if u.fixesExploited { ExploitedBadge(short: true) }
                            SeverityCapsule(severity: u.top.severity, score: u.top.score)
                        }
                        .padding(.leading, 4)
                    }
                    .toggleStyle(.checkbox)
                    .disabled(model.isRemote)
                    .padding(.vertical, 10)
                }
                Divider()
                if !model.isRemote {
                    HStack(spacing: 12) {
                        Text(
                            "Updates run in a terminal inside D-Patch, so you can follow them and answer password prompts."
                                + (rescan ? " D-Patch scans again when they finish." : "")
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 8)
                        Button(ticked == 1 ? "Update 1 Item" : "Update \(ticked) Items") { model.updateTicked() }
                            .buttonStyle(.borderedProminent)
                            .disabled(ticked == 0)
                    }
                    .padding(.vertical, 10)
                }
            }
        }
    }

    /// "3.14.10 → 3.14.11 · Homebrew · fixes CVE-2026-119170 and 2 more".
    private func detail(_ u: AvailableUpdate) -> String {
        let ids = u.cveIDs
        let fixes = ids.count == 1 ? "fixes \(ids[0])" : "fixes \(ids[0]) and \(ids.count - 1) more"
        let source = u.fix.sourceName.replacingOccurrences(of: "the ", with: "")
        return "\(u.item.updateFromVersion) → \(FixResolver.plain(u.fix.toVersion)) · \(source) · \(fixes)"
    }
}

/// How many CVEs at each level, as bars; each opens All CVEs at that level.
private struct BySeverity: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let entries = model.entries
        let levels = Severity.allCases.reversed().filter { level in entries.contains { $0.cve.severity == level } }
        let most = levels.map { level in entries.filter { $0.cve.severity == level }.count }.max() ?? 1
        if !levels.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                OverviewSection(title: "By severity") {
                    ForEach(Array(levels.enumerated()), id: \.element) { index, level in
                        let n = entries.filter { $0.cve.severity == level }.count
                        if index > 0 { Divider() }
                        Button {
                            model.showLevel(level)
                        } label: {
                            HStack(spacing: 12) {
                                Circle().fill(level.color).frame(width: 9, height: 9)
                                Text(level.label)
                                Spacer()
                                Capsule().fill(.quaternary).frame(width: 180, height: 6)
                                    .overlay(alignment: .leading) {
                                        Capsule().fill(level.color)
                                            .frame(width: max(5, 180 * CGFloat(n) / CGFloat(max(most, 1))))
                                    }
                                Text("\(n)").monospacedDigit().foregroundStyle(.secondary)
                                    .frame(width: 32, alignment: .trailing)
                                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                            }
                            .padding(.vertical, 9)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help("Show \(level.label.lowercased()) CVEs")
                    }
                }
                let matches = model.shown.count
                if matches > entries.count {
                    Text(
                        "\(matches) matches in all: some CVEs affect more than one installed item, so each is counted once here."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                }
            }
        }
    }
}

/// The security audit: an invitation before the first one, then its top recommendations.
private struct ThisMac: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        if let audit = model.audit, !model.isAuditing {
            let top = audit.active(ignoring: model.ignored).filter(\.status.isRecommendation).sorted {
                $0.status < $1.status
            }
            OverviewSection(
                title: "This Mac",
                trailingNote: "Audited \(audit.ranAt.formatted(date: .abbreviated, time: .shortened))"
            ) {
                ForEach(Array(top.prefix(3).enumerated()), id: \.element.id) { index, r in
                    if index > 0 { Divider() }
                    Button {
                        model.sidebar = .audit
                        model.auditSelection = r.id
                    } label: {
                        HStack(spacing: 12) {
                            Image(
                                systemName: r.status == .recommended
                                    ? "exclamationmark.circle.fill" : "info.circle.fill"
                            )
                            .foregroundStyle(r.status == .recommended ? Color.orange : Color.accentColor)
                            Text(r.title).fontWeight(.medium).lineLimit(1)
                            Spacer(minLength: 8)
                            Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                        }
                        .padding(.vertical, 10)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                if !top.isEmpty { Divider() }
                HStack(spacing: 12) {
                    let summary = audit.summary(ignoring: model.ignored)
                    Text((top.isEmpty ? "Nothing to change. \(summary)" : summary) + pqNote(audit))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    Button("Show Audit") { model.sidebar = .audit }
                }
                .padding(.vertical, 10)
            }
        } else {
            OverviewSection(title: "This Mac") {
                HStack(spacing: 14) {
                    Image(systemName: "checkmark.shield")
                        .font(.title2)
                        .foregroundStyle(Color.accentColor)
                        .frame(width: 36, height: 36)
                        .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 9))
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Check how this Mac is set up").fontWeight(.semibold)
                        Text(
                            "FileVault, the firewall, Gatekeeper, end-of-life software, apps that aren't notarized and more. Read-only, about 15 seconds."
                        )
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    if !model.isRemote {
                        Button(model.isAuditing ? "Auditing…" : "Audit This Mac…") { model.runAudit() }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.isAuditing)
                    }
                }
                .padding(.vertical, 12)
            }
        }
    }
}

/// " · post-quantum ready" when every post-quantum check passed.
private func pqNote(_ audit: AuditReport) -> String {
    let pq = audit.results.filter { $0.group == .postQuantum }
    return !pq.isEmpty && pq.allSatisfy { $0.status == .passed } ? " · post-quantum ready" : ""
}

/// When scans run and what they check against, with a way into Settings.
private struct Scanning: View {
    @EnvironmentObject var model: AppModel
    @AppStorage("autoscanEnabled") private var autoscanEnabled = false
    @AppStorage("autoscanHour") private var hour = 9
    @AppStorage("autoscanMinute") private var minute = 0

    var body: some View {
        OverviewSection(title: "Scanning") {
            HStack {
                Text("Scan automatically every day")
                Spacer()
                Text(autoscanEnabled ? time : "Off").monospacedDigit().foregroundStyle(.secondary)
            }
            .padding(.vertical, 9)
            Divider()
            HStack {
                Text("Checked against")
                Spacer()
                Text(sources).foregroundStyle(.secondary)
            }
            .padding(.vertical, 9)
            Divider()
            HStack {
                Spacer()
                SettingsLink { Text("Change in Settings…") }
            }
            .padding(.vertical, 8)
        }
    }

    private var time: String {
        let date = Calendar.current.date(bySettingHour: hour, minute: minute, second: 0, of: Date()) ?? Date()
        return "at " + date.formatted(date: .omitted, time: .shortened)
    }

    /// "NVD · CISA KEV · last 90 days".
    private var sources: String {
        let names: [CVESource: String] = [.kev: "CISA KEV", .osv: "OSV.dev", .euvd: "EUVD"]
        let enabled = CVESource.optional.filter(Prefs.cveSources.contains).compactMap { names[$0] }
        let days = model.result?.lookbackDays ?? Prefs.lookbackDays
        return (["NVD"] + enabled + ["last \(days) days"]).joined(separator: " · ")
    }
}

/// A titled group of rows on a card, with an optional link or note at the right of the title.
private struct OverviewSection<Content: View>: View {
    var title: String
    var trailing: String?
    var trailingNote: String?
    var action: () -> Void = {}
    @ViewBuilder var content: Content

    init(
        title: String, trailing: String? = nil, trailingNote: String? = nil, action: @escaping () -> Void = {},
        @ViewBuilder content: () -> Content
    ) {
        self.title = title
        self.trailing = trailing
        self.trailingNote = trailingNote
        self.action = action
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(title).font(.headline)
                Spacer()
                if let trailingNote { Text(trailingNote).font(.callout).foregroundStyle(.secondary) }
                if let trailing { Button(trailing, action: action).buttonStyle(.link).font(.callout) }
            }
            .padding(.horizontal, 10)
            VStack(alignment: .leading, spacing: 0) { content }
                .padding(.horizontal, 14)
                .background(.background, in: RoundedRectangle(cornerRadius: 11))
                .overlay(RoundedRectangle(cornerRadius: 11).stroke(.separator, lineWidth: 0.5))
        }
    }
}
