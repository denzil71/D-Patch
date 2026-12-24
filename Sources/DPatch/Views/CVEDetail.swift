import AppKit
import SwiftUI

/// The right-hand column: the selected CVE, a summary of several, or a prompt to pick one.
struct DetailPane: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let selected = model.selectedEntries
        Group {
            if selected.count == 1 {
                ScrollView { CVEDetail(entry: selected[0]).padding(28) }
            } else if selected.count > 1 {
                ScrollView { MultiSelection(entries: selected).padding(28) }
            } else {
                ContentUnavailableView(
                    "No CVE selected", systemImage: "list.bullet.rectangle",
                    description: Text("Click a CVE to see its details."))
            }
        }
        .frame(minWidth: 380, maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// One CVE: its severity and databases, how to fix it for each affected item, its description,
/// details and references.
struct CVEDetail: View {
    @EnvironmentObject var model: AppModel
    let entry: CVEEntry

    var body: some View {
        let cve = entry.cve
        VStack(alignment: .leading, spacing: 20) {
            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        SeverityCapsule(severity: cve.severity, score: cve.score)
                        SourceBadges(records: entry.databases.filter { $0.source != .kev })
                        if entry.isExploited {
                            ExploitedBadge()
                        } else if let e = entry.epss, e.isLikely {
                            LikelyExploitedBadge(likelihood: e)
                        }
                    }
                    Text(cve.id)
                        .font(.system(size: 24, weight: .bold, design: .monospaced))
                        .textSelection(.enabled)
                    Text(byline).font(.callout).foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                HStack(spacing: 8) {
                    if let url = Self.nvdURL(cve.id) {
                        Link("Open in NVD", destination: url).help(url.absoluteString)
                    }
                    Menu {
                        Button("Copy CVE ID") { Self.copy(cve.id) }
                        let fixes = entry.fixes
                        if !fixes.isEmpty {
                            Button(fixes.count == 1 ? "Copy Update Command" : "Copy Update Commands") {
                                Self.copy(fixes.map { ScriptGenerator.command(for: $0) }.joined(separator: "\n"))
                            }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .help("More actions")
                }
            }

            ForEach(entry.findings, id: \.id) { FixBox(finding: $0, showItem: entry.findings.count > 1) }

            VStack(alignment: .leading, spacing: 6) {
                Text("Overview").font(.headline)
                Text(cve.summary.isEmpty ? "No description published." : cve.summary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()
            detailsGrid(cve)
                .textSelection(.enabled)

            if !cve.references.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 6) {
                    Text("References").font(.headline)
                    ForEach(Array(cve.references.enumerated()), id: \.offset) { _, ref in
                        if let url = URL(string: ref) {
                            // Text with a link rather than Link: a wrapped Link centres its lines.
                            Text(Self.link(ref, to: url))
                                .multilineTextAlignment(.leading)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .help(ref)
                        }
                    }
                }
            }
        }
        .frame(maxWidth: 760, alignment: .leading)
    }

    private var byline: String {
        let items = entry.items.map(\.nameAndVersion).joined(separator: ", ")
        return "\(items) · published \(entry.cve.published.formatted(date: .long, time: .omitted))"
    }

    /// Severity, likelihood, dates, what it affects and the databases listing it.
    private func detailsGrid(_ cve: CVERecord) -> some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 8) {
            row("Severity") {
                Text(
                    cve.severity == .unscored
                        ? "Not scored yet by NVD, CISA or the vendor"
                        : "\(cve.severity.label) — CVSS \(String(format: "%.1f", cve.score))")
            }
            if !cve.vector.isEmpty {
                row("Vector") {
                    Text(cve.vector).font(.callout.monospaced()).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if let e = entry.epss {
                row("Exploit likelihood") {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(e.percent) chance of being exploited in the next 30 days")
                            .foregroundStyle(e.isLikely ? Color.orange : .primary)
                        Text(
                            "EPSS score, \(e.rank)\(Self.epssDate(e.date)). [About EPSS](https://www.first.org/epss/)"
                        )
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    }
                }
            }
            row("Published") { Text(cve.published.formatted(date: .long, time: .shortened)) }
            if !model.isRemote,
                let seen = entry.findings.compactMap({ model.history.firstSeen(cve: cve.id, item: $0.item.key) })
                    .min()
            {
                row("First seen") {
                    let days = max(0, Calendar.current.dateComponents([.day], from: seen, to: Date()).day ?? 0)
                    Text(
                        "\(seen.formatted(date: .long, time: .omitted)) (\(days == 0 ? "today" : HistoryView.days(days) + " ago"))"
                    )
                }
            }
            row("Affects") {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(entry.findings, id: \.id) { f in
                        Text(f.item.nameAndVersion + (f.item.path.map { " — \($0)" } ?? ""))
                    }
                }
            }
            row("Fixed in") {
                Text(Array(Set(entry.findings.map(\.fixedIn))).sorted().joined(separator: "; "))
            }
            row("Databases") {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(entry.databases, id: \.self) { DatabaseLine(cveID: cve.id, record: $0) }
                }
            }
        }
    }

    private func row<V: View>(_ label: String, @ViewBuilder _ value: () -> V) -> some View {
        GridRow {
            Text(label).foregroundStyle(.secondary).gridColumnAlignment(.leading)
            value()
        }
    }

    /// Text that opens `url` when clicked, in the link colour.
    static func link(_ text: String, to url: URL) -> AttributedString {
        var a = AttributedString(text)
        a.link = url
        return a
    }

    static func nvdURL(_ id: String) -> URL? { URL(string: "https://nvd.nist.gov/vuln/detail/\(id)") }

    /// ", 12 December 2026" from EPSS's "2026-12-12"; empty if it can't be read.
    static func epssDate(_ day: String) -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        f.locale = Locale(identifier: "en_US_POSIX")
        guard let date = f.date(from: day) else { return "" }
        return ", \(date.formatted(date: .long, time: .omitted))"
    }

    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

/// How to fix a CVE for one affected item: the update and Include in update, or why there's none.
private struct FixBox: View {
    @EnvironmentObject var model: AppModel
    let finding: Finding
    /// Name the item when the CVE affects several.
    var showItem: Bool

    var body: some View {
        let fix = finding.fix
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: fix == nil ? "clock" : "arrow.up.circle")
                .font(.title2)
                .foregroundStyle(fix == nil ? Color.secondary : Color.accentColor)
            VStack(alignment: .leading, spacing: 4) {
                Text((showItem ? "\(finding.item.name): " : "") + (fix == nil ? "No fix yet" : "Update available"))
                    .fontWeight(.semibold)
                Text(
                    LocalizedStringKey(
                        (model.isRemote ? fix?.remoteExplanation : fix?.explanation) ?? finding.noFixExplanation)
                )
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                if let component = finding.item.component {
                    Label(component.explanation, systemImage: "shippingbox")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 2)
                }
                if let fix {
                    if let notes = fix.notesLink {
                        Link(notes.title, destination: notes.url).font(.callout)
                    }
                    if !model.isRemote {
                        Toggle(
                            "Include in update",
                            isOn: Binding(get: { model.ticked.contains(fix.key) }, set: { model.setTicked(fix, $0) })
                        )
                        .toggleStyle(.checkbox)
                        .padding(.top, 6)
                    }
                }
            }
            Spacer(minLength: 8)
            VStack(alignment: .trailing, spacing: 2) {
                Text("Installed → Fixed in").font(.caption).foregroundStyle(.secondary)
                Text(
                    "\(fix == nil ? finding.item.version : finding.item.updateFromVersion) → \(fix.map { FixResolver.plain($0.toVersion) } ?? finding.fixedIn)"
                )
                .font(.callout.monospaced())
                .multilineTextAlignment(.trailing)
                Text(fix.map { "via \($0.sourceName)" } ?? finding.item.sourceName)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            fix == nil ? Color.secondary.opacity(0.08) : Color.accentColor.opacity(0.09),
            in: RoundedRectangle(cornerRadius: 12)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(fix == nil ? Color.secondary.opacity(0.15) : Color.accentColor.opacity(0.3), lineWidth: 0.5))
    }
}

/// Several CVEs selected: what they add up to, ticking their updates, and cards (up to five) or
/// counts by severity, fix status and software.
struct MultiSelection: View {
    @EnvironmentObject var model: AppModel
    let entries: [CVEEntry]
    @State private var confirmOpen = false

    var body: some View {
        let fixable = entries.filter(\.isFixable)
        let exploited = entries.filter(\.isExploited).count
        let top = entries.max { ($0.cve.severity, $0.cve.score) < ($1.cve.severity, $1.cve.score) }
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 6) {
                Text("\(entries.count) CVEs selected").font(.title2.weight(.bold))
                Text(summary(top: top, exploited: exploited, fixable: fixable.count))
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 8) {
                if !model.isRemote {
                    Button {
                        for e in fixable { model.setTicked(e, true) }
                    } label: {
                        Label(
                            fixable.isEmpty ? "Nothing to Update" : "Include \(fixable.count) Fixable in Update",
                            systemImage: "arrow.up")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(fixable.isEmpty || fixable.allSatisfy(model.isTicked))
                }
                Button("Copy CVE IDs") { CVEDetail.copy(entries.map(\.id).joined(separator: "\n")) }
                Button(entries.count > 10 ? "Open \(entries.count) in NVD…" : "Open in NVD") {
                    if entries.count > 10 { confirmOpen = true } else { openAll() }
                }
            }
            if entries.count <= 5 {
                VStack(spacing: 8) {
                    ForEach(entries) { e in
                        Button {
                            model.selection = [e.id]
                        } label: {
                            Card(entry: e)
                        }
                        .buttonStyle(.plain)
                    }
                }
            } else {
                HStack(alignment: .top, spacing: 14) {
                    Panel(title: "By severity") {
                        ForEach(Severity.allCases.reversed(), id: \.self) { level in
                            let n = entries.filter { $0.cve.severity == level }.count
                            if n > 0 { Bar(label: level.label, color: level.color, count: n, of: entries.count) }
                        }
                    }
                    Panel(title: "Fix status") {
                        CountRow(label: "Fixable now", systemImage: "arrow.up.circle.fill", count: fixable.count)
                        CountRow(label: "No fix yet", systemImage: "clock", count: entries.count - fixable.count)
                    }
                }
                Panel(title: "By software") {
                    ForEach(bySoftware, id: \.name) { s in
                        HStack {
                            Text(s.name).lineLimit(1)
                            Spacer()
                            Text("×\(s.count)").monospacedDigit().foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Text(
                "⌘-click to add or remove CVEs, ⇧-click to select a range. Selecting doesn't tick anything for update."
            )
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .frame(maxWidth: 760, alignment: .leading)
        .confirmationDialog(
            "Open \(entries.count) CVEs in NVD?", isPresented: $confirmOpen
        ) {
            Button("Open \(entries.count) Pages") { openAll() }
        } message: {
            Text("Each opens in its own browser tab.")
        }
    }

    /// How many of the selected CVEs affect each item, most first.
    private var bySoftware: [(name: String, count: Int)] {
        var counts: [String: (name: String, count: Int)] = [:]
        for item in entries.flatMap(\.items) {
            counts[item.key, default: (item.name, 0)].count += 1
        }
        return counts.values.sorted { a, b in a.count == b.count ? a.name < b.name : a.count > b.count }
    }

    private func summary(top: CVEEntry?, exploited: Int, fixable: Int) -> String {
        var parts: [String] = []
        if let t = top?.cve {
            parts.append(
                t.severity == .unscored
                    ? "None scored yet" : "Highest: \(t.severity.label) \(String(format: "%.1f", t.score))")
        }
        if exploited > 0 { parts.append("\(exploited) exploited") }
        parts.append("\(fixable) of \(entries.count) fixable")
        return parts.joined(separator: " · ")
    }

    private func openAll() {
        for e in entries { if let url = CVEDetail.nvdURL(e.id) { NSWorkspace.shared.open(url) } }
    }

    private struct Card: View {
        let entry: CVEEntry

        var body: some View {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(entry.id).font(.body.monospaced().weight(.semibold))
                        SeverityCapsule(severity: entry.cve.severity, score: entry.cve.score)
                        if entry.isExploited { ExploitedBadge() }
                    }
                    Text(
                        "\(entry.items.map(\.nameAndVersion).joined(separator: ", ")) · \(entry.findings[0].fixedInPhrase)"
                    )
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                }
                Spacer(minLength: 8)
                if let fix = entry.fixes.first { FixCapsule(fix: fix) } else { NoFixCapsule() }
                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
            }
            .padding(12)
            .background(.background, in: RoundedRectangle(cornerRadius: 11))
            .overlay(RoundedRectangle(cornerRadius: 11).stroke(.separator))
            .contentShape(Rectangle())
        }
    }

    private struct Panel<Content: View>: View {
        var title: String
        @ViewBuilder var content: Content

        var body: some View {
            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.headline)
                VStack(alignment: .leading, spacing: 8) { content }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.background, in: RoundedRectangle(cornerRadius: 11))
                    .overlay(RoundedRectangle(cornerRadius: 11).stroke(.separator))
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private struct Bar: View {
        var label: String
        var color: Color
        var count: Int
        var of: Int

        var body: some View {
            HStack(spacing: 10) {
                Circle().fill(color).frame(width: 9, height: 9)
                Text(label).frame(width: 70, alignment: .leading)
                GeometryReader { g in
                    Capsule().fill(.quaternary)
                        .overlay(alignment: .leading) {
                            Capsule().fill(color).frame(
                                width: max(4, g.size.width * CGFloat(count) / CGFloat(max(of, 1))))
                        }
                }
                .frame(height: 6)
                Text("\(count)").monospacedDigit().foregroundStyle(.secondary).frame(width: 28, alignment: .trailing)
            }
        }
    }

    private struct CountRow: View {
        var label: String
        var systemImage: String
        var count: Int

        var body: some View {
            HStack {
                Label(label, systemImage: systemImage)
                Spacer()
                Text("\(count)").monospacedDigit().foregroundStyle(.secondary)
            }
        }
    }
}
