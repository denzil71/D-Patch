import Charts
import SwiftUI

/// This Mac › History: how many CVEs were open over time, what was fixed and how quickly, and what's
/// been open longest (docs/plans/next-three.md).
struct HistoryView: View {
    @EnvironmentObject var model: AppModel
    /// The chart's scale: linear shows spikes at full size; log keeps a few critical CVEs readable
    /// beside hundreds of others. Remembered between launches.
    @AppStorage("historyLogScale") private var logScale = false

    var body: some View {
        let history = model.history
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                if history.points.isEmpty {
                    ContentUnavailableView {
                        Label("No history yet", systemImage: "chart.line.downtrend.xyaxis")
                    } description: {
                        Text(
                            "D-Patch records each scan from now on: when each CVE was first found, and when an update fixed it."
                        )
                    }
                } else {
                    summary(history)
                    chart(history)
                    fixedList(history)
                    openLongest(history)
                    footer(history)
                }
            }
            .padding(24)
            .frame(maxWidth: 900, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
    }

    // MARK: Sections

    private func summary(_ history: ScanHistory) -> some View {
        let fixed30 = history.fixed(inLast: 30)
        let open = history.open
        let median = ScanHistory.medianDays(fixed30)
        let longest = open.map { $0.daysOpen() }.max()
        return HStack(spacing: 12) {
            Tile(value: "\(Set(open.map(\.cve)).count)", label: "Open now")
            Tile(value: "\(fixed30.count)", label: "Fixed in the last 30 days", tint: .green)
            Tile(value: median.map(Self.days) ?? "–", label: "Typical time to fix")
            Tile(
                value: longest.map(Self.days) ?? "–", label: "Open longest",
                tint: (longest ?? 0) > 30 ? .orange : .primary)
        }
    }

    private func chart(_ history: ScanHistory) -> some View {
        let timeline = history.timeline
        let useLogScale = logScale
        // Offset log coordinates by one so zero CVEs stays visible at the baseline.
        let baseline = useLogScale ? 1 : 0
        let peak = timeline.map(\.open).max() ?? 0
        let ticks = [0] + sequence(first: 1) { $0 <= peak / 10 ? $0 * 10 : nil }
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Open CVEs").font(.headline)
                Spacer()
                Picker("Scale", selection: $logScale) {
                    Text("Linear").tag(false)
                    Text("Log").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .help(
                    "Log scale keeps a few critical CVEs readable beside many others; linear shows changes at their true size"
                )
            }
            // Every scan that changed anything, at its time, so a spike and its fix on one day both show.
            Chart(timeline, id: \.date) { p in
                AreaMark(
                    x: .value("Date", p.date),
                    yStart: .value("Baseline", baseline), yEnd: .value("CVEs", p.open + baseline)
                )
                .foregroundStyle(Color.accentColor.opacity(0.18))
                LineMark(x: .value("Date", p.date), y: .value("CVEs", p.open + baseline))
                    .foregroundStyle(by: .value("Series", "All open"))
                    .accessibilityValue("\(p.open)")
                LineMark(x: .value("Date", p.date), y: .value("CVEs", p.critical + baseline))
                    .foregroundStyle(by: .value("Series", "Critical"))
                    .accessibilityValue("\(p.critical)")
            }
            .chartYScale(domain: baseline...(max(1, peak) + baseline), type: useLogScale ? .log : .linear)
            .chartYAxis {
                if useLogScale {
                    AxisMarks(values: ticks.map { $0 + baseline }) { value in
                        AxisGridLine()
                        AxisValueLabel {
                            if let count = value.as(Int.self) {
                                Text(count - baseline, format: .number)
                            }
                        }
                    }
                } else {
                    AxisMarks()
                }
            }
            .chartForegroundStyleScale(["All open": Color.accentColor, "Critical": Color.red])
            .frame(height: 200)
        }
    }

    @ViewBuilder private func fixedList(_ history: ScanHistory) -> some View {
        let fixed = Array(history.fixed.prefix(15))
        VStack(alignment: .leading, spacing: 8) {
            Text("Recently fixed").font(.headline)
            if fixed.isEmpty {
                Text("Nothing fixed yet. When an update removes a CVE, it's listed here with how long it was open.")
                    .foregroundStyle(.secondary)
            } else {
                Card {
                    ForEach(Array(fixed.enumerated()), id: \.element.id) { index, r in
                        if index > 0 { Divider() }
                        RecordRow(record: r) {
                            Text(
                                "\(r.resolution?.label ?? "Fixed") \(r.closed!.formatted(date: .abbreviated, time: .omitted)) · open \(Self.days(r.daysOpen()))"
                            )
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private func openLongest(_ history: ScanHistory) -> some View {
        let open = history.open.sorted { $0.firstSeen < $1.firstSeen }.prefix(10)
        if !open.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                Text("Open longest").font(.headline)
                Card {
                    ForEach(Array(open.enumerated()), id: \.element.id) { index, r in
                        if index > 0 { Divider() }
                        RecordRow(record: r) {
                            Text(
                                "First seen \(r.firstSeen.formatted(date: .abbreviated, time: .omitted)) · open \(Self.days(r.daysOpen()))"
                            )
                        }
                    }
                }
            }
        }
    }

    private func footer(_ history: ScanHistory) -> some View {
        let dropped = history.records.filter { $0.resolution == .noLongerListed }.count
        return HStack(alignment: .top) {
            Text(
                "Recorded since \(history.points.first!.date.formatted(date: .long, time: .omitted)), on this Mac only. A CVE counts as fixed when its app was updated or removed."
                    + (dropped > 0
                        ? " \(dropped) more stopped being listed without an update (they fell outside the scan's date range or severity levels), so they aren't counted."
                        : "")
            )
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 16)
            Button("Save as CSV…") { save(history) }
                .help("Save every CVE's first-seen and fixed dates, for a spreadsheet or an auditor")
        }
    }

    // MARK: -

    static func days(_ n: Int) -> String { n == 1 ? "1 day" : "\(n) days" }

    private func save(_ history: ScanHistory) {
        let panel = NSSavePanel()
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd"
        panel.nameFieldStringValue = "D-Patch history \(df.string(from: Date())).csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.directoryURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try history.csv().write(to: url, atomically: true, encoding: .utf8)
        } catch {
            NSAlert(error: error).runModal()
        }
    }
}

private struct Tile: View {
    var value: String
    var label: String
    var tint: Color = .primary

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.title.weight(.bold).monospacedDigit()).foregroundStyle(tint)
            Text(label).font(.callout).foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10))
    }
}

private struct Card<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .padding(.horizontal, 14)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 11))
            .overlay(RoundedRectangle(cornerRadius: 11).stroke(.separator, lineWidth: 0.5))
    }
}

private struct RecordRow<Detail: View>: View {
    var record: ScanHistory.Record
    @ViewBuilder var detail: Detail

    var body: some View {
        HStack(spacing: 12) {
            SeverityCapsule(severity: record.severity, score: record.score).frame(width: 96, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text("\(record.itemName) \(record.version)").fontWeight(.medium).lineLimit(1)
                Text(record.cve).font(.callout.monospaced()).foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            detail.font(.callout).foregroundStyle(.secondary).lineLimit(1)
        }
        .padding(.vertical, 10)
    }
}
