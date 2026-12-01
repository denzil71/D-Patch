import SwiftUI

struct ContentView: View {
    @EnvironmentObject var model: AppModel
    @ObservedObject private var updates = UpdateChecker.shared
    @State private var patch: PatchRequest?

    var body: some View {
        NavigationSplitView {
            DateSidebar()
                .navigationSplitViewColumnWidth(min: 200, ideal: 230, max: 320)
        } detail: {
            FindingList()
                .searchable(text: $model.search, placement: .toolbar, prompt: "CVE, app or keyword")
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    model.scan()
                } label: {
                    Label("Scan", systemImage: "arrow.clockwise")
                }
                .disabled(model.isScanning)
                .help("Scan this Mac against the CVE database (⌘R)")

                PatchButton(count: model.checked.count) {
                    patch = PatchRequest(findings: model.checkedFindings)
                }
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
        .safeAreaInset(edge: .bottom) { StatusBar() }
        .sheet(item: $patch) { PatchSheet(request: $0) { model.checked.removeAll() } }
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
}

/// The toolbar's Patch Selected button. Its width is fixed, sized for "Patch Selected (99+)", so it
/// doesn't grow as CVEs are ticked; above 99 the count shows as 99+ (the tooltip has the exact number).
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
                Image(systemName: "bandage")
            }
            .labelStyle(.titleAndIcon)
        }
        .buttonStyle(.borderedProminent)
        .disabled(count == 0)
        .help(
            count == 0
                ? "Download and install the fixes for the ticked CVEs"
                : "Download and install the fixes for the \(count) ticked CVE\(count == 1 ? "" : "s")")
    }

    static func title(_ count: Int) -> String {
        switch count {
        case 0: return "Patch Selected"
        case 1...99: return "Patch Selected (\(count))"
        default: return "Patch Selected (99+)"
        }
    }
}

struct DateSidebar: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        List(selection: $model.filter) {
            Section {
                HStack {
                    Label("All dates", systemImage: "calendar")
                    Spacer()
                    CountBadges(
                        counts: model.days.reduce(into: [:]) { total, d in
                            total.merge(d.counts, uniquingKeysWith: +)
                        })
                }
                .tag(DayFilter.all)
            }
            Section("Published") {
                ForEach(model.days) { d in
                    HStack {
                        Text(d.day, format: .dateTime.weekday(.abbreviated).day().month(.abbreviated).year())
                        Spacer()
                        CountBadges(counts: d.counts)
                    }
                    .tag(DayFilter.day(d.day))
                }
            }
        }
        .listStyle(.sidebar)
    }
}

struct CountBadges: View {
    var counts: [Severity: Int]

    var body: some View {
        HStack(spacing: 4) {
            ForEach(Severity.allCases.reversed(), id: \.self) { s in
                if let n = counts[s], n > 0 {
                    Badge(text: "\(n)", color: s.color).help("\(n) \(s.label.lowercased())")
                }
            }
        }
    }
}

struct Badge: View {
    var text: String
    var color: Color

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold).monospacedDigit())
            .foregroundStyle(.white)
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(color, in: Capsule())
    }
}

struct StatusBar: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        HStack(spacing: 8) {
            if model.isScanning {
                ProgressView().controlSize(.small)
                Text(model.status).lineLimit(1).truncationMode(.middle)
            } else if let r = model.result {
                Text(
                    "Last scan \(r.scannedAt.formatted(date: .abbreviated, time: .shortened)) · \(r.itemsChecked) installed items · \(r.cvesChecked) \((r.severities ?? Severity.defaults).map { $0.label.lowercased() }.joined(separator: "/")) CVEs from the last \(r.lookbackDays) days"
                )
                .lineLimit(1)
                if !r.warnings.isEmpty {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.yellow)
                        .help(r.warnings.joined(separator: "\n"))
                }
            } else {
                Text("Not scanned yet")
            }
            Spacer()
        }
        .font(.callout)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(.bar)
    }
}
