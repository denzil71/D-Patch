import SwiftUI

/// The views (Needs attention, All CVEs, Fixable now, Exploited), then the affected packages under
/// Homebrew and Applications, and the last scan at the bottom.
struct LibrarySidebar: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let packages = model.packages
        let brew = packages.filter(\.isHomebrew)
        let apps = packages.filter { !$0.isHomebrew }
        List(selection: $model.sidebar) {
            Section {
                Label {
                    Text("Overview")
                } icon: {
                    Image(systemName: "checkmark.shield").foregroundStyle(Color.accentColor)
                }
                .tag(SidebarItem.overview)
                ViewRow(
                    title: "Needs attention", systemImage: "exclamationmark.circle", tint: .red,
                    count: model.count(.attention)
                )
                .tag(SidebarItem.attention)
                ViewRow(
                    title: "All CVEs", systemImage: "list.bullet.rectangle", tint: .accentColor,
                    count: model.count(.all)
                )
                .tag(SidebarItem.all)
                ViewRow(
                    title: "Fixable now", systemImage: "arrow.up.circle", tint: .accentColor,
                    count: model.count(.fixable), prominent: true
                )
                .tag(SidebarItem.fixable)
                ViewRow(title: "Exploited", systemImage: "flame", tint: .orange, count: model.count(.exploited))
                    .tag(SidebarItem.exploited)
            }
            thisMacSection
            if !model.isRemote { NetworkSidebarSection() }
            if !brew.isEmpty {
                Section("Homebrew") {
                    ForEach(brew) { PackageRow(package: $0).tag(SidebarItem.item($0.id)) }
                }
            }
            if !apps.isEmpty {
                Section("Applications") {
                    ForEach(apps) { PackageRow(package: $0).tag(SidebarItem.item($0.id)) }
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom, spacing: 0) { ScanFooter() }
    }

    /// The security audit, Audit This Mac… and History.
    private var thisMacSection: some View {
        Section("This Mac") {
            HStack {
                Label {
                    Text("Security audit")
                } icon: {
                    Image(systemName: "checkmark.shield").foregroundStyle(Color.accentColor)
                }
                Spacer()
                if model.isAuditing {
                    ProgressView().controlSize(.mini)
                } else if let audit = model.audit {
                    let n = audit.recommendationCount(ignoring: model.ignored)
                    if n > 0 {
                        Text("\(n)")
                            .font(.caption.weight(.bold).monospacedDigit())
                            .foregroundStyle(.white)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color.orange, in: Capsule())
                            .help("\(n) recommendation\(n == 1 ? "" : "s") from the last audit")
                    } else {
                        Image(systemName: "checkmark").foregroundStyle(.secondary).help("Nothing to change")
                    }
                } else {
                    Text("Not run").font(.callout).foregroundStyle(.secondary)
                }
            }
            .tag(SidebarItem.audit)
            // An action, not a view: runs the audit from anywhere in the app.
            if !model.isRemote {
                Button {
                    model.runAudit()
                } label: {
                    Label {
                        Text(model.isAuditing ? "Auditing…" : "Audit This Mac…")
                    } icon: {
                        Image(systemName: "play.circle").foregroundStyle(Color.accentColor)
                    }
                }
                .buttonStyle(.plain)
                .disabled(model.isAuditing)
                .help("Check how this Mac is set up (⇧⌘A)")
            }
            if !model.isRemote {
                HStack {
                    Label {
                        Text("History")
                    } icon: {
                        Image(systemName: "chart.line.downtrend.xyaxis").foregroundStyle(Color.accentColor)
                    }
                    Spacer()
                    let fixed = model.history.fixed(inLast: 30).count
                    if fixed > 0 {
                        Text("\(fixed) fixed").font(.callout).foregroundStyle(.secondary)
                            .help("\(fixed) CVE\(fixed == 1 ? "" : "s") fixed in the last 30 days")
                    }
                }
                .tag(SidebarItem.history)
            }
        }
    }
}

private struct ViewRow: View {
    var title: String
    var systemImage: String
    var tint: Color
    var count: Int
    /// Fixable now's count stands out, as a filled badge.
    var prominent = false

    var body: some View {
        HStack {
            Label {
                Text(title)
            } icon: {
                Image(systemName: systemImage).foregroundStyle(tint)
            }
            Spacer()
            if prominent && count > 0 {
                Text("\(count)")
                    .font(.caption.weight(.bold).monospacedDigit())
                    .foregroundStyle(.white)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Color.accentColor, in: Capsule())
            } else {
                Text("\(count)").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
            }
        }
    }
}

private struct PackageRow: View {
    var package: PackageSummary

    var body: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(package.highest.color)
                .frame(width: 8, height: 8)
                .padding(.horizontal, 4)
                .help("Highest: \(package.highest.label)")
            Text(package.item.name).lineLimit(1).truncationMode(.tail)
            Spacer(minLength: 4)
            if package.hasFix {
                Image(systemName: "arrow.up.circle.fill")
                    .foregroundStyle(Color.accentColor)
                    .help("Update available")
                    .accessibilityLabel("Update available")
            }
            Text("\(package.count)").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
        }
    }
}

/// When the last scan ran and how much it covered, or the scan's progress.
private struct ScanFooter: View {
    @EnvironmentObject var model: AppModel

    private static let when: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        f.doesRelativeDateFormatting = true
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Divider().padding(.bottom, 6)
            if model.isScanning {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(model.status).lineLimit(2)
                }
            } else if let r = model.result {
                HStack(alignment: .top, spacing: 4) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Last scan \(Self.when.string(from: r.scannedAt).lowercasedFirst)")
                        Text("\(r.itemsChecked) items checked")
                    }
                    Spacer()
                    if !r.warnings.isEmpty {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.yellow)
                            .help(r.warnings.joined(separator: "\n"))
                    }
                }
            } else {
                Text("Not scanned yet")
            }
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 16)
        .padding(.bottom, 10)
        // Opaque, so a long sidebar scrolling under it doesn't show through.
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.bar)
    }
}

extension String {
    /// "Today at 08:20" → "today at 08:20", to follow "Last scan".
    fileprivate var lowercasedFirst: String {
        guard let first = first, first.isUppercase, !(dropFirst().first?.isUppercase ?? false) else { return self }
        return first.lowercased() + dropFirst()
    }
}
