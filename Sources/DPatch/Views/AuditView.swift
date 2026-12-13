import AppKit
import SwiftUI

/// This Mac › Security audit: what it checks before it first runs, progress while it runs, then the
/// results beside the selected one's instructions.
struct AuditView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        if model.isAuditing || model.audit == nil {
            AuditStart()
        } else if let audit = model.audit {
            HSplitView {
                AuditList(report: audit).frame(minWidth: 340, idealWidth: 420, maxWidth: 560)
                AuditDetail()
            }
        }
    }
}

/// Before the first audit: what it checks and what it doesn't do, with Run Audit. While it runs: progress.
private struct AuditStart: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                VStack(spacing: 10) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 34, weight: .light))
                        .foregroundStyle(Color.accentColor)
                        .frame(width: 64, height: 64)
                        .background(.background, in: RoundedRectangle(cornerRadius: 15))
                        .overlay(RoundedRectangle(cornerRadius: 15).stroke(.separator, lineWidth: 0.5))
                    Text(model.isAuditing ? "Auditing this Mac…" : "Audit this Mac's security")
                        .font(.title2.weight(.bold))
                    Text(
                        model.isAuditing
                            ? "D-Patch is reading this Mac's settings. Nothing is being changed."
                            : "D-Patch checks how this Mac is set up and recommends what to change, with step-by-step instructions for each. It runs only when you ask."
                    )
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: 480)
                    if model.isAuditing {
                        let p = model.auditProgress
                        VStack(spacing: 6) {
                            ProgressView(value: Double(p.done), total: Double(max(p.total, 1)))
                            Text(
                                p.current.isEmpty ? "Finishing…" : "Checking \(p.current)… \(p.done + 1) of \(p.total)"
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: 360)
                        .padding(.top, 6)
                    } else {
                        if model.isRemote {
                            Text("This Mac hasn't been audited yet.").font(.callout).foregroundStyle(.secondary)
                        } else {
                            HStack(spacing: 10) {
                                Button("Run Audit") { model.runAudit() }.buttonStyle(.borderedProminent)
                                Text("Takes about 15 seconds").font(.callout).foregroundStyle(.secondary)
                            }
                            .controlSize(.large)
                            .padding(.top, 6)
                        }
                    }
                }
                .frame(maxWidth: .infinity)

                Card(title: "What it checks") {
                    CheckGroup(
                        title: "Security settings",
                        text: "FileVault, the firewall and its stealth mode, Gatekeeper, System Integrity Protection, "
                            + "automatic security updates and XProtect, the screen lock, automatic login and the guest "
                            + "account, Remote Login, Screen Sharing and File Sharing, administrator accounts, and apps "
                            + "that accept network connections.")
                    Divider()
                    CheckGroup(
                        title: "Software health",
                        text: "Software past its end of life (Python, Node, macOS and others), Homebrew formulae that "
                            + "are deprecated or disabled, apps that aren't notarized or that need Rosetta, and "
                            + "background items that are left over or unsigned.")
                    Divider()
                    CheckGroup(
                        title: "Post-quantum readiness",
                        text: "Whether SSH uses post-quantum key exchange, the strength of your SSH keys, whether "
                            + "Homebrew's OpenSSL supports the new algorithms (ML-KEM), and whether macOS protects its "
                            + "own connections with post-quantum TLS.")
                }
                Card(title: "What it doesn't do") {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("• It doesn't change anything. Each recommendation says how to make the change yourself.")
                        Text(
                            "• It doesn't ask for your password. A setting that can only be read with one is checked another way, or marked Couldn't check with instructions for checking it yourself."
                        )
                        Text(
                            "• It doesn't read your files. The only thing it sends is the names of software products (python, nodejs…) to endoflife.date, for their end-of-life dates."
                        )
                    }
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.vertical, 10)
                }
            }
            .padding(.horizontal, 32)
            .padding(.vertical, 28)
            .frame(maxWidth: 760)
            .frame(maxWidth: .infinity)
        }
        .background(.background.secondary)
    }
}

/// The results, most pressing first, under Recommended, Worth considering and so on.
private struct AuditList: View {
    @EnvironmentObject var model: AppModel
    let report: AuditReport

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "lock")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.white)
                    .frame(width: 22, height: 22)
                    .background(Color.accentColor, in: RoundedRectangle(cornerRadius: 6))
                VStack(alignment: .leading, spacing: 2) {
                    Text("Read-only").font(.callout.weight(.semibold))
                    Text("D-Patch looked at this Mac's settings and changed nothing.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 6)
                VStack(alignment: .trailing, spacing: 4) {
                    if !model.isRemote { Button("Run Again") { model.runAudit() } }
                    Button("Save Report…") { model.saveAuditReport() }
                        .help("Save the audit as a Markdown file, to keep or share")
                }
                .controlSize(.small)
            }
            .padding(10)
            .background(Color.accentColor.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            Divider()
            List(selection: $model.auditSelection) {
                let active = report.active(ignoring: model.ignored)
                ForEach(AuditStatus.allCases, id: \.self) { status in
                    let rows = active.filter { $0.status == status }
                    if !rows.isEmpty {
                        Section {
                            ForEach(rows) { AuditRow(result: $0).tag($0.id) }
                        } header: {
                            HStack(spacing: 6) {
                                Text(status.label)
                                Text("\(rows.count)").foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                let ignored = report.results.filter { $0.status != .passed && model.ignored.contains($0.id) }
                if !ignored.isEmpty {
                    Section {
                        ForEach(ignored) { AuditRow(result: $0).tag($0.id).opacity(0.6) }
                    } header: {
                        HStack(spacing: 6) {
                            Text("Ignored")
                            Text("\(ignored.count)").foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .listStyle(.inset)
        }
    }
}

private struct AuditRow: View {
    let result: AuditResult

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            StatusGlyph(status: result.status)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(result.title).fontWeight(.semibold).lineLimit(1)
                    Spacer(minLength: 6)
                    Text(result.group.rawValue)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                        .fixedSize()
                }
                Text(result.finding).font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .padding(.vertical, 4)
    }
}

/// A round status mark: ! for Recommended, i for Worth considering and information, ? for Couldn't
/// check, a tick for Passed.
private struct StatusGlyph: View {
    let status: AuditStatus

    var body: some View {
        let (symbol, color): (String, Color) = {
            switch status {
            case .recommended: ("exclamationmark", .orange)
            case .consider: ("info", .accentColor)
            case .info: ("info", .secondary)
            case .couldntCheck: ("questionmark", .secondary)
            case .passed: ("checkmark", .green)
            }
        }()
        Image(systemName: symbol)
            .font(.system(size: 10, weight: .heavy))
            .foregroundStyle(.white)
            .frame(width: 20, height: 20)
            .background(color, in: Circle())
            .accessibilityLabel(status.label)
    }
}

/// The selected result: what was found, why it matters, how to fix it, and the evidence.
private struct AuditDetail: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        if let id = model.auditSelection, let r = model.audit?.results.first(where: { $0.id == id }) {
            ScrollView { content(r).padding(28) }
                .frame(minWidth: 380, maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ContentUnavailableView(
                "Nothing selected", systemImage: "checkmark.shield",
                description: Text("Click a result to see what to do about it.")
            )
            .frame(minWidth: 380, maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    @ViewBuilder private func content(_ r: AuditResult) -> some View {
        let passed = r.status == .passed
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text(r.status.label)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(tint(r.status))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(tint(r.status).opacity(0.15), in: Capsule())
                    Text(r.group.rawValue)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                }
                Text(r.title).font(.title2.weight(.bold)).textSelection(.enabled)
                Text(r.finding).foregroundStyle(.secondary).textSelection(.enabled)
            }

            if passed {
                Text("Nothing to do. D-Patch checks it again each time you run the audit.")
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Why it matters").font(.headline)
                    Text(r.why).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                }
                if !r.steps.isEmpty || r.pane != nil || r.command != nil { howToFix(r) }
            }

            Divider()
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 8) {
                GridRow {
                    Text("How D-Patch checked").foregroundStyle(.secondary)
                    Text(r.checkedWith).font(.callout.monospaced())
                }
                GridRow {
                    Text("It returned").foregroundStyle(.secondary)
                    Text(r.returned).font(.callout.monospaced()).fixedSize(horizontal: false, vertical: true)
                }
                if let ref = r.reference {
                    GridRow {
                        Text("Reference").foregroundStyle(.secondary)
                        Text(ref).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .textSelection(.enabled)

            if !model.isRemote {
                Divider()
                HStack(spacing: 10) {
                    Button(model.rechecking.contains(r.id) ? "Checking…" : "Check Again") { model.recheck(r.id) }
                        .disabled(model.rechecking.contains(r.id) || model.isAuditing)
                    Text("Made the change? Check Again confirms it without running the whole audit.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    if !passed {
                        let isIgnored = model.ignored.contains(r.id)
                        Button(isIgnored ? "Stop Ignoring" : "Ignore This Recommendation") {
                            model.setIgnored(r.id, !isIgnored)
                        }
                        .buttonStyle(.link)
                        .help(
                            isIgnored
                                ? "Count it again in the audit's summary"
                                : "Move it to Ignored and leave it out of the summary, in this audit and later ones")
                    }
                }
            }
            if model.ignored.contains(r.id) {
                Label("Ignored. It stays ignored in later audits until you stop ignoring it.", systemImage: "eye.slash")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: 760, alignment: .leading)
    }

    private func howToFix(_ r: AuditResult) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(r.status == .couldntCheck ? "Check it yourself" : "How to fix it").font(.headline)
            VStack(alignment: .leading, spacing: 7) {
                ForEach(Array(r.steps.enumerated()), id: \.offset) { i, step in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text("\(i + 1).").monospacedDigit().foregroundStyle(.secondary).frame(
                            width: 20, alignment: .trailing)
                        Text(step).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if let pane = r.pane {
                Button {
                    model.open(pane)
                } label: {
                    Label("Open \(pane.name)", systemImage: "gearshape")
                }
                .buttonStyle(.borderedProminent)
                .help("Opens System Settings at \(pane.name)")
            }
            if let command = r.command {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Or in Terminal").font(.callout.weight(.semibold)).foregroundStyle(.secondary)
                    HStack(alignment: .top, spacing: 8) {
                        Text(command)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Button("Copy") { CVEDetail.copy(command) }.controlSize(.small)
                    }
                    .padding(8)
                    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 7))
                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(.separator))
                    if let note = r.commandNote {
                        Text(note).font(.caption).foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 4)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.accentColor.opacity(0.09), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.accentColor.opacity(0.3), lineWidth: 0.5))
    }

    private func tint(_ s: AuditStatus) -> Color {
        switch s {
        case .recommended: .orange
        case .consider: .accentColor
        case .passed: .green
        case .info, .couldntCheck: .secondary
        }
    }
}

/// One group of checks on the start page.
private struct CheckGroup: View {
    var title: String
    var text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).fontWeight(.semibold)
            Text(text).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 10)
    }
}

/// A titled card, as on the Overview.
private struct Card<Content: View>: View {
    var title: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline).padding(.horizontal, 10)
            VStack(alignment: .leading, spacing: 0) { content }
                .padding(.horizontal, 14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.background, in: RoundedRectangle(cornerRadius: 11))
                .overlay(RoundedRectangle(cornerRadius: 11).stroke(.separator, lineWidth: 0.5))
        }
    }
}
