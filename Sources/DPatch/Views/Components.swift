import AppKit
import SwiftUI

/// macOS updates Apple Software Update offers, pinned above the CVE list (also when it's empty),
/// since they're worth installing whether or not a CVE names them.
struct MacOSUpdatesBanner: View {
    @EnvironmentObject var model: AppModel
    let updates: [MacOSUpdate]
    static let softwareUpdateSettings = URL(
        string: "x-apple.systempreferences:com.apple.Software-Update-Settings.extension")!

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "apple.logo")
                .font(.title2)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 3) {
                ForEach(updates) { update in
                    HStack(spacing: 8) {
                        Text("\(update.title) is available").fontWeight(.medium)
                        if update.isMajor {
                            Text("Major upgrade")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .overlay(Capsule().stroke(Color.secondary.opacity(0.5)))
                        }
                    }
                    .help(update.label)
                }
            }
            Spacer()
            // Another Mac's updates are installed on that Mac, not here.
            if !model.isRemote {
                Button("Open Software Update") { NSWorkspace.shared.open(Self.softwareUpdateSettings) }
                    .help("Install macOS updates in System Settings › General › Software Update")
            }
        }
        .font(.callout)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color.accentColor.opacity(0.08))
    }
}

/// Small labels after the CVE ID naming each database that lists it; KEV stands out because it
/// means the CVE is being exploited.
struct SourceBadges: View {
    let records: [SourceRecord]

    var body: some View {
        HStack(spacing: 3) {
            ForEach(records, id: \.self) { record in
                let exploited = record.source == .kev
                Text(record.source.name)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(exploited ? Color.red : Color.secondary)
                    .padding(.horizontal, 4)
                    .padding(.vertical, 1)
                    .background(
                        exploited ? Color.red.opacity(0.12) : Color.secondary.opacity(0.1),
                        in: RoundedRectangle(cornerRadius: 3)
                    )
                    .help(record.note.map { "\(record.source.fullName): \($0)" } ?? record.source.fullName)
            }
        }
        .fixedSize()
    }
}

/// One database's entry in a finding's details: a link to it, its own IDs and any note.
struct DatabaseLine: View {
    let cveID: String
    let record: SourceRecord

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                if let url = URL(string: record.url) {
                    Link(record.source.fullName, destination: url).help(record.url)
                } else {
                    Text(record.source.fullName)
                }
                ForEach(record.ids, id: \.self) { id in
                    if let url = Self.link(for: id) {
                        Link(id, destination: url).font(.callout.monospaced())
                    } else {
                        Text(id).font(.callout.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }
            if let note = record.note {
                Text(note)
                    .foregroundStyle(record.source == .kev ? Color.red : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// GitHub Advisory IDs link to GitHub; EUVD IDs to ENISA.
    static func link(for id: String) -> URL? {
        if id.hasPrefix("GHSA-") { return URL(string: "https://github.com/advisories/\(id)") }
        if id.hasPrefix("EUVD-") { return URL(string: "https://euvd.enisa.europa.eu/vulnerability/\(id)") }
        return nil
    }
}

extension Severity {
    var color: Color {
        switch self {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low: return .gray
        case .unscored: return .purple
        }
    }
}

/// "HIGH 8.8", tinted by level; "UNSCORED" when no one has scored it.
struct SeverityCapsule: View {
    var severity: Severity
    var score: Double

    var body: some View {
        Text(severity == .unscored ? severity.rawValue : "\(severity.rawValue) \(String(format: "%.1f", score))")
            .font(.caption2.weight(.bold).monospacedDigit())
            .foregroundStyle(severity.color)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(severity.color.opacity(0.15), in: Capsule())
            .fixedSize()
    }
}

/// "↑ 3.14.11 in Homebrew": the update that fixes a CVE.
struct FixCapsule: View {
    var fix: Fix

    var body: some View {
        Label(fix.shortDescription, systemImage: "arrow.up")
            .font(.caption.weight(.semibold))
            .foregroundStyle(Color.accentColor)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(Color.accentColor.opacity(0.14), in: Capsule())
            .lineLimit(1)
            .fixedSize()
    }
}

/// "No fix yet", outlined: no update fixes the CVE.
struct NoFixCapsule: View {
    var text = "No fix yet"

    var body: some View {
        Label(text, systemImage: "clock")
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 7)
            .padding(.vertical, 1)
            .overlay(Capsule().stroke(Color.secondary.opacity(0.5)))
            .lineLimit(1)
            .fixedSize()
    }
}

/// "Exploited": on CISA's Known Exploited Vulnerabilities list.
struct ExploitedBadge: View {
    var short = false

    var body: some View {
        Text(short ? "KEV" : "Exploited")
            .font(.caption2.weight(.bold))
            .foregroundStyle(.red)
            .padding(.horizontal, short ? 5 : 7)
            .padding(.vertical, 2)
            .background(Color.red.opacity(0.14), in: RoundedRectangle(cornerRadius: short ? 4 : 9))
            .help("CISA lists it as being exploited in the wild")
            .fixedSize()
    }
}

/// EPSS gives a CVE at least a 10% chance of being exploited in the next 30 days. Not shown for a
/// CVE already on CISA's exploited list: that says more.
struct LikelyExploitedBadge: View {
    var likelihood: ExploitLikelihood
    var short = false

    var body: some View {
        Text(short ? "EPSS \(likelihood.percent)" : "\(likelihood.percent) likely exploited")
            .font(.caption2.weight(.bold))
            .foregroundStyle(.orange)
            .padding(.horizontal, short ? 5 : 7)
            .padding(.vertical, 2)
            .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: short ? 4 : 9))
            .help(
                "EPSS gives it a \(likelihood.percent) chance of being exploited in the next 30 days, \(likelihood.rank)"
            )
            .fixedSize()
    }
}

extension Fix {
    /// Where the update comes from: "Homebrew", "the App Store" or "Apple Software Update".
    var sourceName: String {
        switch method {
        case .brewFormula, .brewCask, .brewCaskReplace: "Homebrew"
        case .appStore: "the App Store"
        case .softwareUpdate: "Apple Software Update"
        case .vendor: "its developer"
        }
    }

    /// For the list: "3.14.11 in Homebrew", "App Store update", "26.7 from Apple".
    var shortDescription: String {
        let to = FixResolver.plain(toVersion)
        switch method {
        case .brewFormula, .brewCask, .brewCaskReplace: return "\(to) in Homebrew"
        case .appStore: return "\(to) in App Store"
        case .softwareUpdate: return "\(to) from Apple"
        case .vendor: return "\(to) from developer"
        }
    }

    /// Where the fix is, for another Mac's results (a network admin's read-only view).
    var remoteExplanation: String {
        let to = FixResolver.plain(toVersion)
        switch method {
        case .brewFormula, .brewCask, .brewCaskReplace:
            return "\(to) is in Homebrew. Update it on that Mac with D-Patch."
        case .appStore: return "\(to) is in the Mac App Store. Update it on that Mac."
        case .softwareUpdate: return "Apple Software Update has \(to). Install it on that Mac."
        case .vendor: return "Its developer has \(to). Update it from within the app on that Mac."
        }
    }

    /// What including it in an update does.
    var explanation: String {
        let to = FixResolver.plain(toVersion)
        switch method {
        case .brewFormula:
            return "\(to) is in Homebrew. Include it in the next update and D-Patch runs `brew upgrade \(target)`."
        case .brewCask:
            return
                "\(to) is in Homebrew. Include it in the next update and D-Patch upgrades the app with Homebrew. Quit the app first."
        case .brewCaskReplace:
            return
                "Homebrew has \(to). This copy was installed outside Homebrew, so D-Patch installs Homebrew's copy over it, and Homebrew keeps it updated from then on. Quit the app first."
        case .appStore:
            return
                "\(to) is in the Mac App Store. Include it in the next update and D-Patch opens its App Store page, where you finish the update."
        case .softwareUpdate:
            return
                "Apple Software Update has \(to). Include it in the next update; it asks for your administrator password and may restart the Mac."
        case .vendor:
            return
                "Its developer has \(to), found in the app's own update feed. Include it in the next update and D-Patch opens the app: choose Check for Updates in its app menu to install it."
        }
    }
}

extension Finding {
    /// "fixed in 4.1.1", "fixed after 3.54.1", or "no fixed version named".
    var fixedInPhrase: String {
        if fixedIn.hasPrefix("not stated") { return "no fixed version named" }
        return fixedIn.hasPrefix("after ") ? "fixed \(fixedIn)" : "fixed in \(fixedIn)"
    }

    /// Why there's nothing to install, and what is known about a fix.
    var noFixExplanation: String {
        if let disabled = item.homebrewDisabled {
            let why = disabled.reason.map { " (\($0))" } ?? ""
            let instead =
                disabled.replacement.map { "Homebrew suggests `\($0)` instead." }
                ?? "Move to a supported version: `brew search \(item.name.split(separator: "@").first ?? "")` lists them."
            return
                "Homebrew has disabled \(item.name)\(why), so it can't be upgraded any more, even though its list shows a newer version. \(instead) Remove \(item.name) once nothing needs it."
        }
        let source: String
        switch item.kind {
        case .formula, .cask: source = "Homebrew doesn't offer a version"
        case .macos: source = "Apple Software Update doesn't offer a version"
        case .component:
            let host = item.component?.hostName ?? "the app"
            return
                "No newer version of \(host) is available yet. Only \(host)'s developer can update the \(item.component?.displayName ?? "framework") inside it. D-Patch checks again on every scan."
        case .app:
            source =
                item.caskToken != nil
                ? "Homebrew doesn't offer a version"
                : item.isAppStore
                    ? "The Mac App Store doesn't offer a version"
                    : "Neither Homebrew nor the Mac App Store offers a version"
        }
        let fixed =
            fixedIn.hasPrefix("not stated")
            ? "The vendor hasn't said which version fixes it."
            : "It's \(fixedInPhrase)."
        return
            "\(source) outside the affected range yet. \(fixed) Check the references for a workaround or a vendor download. D-Patch checks again on every scan."
    }
}

extension InventoryItem {
    /// Where it came from, for a package's header: "Homebrew", "App Store", "Apple"…
    var sourceName: String {
        switch kind {
        case .formula: "Homebrew"
        case .cask: "Homebrew cask"
        case .macos: "Apple"
        case .component: "Inside \(component?.hostName ?? "an app")"
        case .app:
            isAppStore
                ? "App Store"
                : caskToken != nil ? "Homebrew cask" : bundleID?.hasPrefix("com.apple.") == true ? "Apple" : "App"
        }
    }

    /// "python@3.14 3.14.10".
    var nameAndVersion: String { "\(name) \(version)" }
}
