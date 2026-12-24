import SwiftUI

/// D-Patch › Settings: one short tab per subject, so each fits even a small screen.
struct SettingsView: View {
    var body: some View {
        TabView {
            ScanSettings()
                .tabItem { Label("Scanning", systemImage: "clock.arrow.circlepath") }
            DisplaySettings()
                .tabItem { Label("Display", systemImage: "list.bullet.rectangle") }
            DatabaseSettings()
                .tabItem { Label("Databases", systemImage: "square.stack.3d.up") }
            NetworkSettings()
                .tabItem { Label("Network", systemImage: "network") }
            UpdateSettings()
                .tabItem { Label("Updates", systemImage: "arrow.down.circle") }
        }
    }
}

/// When D-Patch scans by itself, what it tells you about, and the scan after updates.
struct ScanSettings: View {
    @AppStorage("autoscanEnabled") private var autoscanEnabled = false
    @AppStorage("autoscanHour") private var hour = 9
    @AppStorage("autoscanMinute") private var minute = 0
    @AppStorage("notifyAfterAutoscan") private var notifyNew = true
    @AppStorage("notifyFixAvailable") private var notifyFix = true
    @AppStorage("rescanAfterUpdate") private var rescan = true
    @State private var scheduleError: String?

    private var time: Binding<Date> {
        Binding {
            Calendar.current.date(bySettingHour: hour, minute: minute, second: 0, of: Date()) ?? Date()
        } set: {
            let c = Calendar.current.dateComponents([.hour, .minute], from: $0)
            hour = c.hour ?? 9
            minute = c.minute ?? 0
        }
    }

    var body: some View {
        Form {
            Section {
                Toggle("Scan automatically every day", isOn: $autoscanEnabled)
                DatePicker("Scan at", selection: time, displayedComponents: .hourAndMinute)
                    .disabled(!autoscanEnabled)
                if let e = scheduleError {
                    Label(e, systemImage: "exclamationmark.triangle").foregroundStyle(.red).font(.caption)
                }
            } header: {
                Text("Automatic scan")
            } footer: {
                Footnote("Runs even when D-Patch is closed. If the Mac is asleep then, it runs when the Mac wakes.")
            }

            Section("Notify me when") {
                Toggle("A scan finds something new", isOn: $notifyNew)
                Toggle(isOn: $notifyFix) {
                    Labelled("A fix becomes available", help: "For CVEs that had no fix yet.")
                }
            }
            .disabled(!autoscanEnabled)

            Section {
                Toggle(isOn: $rescan) {
                    Labelled(
                        "Scan again after updates finish",
                        help: "Confirms the update removed the CVEs it was meant to fix.")
                }
            }
        }
        .formStyle(.grouped)
        .toggleStyle(.switch)
        .settingsPane()
        .onChange(of: autoscanEnabled) { applySchedule() }
        .onChange(of: hour) { applySchedule() }
        .onChange(of: minute) { applySchedule() }
    }

    private func applySchedule() {
        do {
            try Scheduler.apply()
            scheduleError = nil
        } catch {
            scheduleError = error.localizedDescription
        }
    }
}

/// Which CVEs the list shows, and the Dock badge.
struct DisplaySettings: View {
    @AppStorage("severities") private var severitiesRaw = "CRITICAL,HIGH"
    @AppStorage("showUnfixed") private var showUnfixed = true
    @AppStorage("dockBadge") private var dockBadge = true

    private var selectedSeverities: Set<Severity> {
        Set(severitiesRaw.split(separator: ",").compactMap { Severity(rawValue: String($0)) })
    }

    private func severityBinding(_ level: Severity) -> Binding<Bool> {
        Binding {
            selectedSeverities.contains(level)
        } set: { on in
            var set = selectedSeverities
            if on { set.insert(level) } else { set.remove(level) }
            guard !set.isEmpty else { return }
            severitiesRaw = set.sorted(by: >).map(\.rawValue).joined(separator: ",")
        }
    }

    var body: some View {
        Form {
            Section {
                ForEach(Severity.scored.reversed(), id: \.self) { level in
                    Toggle(isOn: severityBinding(level)) {
                        HStack(spacing: 6) {
                            Circle().fill(level.color).frame(width: 8, height: 8)
                            Text(level.label)
                        }
                    }
                    // At least one level has to stay on.
                    .disabled(selectedSeverities == [level])
                }
            } header: {
                Text("Severity levels to list")
            } footer: {
                Footnote(
                    "CVEs no one has scored yet are always listed. Changes apply from the next scan, without downloading again."
                )
            }

            Section {
                Toggle(isOn: $showUnfixed) {
                    Labelled(
                        "Show CVEs with no fix yet",
                        help: "When off, they're left out of the list and notifications; the list says how many.")
                }
                Toggle(isOn: $dockBadge) {
                    Labelled("Show the number of CVEs on the Dock icon", help: "While D-Patch is open.")
                }
            }
        }
        .formStyle(.grouped)
        .toggleStyle(.switch)
        .settingsPane()
    }
}

/// D-Patch's own updates, through Sparkle.
struct UpdateSettings: View {
    @ObservedObject private var updates = UpdateChecker.shared

    private var updateStatus: String {
        guard let version = UpdateChecker.currentVersion else { return "This is a development build." }
        guard updates.isAvailable else { return "You have D-Patch \(version)." }
        guard let last = updates.lastCheck else { return "You have D-Patch \(version). Not checked yet." }
        return "You have D-Patch \(version). Last checked \(last.formatted(.relative(presentation: .named)))."
    }

    var body: some View {
        Form {
            Section {
                Toggle("Check for updates automatically", isOn: $updates.automaticallyChecks)
                    .disabled(!updates.isAvailable)
                Toggle("Download and install updates automatically", isOn: $updates.automaticallyDownloads)
                    .disabled(!updates.isAvailable || !updates.automaticallyChecks)
                HStack {
                    Text(updateStatus).foregroundStyle(.secondary)
                    Spacer()
                    Button("Check Now") { updates.check() }
                        .disabled(!updates.canCheck)
                }
            } footer: {
                Footnote(
                    "Once a day, D-Patch checks GitHub for a newer version and offers to install it. Updates are signed, and D-Patch checks the signature before installing. Nothing about this Mac is sent."
                )
            }
        }
        .formStyle(.grouped)
        .toggleStyle(.switch)
        .settingsPane()
    }
}

/// NVD (always used) and the optional databases found CVEs are cross-checked against.
struct DatabaseSettings: View {
    @AppStorage("epssEnabled") private var epssEnabled = true
    @AppStorage("vendorFeeds") private var vendorFeeds = true
    @AppStorage("bundledComponents") private var bundledComponents = true
    @AppStorage("lookbackDays") private var lookbackDays = 90
    @AppStorage("nvdAPIKey") private var apiKey = ""
    @AppStorage("cveSources") private var sourcesRaw = CVESource.kev.rawValue

    private var enabled: Set<CVESource> {
        Set(sourcesRaw.split(separator: ",").compactMap { CVESource(rawValue: String($0)) })
    }

    private func binding(_ source: CVESource) -> Binding<Bool> {
        Binding {
            enabled.contains(source)
        } set: { on in
            var set = enabled
            if on { set.insert(source) } else { set.remove(source) }
            sourcesRaw = CVESource.optional.filter(set.contains).map(\.rawValue).joined(separator: ",")
        }
    }

    /// 30 days, 90 days or a year, plus any other period set before these were the choices.
    private var periods: [Int] { Array(Set([30, 90, 365, lookbackDays])).sorted() }

    var body: some View {
        Form {
            Section {
                LabeledContent(CVESource.nvd.fullName + " (NVD)") {
                    Text("Always on").foregroundStyle(.secondary)
                }
                Picker("Check CVEs published in the last", selection: $lookbackDays) {
                    ForEach(periods, id: \.self) { Text($0 == 365 ? "1 year" : "\($0) days").tag($0) }
                }
                .pickerStyle(.segmented)
                LabeledContent("API key") {
                    HStack(spacing: 8) {
                        SecureField("Optional", text: $apiKey).frame(maxWidth: 220)
                        if !apiKey.isEmpty {
                            Label("Key added", systemImage: "checkmark.circle.fill")
                                .labelStyle(.titleAndIcon)
                                .foregroundStyle(.green)
                                .font(.callout)
                        }
                    }
                }
            } footer: {
                Footnote(
                    "Supplies the CVEs D-Patch matches against this Mac. Without a key the first scan takes a few minutes. [Request a free key](https://nvd.nist.gov/developers/request-an-api-key)"
                )
            }

            Section {
                SourceToggle(
                    source: .kev, sends: false, isOn: binding(.kev),
                    help:
                        "Marks CVEs being exploited in the wild."
                )
                Toggle(isOn: $epssEnabled) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("FIRST Exploit Prediction Scoring System (EPSS)")
                        Text(
                            "Marks CVEs with a 10% or higher chance of being exploited in the next 30 days."
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Toggle(isOn: $vendorFeeds) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("App developers' update feeds")
                        Text(
                            "Finds fixes in the update feeds of apps installed from their developers' websites."
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Toggle(isOn: $bundledComponents) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Components bundled inside apps")
                        Text(
                            "Checks the Chromium (in Electron apps) and Sparkle that apps ship inside themselves. Downloads Electron's public release list."
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                }
                SourceToggle(
                    source: .osv, sends: true, isOn: binding(.osv),
                    help:
                        "Links each CVE to its GitHub Advisory."
                )
                SourceToggle(
                    source: .euvd, sends: true, isOn: binding(.euvd), help: "The EU's vulnerability database.")
            } header: {
                Text("Also check")
            } footer: {
                Footnote(
                    "Those marked “Sends CVE IDs” are sent only the IDs of CVEs found on this Mac. Changes apply from the next scan."
                )
            }
        }
        .formStyle(.grouped)
        .toggleStyle(.switch)
        .settingsPane()
    }
}

/// An optional database: its name, whether it's sent anything, and what it adds.
private struct SourceToggle: View {
    var source: CVESource
    /// Sends the found CVE IDs (rather than downloading a public list).
    var sends: Bool
    var isOn: Binding<Bool>
    var help: String

    var body: some View {
        Toggle(isOn: isOn) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(source.fullName)
                    Text(sends ? "Sends CVE IDs" : "Downloads only")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(sends ? Color.orange : Color.accentColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background((sends ? Color.orange : Color.accentColor).opacity(0.14), in: Capsule())
                        .help(
                            sends
                                ? "Receives the IDs of the CVEs found on this Mac, nothing else"
                                : "Downloads a public list; nothing about this Mac is sent")
                }
                Text(help).font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

/// A switch's label with a line of help under it.
private struct Labelled: View {
    var title: String
    var help: String

    init(_ title: String, help: String) {
        self.title = title
        self.help = help
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
            Text(help).font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct Footnote: View {
    var text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(LocalizedStringKey(text))
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

extension View {
    /// A Settings tab: a fixed width, and as tall as its content. Tabs are kept short, so each one
    /// fits even a small screen.
    func settingsPane() -> some View {
        frame(width: 520).fixedSize(horizontal: false, vertical: true)
    }
}
