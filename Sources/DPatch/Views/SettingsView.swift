import SwiftUI

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings()
                .tabItem { Label("General", systemImage: "gearshape") }
            DatabaseSettings()
                .tabItem { Label("CVE Databases", systemImage: "square.stack.3d.up") }
            NetworkSettings()
                .tabItem { Label("Network", systemImage: "network") }
        }
    }
}

/// Automatic scan, fixes, severity levels and D-Patch's own updates.
private struct GeneralSettings: View {
    @AppStorage("autoscanEnabled") private var autoscanEnabled = false
    @AppStorage("autoscanHour") private var hour = 9
    @AppStorage("autoscanMinute") private var minute = 0
    @AppStorage("notifyAfterAutoscan") private var notifyNew = true
    @AppStorage("notifyFixAvailable") private var notifyFix = true
    @AppStorage("rescanAfterUpdate") private var rescan = true
    @AppStorage("severities") private var severitiesRaw = "CRITICAL,HIGH"
    @AppStorage("showUnfixed") private var showUnfixed = true
    @AppStorage("dockBadge") private var dockBadge = true
    @ObservedObject private var updates = UpdateChecker.shared
    @State private var scheduleError: String?

    private var updateStatus: String {
        guard let version = UpdateChecker.currentVersion else { return "This is a development build." }
        guard updates.isAvailable else { return "You have D-Patch \(version)." }
        guard let last = updates.lastCheck else { return "You have D-Patch \(version). Not checked yet." }
        return "You have D-Patch \(version). Last checked \(last.formatted(.relative(presentation: .named)))."
    }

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
                Toggle("Notify me when a scan finds something new", isOn: $notifyNew)
                    .disabled(!autoscanEnabled)
                if let e = scheduleError {
                    Label(e, systemImage: "exclamationmark.triangle").foregroundStyle(.red).font(.caption)
                }
            } header: {
                Text("Automatic scan")
            } footer: {
                Footnote(
                    "Runs in the background even when D-Patch is closed. If the Mac is asleep then, the scan runs when it wakes."
                )
            }

            Section("Fixes") {
                Toggle(isOn: $notifyFix) {
                    Labelled(
                        "Notify me when a fix becomes available",
                        help: "For CVEs that have no fix yet. Checked on every automatic scan.")
                }
                .disabled(!autoscanEnabled)
                Toggle(isOn: $rescan) {
                    Labelled(
                        "Scan again after updates finish",
                        help: "Confirms the update removed the CVEs it was meant to fix.")
                }
            }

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
                Toggle(isOn: $showUnfixed) {
                    Labelled(
                        "Show CVEs with no fix yet",
                        help:
                            "When off, they're left out of the list and notifications, and the list header says how many are hidden."
                    )
                }
                Toggle(isOn: $dockBadge) {
                    Labelled(
                        "Show the number of CVEs on the Dock icon",
                        help: "Counts the CVEs listed at the levels above, while D-Patch is open.")
                }
            } header: {
                Text("Severity")
            } footer: {
                Footnote(
                    "Lists CVEs at the levels switched on, plus any no one has scored yet. Every level is downloaded either way, so changes apply from the next scan without downloading again."
                )
            }

            Section {
                Toggle("Check for D-Patch updates automatically", isOn: $updates.automaticallyChecks)
                    .disabled(!updates.isAvailable)
                Toggle("Download and install updates automatically", isOn: $updates.automaticallyDownloads)
                    .disabled(!updates.isAvailable || !updates.automaticallyChecks)
                HStack {
                    Text(updateStatus).foregroundStyle(.secondary)
                    Spacer()
                    Button("Check Now") { updates.check() }
                        .disabled(!updates.canCheck)
                }
            } header: {
                Text("D-Patch updates")
            } footer: {
                Footnote(
                    "Once a day, D-Patch checks GitHub for a newer version and offers to install it. Updates are signed, and D-Patch checks the signature before installing. Nothing about this Mac is sent."
                )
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

/// NVD (always used) and the optional databases found CVEs are cross-checked against.
private struct DatabaseSettings: View {
    @AppStorage("epssEnabled") private var epssEnabled = true
    @AppStorage("vendorFeeds") private var vendorFeeds = true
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
                    "The NVD supplies the CVEs and the affected versions that D-Patch matches against this Mac. The key is optional: without one the NVD allows 5 requests per 30 seconds, so the first scan takes a few minutes. [Request a free key](https://nvd.nist.gov/developers/request-an-api-key)"
                )
            }

            Section {
                SourceToggle(
                    source: .kev, sends: false, isOn: binding(.kev),
                    help:
                        "Marks CVEs that are being exploited in the wild and puts them in Needs attention. D-Patch downloads CISA's public list."
                )
                Toggle(isOn: $epssEnabled) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("FIRST Exploit Prediction Scoring System (EPSS)")
                        Text(
                            "How likely each CVE is to be exploited in the next 30 days. Those at 10% or more are marked and join Needs attention. D-Patch downloads FIRST's daily list of every CVE's score."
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
                            "For apps installed from their developer's website, D-Patch reads the update feed the app itself uses (Sparkle) to find a newer version that fixes a CVE. Only the developer's public feed is fetched, at most once a day."
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                }
                SourceToggle(
                    source: .osv, sends: true, isOn: binding(.osv),
                    help:
                        "Google's open-source vulnerability database, which also links each CVE to its GitHub Advisory."
                )
                SourceToggle(
                    source: .euvd, sends: true, isOn: binding(.euvd), help: "The EU's vulnerability database.")
            } header: {
                Text("Also check")
            } footer: {
                Footnote(
                    "Each CVE in the list shows the databases it appears in. Sources marked “Sends CVE IDs” receive only the IDs of the CVEs found on this Mac; their answers are kept for a day. Changes apply from the next scan."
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
    /// Sizes a Settings tab to its content, but never taller than the screen.
    func settingsPane() -> some View { modifier(SettingsPaneSize()) }
}

/// A Settings tab is as tall as its content, so the window fits it; but on a smaller display that
/// can be taller than the screen, which left the bottom behind the Dock and the last sections out of
/// reach. Then the tab is capped at the screen's height and scrolls instead.
private struct SettingsPaneSize: ViewModifier {
    /// The screen's usable height, less the window's title bar and tabs.
    static var maxHeight: CGFloat {
        #if DEBUG
            // To check the scrolling layout without a small screen.
            if let h = ProcessInfo.processInfo.environment["DPATCH_SETTINGS_MAX_HEIGHT"].flatMap(Double.init) {
                return h
            }
        #endif
        return max(320, (NSScreen.main?.visibleFrame.height ?? 800) - 110)
    }

    func body(content: Content) -> some View {
        ViewThatFits(in: .vertical) {
            content.fixedSize(horizontal: false, vertical: true)
            content.frame(height: Self.maxHeight)
        }
        .frame(width: 520)
        .frame(maxHeight: Self.maxHeight)
    }
}
