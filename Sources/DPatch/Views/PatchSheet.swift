import AppKit
import HighlightSwift
import SwiftUI
import UniformTypeIdentifiers

struct PatchRequest: Identifiable {
    let id = UUID()
    let findings: [Finding]
}

/// Confirms the ticked updates (any can be unticked here), says what will happen, then runs them in
/// the terminal app or saves them as a script.
struct PatchSheet: View {
    let request: PatchRequest
    var onLaunched: () -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @AppStorage("rescanAfterUpdate") private var rescan = true
    @State private var showScript: Bool
    /// The updates to run, by `Fix.key`; all of them to start with.
    @State private var included: Set<String>
    @State private var launched: URL?
    @State private var savedTo: URL?
    /// The script with its bash colours, highlighted as soon as the sheet opens so the Script
    /// section never appears plain first and then fades the colours in.
    @State private var scriptText: AttributedString?

    init(request: PatchRequest, showScript: Bool = false, onLaunched: @escaping () -> Void = {}) {
        self.request = request
        self.onLaunched = onLaunched
        _showScript = State(initialValue: showScript)
        _included = State(initialValue: Set(request.findings.compactMap(\.fix?.key)))
    }

    private var updates: [AvailableUpdate] { AvailableUpdate.make(request.findings) }
    private var selected: [Finding] { request.findings.filter { $0.fix.map { included.contains($0.key) } ?? false } }
    private var fixes: [Fix] { ScriptGenerator.fixes(for: selected) }
    private var isDemo: Bool { FixtureData.isActive }
    private var rescanPath: String? { rescan ? Bundle.main.executablePath : nil }
    private var displayScript: String { ScriptGenerator.script(for: selected, confirm: false, rescan: rescanPath) }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            header
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        if isDemo {
                            Label(
                                "Demo data — Update is disabled so the dummy fixes are not run.",
                                systemImage: "testtube.2"
                            )
                            .font(.callout)
                            .foregroundStyle(.secondary)
                        }
                        if let url = launched {
                            launchedNote(url)
                        } else {
                            updateList
                            whatHappens
                            scriptSection.id(Self.scriptAnchor)
                            if let url = savedTo {
                                Label("Saved to \(url.path)", systemImage: "checkmark.circle.fill")
                                    .foregroundStyle(.green)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.trailing, 12)  // keeps text clear of the scroll bar
                }
                .onChange(of: showScript) { _, shown in
                    guard shown else { return }
                    withAnimation(.easeInOut(duration: 0.2)) { proxy.scrollTo(Self.scriptAnchor, anchor: .top) }
                }
            }
            footer
        }
        .padding(22)
        .frame(width: sheetWidth, height: sheetHeight)
        .background(NoInitialFocus())
        .task(id: "\(colorScheme == .dark)-\(displayScript)") {
            scriptText = await ScriptHighlighter.attributed(script: displayScript, dark: colorScheme == .dark)
        }
    }

    // MARK: Sections

    private var header: some View {
        HStack(spacing: 14) {
            Image(systemName: "arrow.up.circle")
                .font(.system(size: 24))
                .foregroundStyle(Color.accentColor)
                .frame(width: 44, height: 44)
                .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 11))
            VStack(alignment: .leading, spacing: 2) {
                Text(launched == nil ? Self.title(fixes.count) : "Updating in Terminal").font(.title3.weight(.bold))
                Text(subtitle).foregroundStyle(.secondary)
            }
        }
    }

    /// "Fixes 2 CVEs, including one being exploited in the wild."
    private var subtitle: String {
        let cves = Set(selected.map(\.cve.id))
        guard !cves.isEmpty else { return "Nothing selected." }
        let exploited = Set(selected.filter(\.isKnownExploited).map(\.cve.id)).count
        var s = cves.count == 1 ? "Fixes 1 CVE" : "Fixes \(cves.count) CVEs"
        if exploited > 0 {
            s +=
                cves.count == 1
                ? ", which is being exploited in the wild"
                : exploited == 1
                    ? ", including one being exploited in the wild"
                    : ", including \(exploited) being exploited in the wild"
        }
        return s + "."
    }

    /// Each update with its tick box, what it upgrades, its source, and the CVEs it fixes.
    private var updateList: some View {
        VStack(spacing: 0) {
            ForEach(Array(updates.enumerated()), id: \.element.id) { index, u in
                if index > 0 { Divider() }
                Toggle(
                    isOn: Binding(
                        get: { included.contains(u.id) },
                        set: { on in
                            if on { included.insert(u.id) } else { included.remove(u.id) }
                        })
                ) {
                    HStack(spacing: 12) {
                        PackageIcon(item: u.item).frame(width: 30, height: 30)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(u.item.name).fontWeight(.semibold).lineLimit(1)
                            Text(source(u)).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                            if let notes = u.fix.notesLink {
                                Link(notes.title, destination: notes.url).font(.callout).help(notes.url.absoluteString)
                            }
                        }
                        Spacer(minLength: 8)
                        VStack(alignment: .trailing, spacing: 3) {
                            HStack(spacing: 5) {
                                if u.fixesExploited { ExploitedBadge() }
                                SeverityCapsule(severity: u.top.severity, score: u.top.score)
                            }
                            Text(u.cveIDs.count == 1 ? "fixes \(u.cveIDs[0])" : "fixes \(u.cveIDs.count) CVEs")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .help(u.cveIDs.joined(separator: "\n"))
                        }
                    }
                    .padding(.leading, 4)
                }
                .toggleStyle(.checkbox)
                .padding(.vertical, 10)
            }
        }
        .padding(.horizontal, 14)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(.separator, lineWidth: 0.5))
    }

    /// "3.14.10 → 3.14.11 · Homebrew", "… · App Store, finishes there".
    private func source(_ u: AvailableUpdate) -> String {
        let versions = "\(u.item.version) → \(FixResolver.plain(u.fix.toVersion))"
        switch u.fix.method {
        case .brewFormula, .brewCask: return "\(versions) · Homebrew"
        case .brewCaskReplace: return "\(versions) · Homebrew, replacing the copy installed outside it"
        case .appStore: return "\(versions) · App Store, finishes there"
        case .softwareUpdate:
            // Of two macOS updates, only the newer one runs: it includes the older one's fixes.
            let superseded = included.contains(u.id) && !fixes.contains { $0.key == u.fix.key }
            return "\(versions) · Apple Software Update" + (superseded ? ", included in the newer macOS update" : "")
        }
    }

    /// The steps in plain English, any warnings, and Scan again when updates finish.
    private var whatHappens: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("What happens").font(.headline)
            if fixes.isEmpty {
                Text("Tick at least one update.").foregroundStyle(.secondary)
            } else {
                ScriptSteps(steps: ScriptGenerator.steps(for: selected, rescan: rescan))
                ForEach(notes, id: \.self) { note in
                    Label(note, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Toggle("Scan again when updates finish", isOn: $rescan)
                .toggleStyle(.checkbox)
                .help("Confirms the updates removed the CVEs they were meant to fix")
                .padding(.top, 4)
        }
    }

    /// The script itself, folded away until asked for, with Copy.
    private var scriptSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            // A custom disclosure rather than DisclosureGroup: the group gives its content an
            // unbounded height, so the script's ScrollView could not size itself.
            Button {
                withAnimation(.easeInOut(duration: 0.2)) { showScript.toggle() }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(.degrees(showScript ? 90 : 0))
                    Text("Script")
                    Text("bash").font(.caption).foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(showScript ? "Hide the script" : "Show the script")

            if showScript {
                ScrollView {
                    Text(scriptText ?? AttributedString(displayScript))
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                }
                .frame(height: max(240, sheetHeight - 330))
                .background(Color(nsColor: .textBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator))
                .overlay(alignment: .topTrailing) {
                    Button("Copy") { CVEDetail.copy(displayScript) }
                        .controlSize(.small)
                        .padding(8)
                }
                if fixes.contains(where: { $0.method == .appStore }) {
                    Text(
                        "App Store updates can't be installed by a script, so the script opens each app's App Store page for you to finish the update there."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func launchedNote(_ url: URL) -> some View {
        Text(
            "Follow the progress in the Terminal window. "
                + (rescan
                    ? "When it finishes, D-Patch scans again and the list updates by itself."
                    : "When it finishes, click Scan Now to update the list.")
                + "\n\nScript: \(url.path)"
        )
        .foregroundStyle(.secondary)
        .textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
    }

    private var footer: some View {
        HStack {
            if launched == nil {
                Button("Save Script…") { save() }.disabled(fixes.isEmpty)
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(Self.title(fixes.count)) { patch() }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(fixes.isEmpty || isDemo)
                    .help(isDemo ? "Update is disabled while D-Patch is showing demo data." : "")
            } else {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
    }

    /// "Update", "Update 1 Item", "Update 3 Items".
    static func title(_ count: Int) -> String {
        count == 0 ? "Update" : count == 1 ? "Update 1 Item" : "Update \(count) Items"
    }

    private static let scriptAnchor = "script"

    /// Use most of the screen: the script is the main thing to read in this sheet.
    private var sheetWidth: CGFloat {
        let available = NSScreen.main?.visibleFrame.width ?? 1200
        return min(900, max(680, available - 100))
    }

    /// Three quarters of the parent window, so the script needs as little scrolling as possible.
    /// The sheet is tall even while the script is closed: macOS does not resize an already
    /// presented sheet when its content grows, so changing this when Script is toggled would clip
    /// the expanded content.
    private var sheetHeight: CGFloat {
        let parent = NSApp.windows
            .filter { !$0.isSheet && $0.isVisible }
            .max { $0.frame.height < $1.frame.height }
        let parentHeight = parent?.frame.height ?? (NSScreen.main?.visibleFrame.height ?? 900)
        let screenMax = ((parent?.screen ?? NSScreen.main)?.visibleFrame.height ?? parentHeight) - 40
        return min(max(parentHeight * 0.75, 560), screenMax)
    }

    private var notes: [String] {
        var n: [String] = []
        if fixes.contains(where: { [.brewCask, .brewCaskReplace].contains($0.method) }) {
            n.append("Quit the apps being updated first.")
        }
        if fixes.contains(where: { $0.method == .softwareUpdate }) {
            n.append("Apple updates ask for your administrator password in Terminal and may need a restart.")
        }
        if fixes.contains(where: { $0.method == .softwareUpdate && $0.summary.contains("major macOS upgrade") }) {
            n.append("This includes a major macOS upgrade. Untick it to stay on your current macOS version.")
        }
        return n
    }

    /// Writes the script as a .command file, which macOS opens and runs in the user's terminal app.
    private func patch() {
        guard !isDemo, !fixes.isEmpty else { return }
        let dir = Storage.base.appendingPathComponent("runs")
        let df = DateFormatter()
        df.dateFormat = "yyyyMMdd-HHmmss"
        let url = dir.appendingPathComponent("d-patch-\(df.string(from: Date())).command")
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try displayScript.write(to: url, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
        } catch {
            NSAlert(error: error).runModal()
            return
        }
        guard NSWorkspace.shared.open(url) else {
            NSAlert(
                error: NSError(
                    domain: "D-Patch", code: 1,
                    userInfo: [
                        NSLocalizedDescriptionKey:
                            "Could not open Terminal. Run the script yourself: bash \(ScriptGenerator.shellQuote(url.path))"
                    ])
            ).runModal()
            return
        }
        launched = url
        onLaunched()
    }

    private func save() {
        let panel = NSSavePanel()
        let df = DateFormatter()
        df.dateFormat = "yyyyMMdd-HHmm"
        panel.nameFieldStringValue = "d-patch-\(df.string(from: Date())).sh"
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        panel.allowedContentTypes = [UTType(filenameExtension: "sh") ?? .shellScript]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try ScriptGenerator.script(for: selected).write(to: url, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
            savedTo = url
        } catch {
            NSAlert(error: error).runModal()
        }
    }
}

/// Plain-English summary of what the script does: a sentence for one step, a numbered list for more.
private struct ScriptSteps: View {
    let steps: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if steps.count == 1 {
                Text(LocalizedStringKey(steps[0]))
            } else {
                ForEach(Array(steps.enumerated()), id: \.offset) { i, step in
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        // Wide enough for "99." on one line; 20 points wrapped the full stop from step 10.
                        Text("\(i + 1).").monospacedDigit().foregroundStyle(.secondary)
                            .lineLimit(1)
                            .frame(width: 28, alignment: .trailing)
                        Text(LocalizedStringKey(step))
                    }
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}

/// Clears the sheet's initial keyboard focus. SwiftUI focuses the first focusable control when a
/// sheet opens, which draws a focus ring on a button the user did not choose.
private struct NoInitialFocus: NSViewRepresentable {
    func makeNSView(context _: Context) -> NoInitialFocusView { NoInitialFocusView() }
    func updateNSView(_: NoInitialFocusView, context _: Context) {}
}

private final class NoInitialFocusView: NSView {
    private var observer: NSObjectProtocol?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if let observer {
            NotificationCenter.default.removeObserver(observer)
            self.observer = nil
        }
        guard let window else { return }
        window.initialFirstResponder = nil
        clearFocus()
        observer = NotificationCenter.default.addObserver(
            forName: NSWindow.didBecomeKeyNotification,
            object: window,
            queue: .main
        ) { [weak self] _ in
            self?.clearFocus()
        }
    }

    override func hitTest(_: NSPoint) -> NSView? { nil }

    private func clearFocus() {
        DispatchQueue.main.async { [weak self] in
            self?.window?.makeFirstResponder(nil)
        }
    }

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
    }
}

/// Highlights the patch script in bash colours for the current appearance. HighlightSwift's own
/// `CodeText` view highlights only after it appears, so expanding the Script section first showed
/// plain text and then faded the colours in; the sheet highlights up front instead and the
/// section renders coloured on its first frame.
enum ScriptHighlighter {
    private static let highlight = Highlight()

    /// HighlightSwift loads highlight.js through its SwiftPM resource bundle accessor, which
    /// fatalErrors when the bundle is missing (a damaged or wrongly packaged install), taking the
    /// whole sheet down with it. Only highlight when the bundle is present where the accessors
    /// look — the app's Contents/Resources and, for the accessor variant classic SwiftPM
    /// generates, next to the app bundle — and show plain text otherwise.
    private static let bundlePresent: Bool = {
        highlightJSReachable(in: [Bundle.main.resourceURL, Bundle.main.bundleURL].compactMap { $0 })
    }()

    /// True when a SwiftPM resource bundle under one of `directories` contains highlight.min.js,
    /// in either the nested (Contents/Resources) or flat layout.
    static func highlightJSReachable(in directories: [URL]) -> Bool {
        for directory in directories {
            let bundles =
                (try? FileManager.default.contentsOfDirectory(
                    at: directory, includingPropertiesForKeys: nil)) ?? []
            for bundle in bundles where bundle.pathExtension == "bundle" {
                for js in [
                    bundle.appendingPathComponent("highlight.min.js"),
                    bundle.appendingPathComponent("Contents/Resources/highlight.min.js"),
                ]
                where FileManager.default.fileExists(atPath: js.path) {
                    return true
                }
            }
        }
        return false
    }

    static func attributed(script: String, dark: Bool) async -> AttributedString? {
        guard bundlePresent else { return nil }
        return try? await highlight.attributedText(
            script, language: .bash,
            colors: dark ? .dark(.xcode) : .light(.xcode))
    }
}
