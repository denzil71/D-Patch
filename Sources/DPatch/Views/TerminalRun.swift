import AppKit
import SwiftTerm
import SwiftUI

/// Runs a script on a pseudo-terminal inside the app, so Homebrew's progress output, its y/N
/// questions and sudo's password prompt all work without opening the user's terminal app.
@MainActor
final class TerminalRun: NSObject, ObservableObject, LocalProcessTerminalViewDelegate {
    enum Phase: Equatable {
        case idle
        case running
        /// The exit status, or nil when the script was ended by a signal (e.g. Stop).
        case finished(Int32?)
        case failedToStart(String)
    }

    @Published private(set) var phase: Phase = .idle {
        didSet {
            if phase == .running {
                Self.running[ObjectIdentifier(self)] = self
            } else {
                Self.running[ObjectIdentifier(self)] = nil
            }
        }
    }
    /// True once the user asked to stop, so the result reads "Stopped" rather than as a failure.
    @Published private(set) var stopRequested = false

    let view: FocusingTerminalView

    override init() {
        view = FocusingTerminalView(frame: NSRect(x: 0, y: 0, width: 800, height: 400))
        super.init()
        view.processDelegate = self
        view.font = NSFont.monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        view.optionAsMetaKey = false
        // The default 500 lines would drop the start of a long Homebrew run from the saved log
        // and from the failures the sheet lists.
        view.changeScrollback(100_000)
    }

    var isRunning: Bool { phase == .running }

    /// The runs whose script is still going, so quitting D-Patch can stop them first: quitting
    /// closes the terminal, which ends the script and whatever it was installing part way through.
    private static var running: [ObjectIdentifier: TerminalRun] = [:]

    static var anyRunning: Bool { !running.isEmpty }

    /// Stops every run, then calls `done` once they have all ended, or after `timeout` if one won't.
    static func stopAll(timeout: TimeInterval = 5, then done: @escaping @MainActor () -> Void) {
        for run in running.values { run.stop() }
        let deadline = Date().addingTimeInterval(timeout)
        func check() {
            if running.isEmpty || Date() >= deadline {
                done()
            } else {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { MainActor.assumeIsolated { check() } }
            }
        }
        check()
    }

    /// Runs `script` with bash. A GUI app inherits launchd's minimal PATH, so the usual Homebrew
    /// locations are put first; Homebrew and sudo need nothing else from a login shell.
    func start(script: URL) {
        guard phase == .idle else { return }
        var env = Terminal.getEnvironmentVariables(termName: "xterm-256color")
        let inherited = ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin:/usr/sbin:/sbin"
        env.append("PATH=/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:\(inherited)")
        // Homebrew otherwise pauses on "Press RETURN" hints and auto-updates mid-run.
        env.append("HOMEBREW_NO_ENV_HINTS=1")
        phase = .running
        view.startProcess(
            executable: "/bin/bash", args: [script.path], environment: env,
            currentDirectory: FileManager.default.homeDirectoryForCurrentUser.path)
        // Usually not in a window yet; FocusingTerminalView takes focus when SwiftUI adds it.
        view.focus()
    }

    /// Interrupts the script and everything it started, like pressing Control-C in a terminal.
    /// bash runs scripts without job control, so the script and its children share the shell's
    /// process group.
    func stop() {
        guard isRunning else { return }
        stopRequested = true
        let pid = view.process.shellPid
        if pid > 0 {
            kill(-pid, SIGINT)
            // A process that ignores Control-C (e.g. a stuck installer) still gets ended.
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
                guard let self, self.isRunning else { return }
                kill(-pid, SIGTERM)
            }
        } else {
            view.terminate()
        }
    }

    /// Everything the terminal printed, for saving as a log.
    /// Trailing spaces (the terminal pads each row) and blank rows at the end are dropped.
    var transcript: String {
        let raw = String(decoding: view.getBufferAsData(kind: .normal, encoding: .utf8), as: UTF8.self)
        var lines = raw.components(separatedBy: "\n").map { line in
            String(line.reversed().drop { $0 == " " }.reversed())
        }
        while lines.last?.isEmpty == true { lines.removeLast() }
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: LocalProcessTerminalViewDelegate

    func sizeChanged(source _: LocalProcessTerminalView, newCols _: Int, newRows _: Int) {}
    func setTerminalTitle(source _: LocalProcessTerminalView, title _: String) {}
    func hostCurrentDirectoryUpdate(source _: TerminalView, directory _: String?) {}

    func processTerminated(source _: TerminalView, exitCode: Int32?) {
        phase = .finished(exitCode)
    }

    func processFailedToStart(source _: TerminalView, error: LocalProcessError) {
        phase = .failedToStart(String(describing: error))
    }
}

/// SwiftTerm's view, made to take keyboard focus the way a terminal window does, so answers typed
/// at Homebrew's y/N questions and sudo's password prompt reach the script.
///
/// It focuses itself once SwiftUI has put it in the sheet (the run starts before that, so focusing
/// at start does nothing), and on every click: AppKit only moves focus on a click in the key
/// window, so a click that brings D-Patch back from another app would otherwise not focus it.
final class FocusingTerminalView: LocalProcessTerminalView {
    /// Makes the terminal the window's first responder, now or as soon as it has a window.
    func focus() {
        guard let window else { return }
        if window.firstResponder !== self { window.makeFirstResponder(self) }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        // After SwiftUI finishes the update that added the view, or it may reset focus.
        DispatchQueue.main.async { [weak self] in self?.focus() }
    }

    override func mouseDown(with event: NSEvent) {
        focus()
        super.mouseDown(with: event)
    }

    /// One click both brings D-Patch forward and focuses the terminal.
    override func acceptsFirstMouse(for _: NSEvent?) -> Bool { true }
}

/// Hosts the run's terminal view in SwiftUI.
struct TerminalRunView: NSViewRepresentable {
    @ObservedObject var run: TerminalRun

    func makeNSView(context _: Context) -> FocusingTerminalView { run.view }

    func updateNSView(_: FocusingTerminalView, context _: Context) {}
}
