import AppKit
import Sparkle

/// Keeps D-Patch up to date with Sparkle: it reads the appcast on GitHub Pages, checks each update's
/// EdDSA signature and Developer ID, then installs it and relaunches. Sparkle shows its own windows.
@MainActor
final class UpdateChecker: ObservableObject {
    static let shared = UpdateChecker()

    private var controller: SPUStandardUpdaterController?
    private var observations: [NSKeyValueObservation] = []

    /// False while a check is under way, and before Sparkle has started.
    @Published private(set) var canCheck = false
    @Published private(set) var lastCheck: Date?

    /// This build's version; nil for a build without an Info.plist (e.g. `swift run`).
    static var currentVersion: String? {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
    }

    /// True when Sparkle is running; false for demo data and builds without a version or feed.
    var isAvailable: Bool { controller != nil }

    /// Starts Sparkle, which checks once a day while automatic checks are on.
    func start() {
        guard controller == nil, Self.currentVersion != nil,
            Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") != nil
        else { return }
        let controller = SPUStandardUpdaterController(
            startingUpdater: false, updaterDelegate: nil, userDriverDelegate: nil)
        let updater = controller.updater
        // Before Sparkle, "Check for D-Patch updates automatically" was D-Patch's own setting.
        // Carry a choice to turn it off over to Sparkle, once.
        if let old = Prefs.legacyCheckForUpdates {
            updater.automaticallyChecksForUpdates = old
            Prefs.legacyCheckForUpdates = nil
        }
        controller.startUpdater()
        self.controller = controller
        canCheck = updater.canCheckForUpdates
        lastCheck = updater.lastUpdateCheckDate
        observations = [
            updater.observe(\.canCheckForUpdates, options: [.new]) { [weak self] updater, _ in
                let can = updater.canCheckForUpdates
                let last = updater.lastUpdateCheckDate
                Task { @MainActor in
                    self?.canCheck = can
                    self?.lastCheck = last
                }
            }
        ]
    }

    func check() { controller?.checkForUpdates(nil) }

    var automaticallyChecks: Bool {
        get { controller?.updater.automaticallyChecksForUpdates ?? false }
        set {
            objectWillChange.send()
            controller?.updater.automaticallyChecksForUpdates = newValue
        }
    }

    var automaticallyDownloads: Bool {
        get { controller?.updater.automaticallyDownloadsUpdates ?? false }
        set {
            objectWillChange.send()
            controller?.updater.automaticallyDownloadsUpdates = newValue
        }
    }
}
