#if DEBUG
    import AppKit
    import SwiftUI

    /// Debug builds only: `DPatch --snapshot out.png [--view V] [--select N] [--tick-all]` renders the main
    /// window offscreen from the saved results, with the first N CVEs of view V selected, to check layout
    /// without a screen.
    /// `--patch-sheet` renders the Patch sheet for every finding instead (`--show-script` opens its Script section);
    /// `--settings` renders the Settings pane; `--patch-button` the Patch Selected button at several counts. `--show-levels`, `--fix` and `--hide-major` set the list filters.
    enum Snapshot {
        private static var args0: [String] { CommandLine.arguments }
        @MainActor
        static func render(to path: String) {
            _ = NSApplication.shared
            NetworkModel.shared.start()
            // --remote shows the results as another Mac's, read-only (as a network admin sees them).
            let local = AppModel()
            let model =
                args0.contains("--remote")
                ? AppModel(
                    remote: RemoteMac(
                        name: "Reception iMac",
                        status: .make(name: "Reception iMac", result: local.result, audit: local.audit)),
                    result: local.result, audit: local.audit)
                : local
            let args = CommandLine.arguments
            // --view attention|all|fixable|exploited|item:<name>, then --select N (the first N CVEs, default 1)
            if let i = args.firstIndex(of: "--view"), let v = args[safe: i + 1] {
                let views: [String: SidebarItem] = [
                    "attention": .attention, "all": .all, "fixable": .fixable, "exploited": .exploited,
                    "overview": .overview, "audit": .audit, "history": .history,
                ]
                if v == "network" {
                    model.sidebar = NetworkModel.shared.macs.first.map { .network($0.id) } ?? .overview
                } else if v.hasPrefix("item:") {
                    let name = String(v.dropFirst(5))
                    model.sidebar = model.packages.first { $0.item.name == name }.map { .item($0.id) } ?? .all
                } else {
                    model.sidebar = views[v] ?? .all
                }
            }
            let selectCount = args.firstIndex(of: "--select").flatMap { Int(args[safe: $0 + 1] ?? "") } ?? 1
            // Filter states: --show-levels HIGH,LOW  --fix apple|homebrew|appStore  --hide-major
            if let i = args.firstIndex(of: "--show-levels"), let v = args[safe: i + 1] {
                model.severityFilter = Set(v.split(separator: ",").compactMap { Severity(rawValue: String($0)) })
            }
            if let i = args.firstIndex(of: "--fix"), let v = args[safe: i + 1] {
                model.fixFilter = ["homebrew": .homebrew, "appStore": .appStore, "apple": .apple][v]
            }
            model.hideMajorUpgrades = args.contains("--hide-major")
            if let i = args.firstIndex(of: "--order"), let v = args[safe: i + 1] {
                model.order = ListOrder.allCases.first { $0.rawValue.lowercased() == v.lowercased() } ?? .severity
            }
            model.selection = Set(model.visibleEntries.prefix(selectCount).map(\.id))
            model.auditSelection = model.audit?.results.sorted { $0.status < $1.status }.first?.id
            if args.contains("--tick-all") { model.setAllVisible(true) }

            if args.contains("--patch-button") {
                // The toolbar isn't drawn offscreen, so render the Patch Selected button at several counts.
                let counts = [0, 1, 9, 42, 99, 100, 168]
                let host = NSHostingView(
                    rootView: VStack(alignment: .leading, spacing: 8) {
                        ForEach(counts, id: \.self) { n in
                            HStack {
                                PatchButton(count: n) {}
                                Text("\(n) ticked").foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(16)
                    .background(Color(nsColor: .windowBackgroundColor)))
                let window = NSWindow(
                    contentRect: NSRect(x: 0, y: 0, width: 360, height: 320), styleMask: [.titled], backing: .buffered,
                    defer: false)
                window.contentView = host
                writeFitted(host, to: path)
                return
            }
            if args.contains("--settings") || args.contains("--network-settings") || args.contains("--settings-tab") {
                // --settings-tab scanning|display|databases|network|updates draws one tab on its own.
                let tabs: [String: AnyView] = [
                    "scanning": AnyView(ScanSettings()), "display": AnyView(DisplaySettings()),
                    "databases": AnyView(DatabaseSettings()), "network": AnyView(NetworkSettings()),
                    "updates": AnyView(UpdateSettings()),
                ]
                let tab = args.firstIndex(of: "--settings-tab").flatMap { args[safe: $0 + 1] }.flatMap { tabs[$0] }
                let settings =
                    args.contains("--network-settings") ? AnyView(NetworkSettings()) : tab ?? AnyView(SettingsView())
                let host = NSHostingView(rootView: settings.background(Color(nsColor: .windowBackgroundColor)))
                let window = NSWindow(
                    contentRect: NSRect(x: 0, y: 0, width: 480, height: 700), styleMask: [.titled], backing: .buffered,
                    defer: false)
                window.contentView = host
                writeFitted(host, to: path)
                return
            }
            // The patch sheet sizes itself (it takes most of its parent window), so fit the window
            // to the sheet instead of drawing it into a fixed 680x900 frame.
            let root: AnyView =
                args.contains("--patch-sheet")
                ? AnyView(
                    PatchSheet(
                        request: PatchRequest(findings: model.findings), showScript: args.contains("--show-script")
                    ).background(Color(nsColor: .windowBackgroundColor)))
                : AnyView(
                    ContentView().environmentObject(model).frame(width: 1360, height: 820)
                        .background(Color(nsColor: .windowBackgroundColor)))
            let host = NSHostingView(rootView: root)
            let window = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 1360, height: 820), styleMask: [.titled], backing: .buffered,
                defer: false)
            window.contentView = host
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(1.0))
            if args.contains("--patch-sheet") { host.setFrameSize(host.fittingSize) }
            host.layoutSubtreeIfNeeded()

            guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
            host.cacheDisplay(in: host.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
            print("Wrote \(path)")
        }
    }

    extension Snapshot {
        /// Lets the view lay out, fits the view to its content and writes it as a PNG.
        @MainActor
        fileprivate static func writeFitted(_ host: NSView, to path: String) {
            RunLoop.main.run(until: Date().addingTimeInterval(1.0))
            host.setFrameSize(host.fittingSize)
            host.layoutSubtreeIfNeeded()
            guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
            host.cacheDisplay(in: host.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
            print("Wrote \(path)")
        }
    }

    extension Array {
        fileprivate subscript(safe i: Int) -> Element? { indices.contains(i) ? self[i] : nil }
    }
#endif
