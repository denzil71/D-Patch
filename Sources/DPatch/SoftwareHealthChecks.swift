import Foundation

/// Software health, from what's installed: end of life, Homebrew deprecations, apps that aren't
/// notarized or need Rosetta, and background items. Only end of life uses the network: it asks
/// endoflife.date about product names (python, nodejs…), nothing else.
enum SoftwareHealthChecks {
    static let all: [AuditCheck] = [endOfLife, electron, deprecated, notarization, intelOnly, backgroundItems]

    static let brewCandidates = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]

    /// Homebrew's installed formulae and casks, or nil without Homebrew.
    static func brewInfo(_ runner: CommandRunning) async -> (path: String, info: [String: Any])? {
        for brew in brewCandidates {
            guard let out = await runner.run(brew, ["info", "--json=v2", "--installed"]), out.status == 0,
                let data = out.text.data(using: .utf8),
                let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { continue }
            return (brew, json)
        }
        return nil
    }

    private static func formulaRemoval(
        _ name: String, brew: String, runner: CommandRunning
    ) async -> (step: String, command: String?) {
        guard let out = await runner.run(brew, ["uses", "--installed", name]), out.status == 0 else {
            return ("D-Patch couldn't check which installed packages depend on \(name).", nil)
        }
        let dependents = out.text.split(whereSeparator: \.isWhitespace).map(String.init)
        guard dependents.isEmpty else {
            return ("Keep \(name) while these installed packages depend on it: \(listed(dependents)).", nil)
        }
        return (
            "Nothing installed depends on \(name), so you can remove it once you've switched over.",
            "brew uninstall \(name)"
        )
    }

    /// App bundles in /Applications and ~/Applications (D-Patch itself left out).
    static func apps(_ runner: CommandRunning) async -> [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        guard
            let out = await runner.run(
                "/usr/bin/find", ["/Applications", "\(home)/Applications", "-maxdepth", "1", "-name", "*.app"])
        else { return [] }
        return out.text.split(separator: "\n").map(String.init)
            .filter { $0.hasSuffix(".app") && !$0.hasSuffix("/D-Patch.app") }
            .sorted()
    }

    static func appName(_ path: String) -> String {
        ((path as NSString).lastPathComponent as NSString).deletingPathExtension
    }

    /// "Discord, VLC and 3 more".
    static func listed(_ names: [String], max: Int = 4) -> String {
        if names.count <= 1 { return names.first ?? "" }
        if names.count <= max { return names.dropLast().joined(separator: ", ") + " and " + names.last! }
        return names.prefix(max).joined(separator: ", ") + " and \(names.count - max) more"
    }
}

// MARK: End of life

extension SoftwareHealthChecks {
    /// A Homebrew formula's product on endoflife.date, and how many version parts name its release line.
    static let eolProducts: [String: (product: String, parts: Int)] = [
        "python": ("python", 2), "node": ("nodejs", 1), "postgresql": ("postgresql", 1), "ruby": ("ruby", 2),
        "php": ("php", 2), "go": ("go", 2), "openssl": ("openssl", 2), "mysql": ("mysql", 2),
        "redis": ("redis", 2), "nginx": ("nginx", 2),
    ]

    struct Tracked {
        var name: String
        var brewTarget: String?
        var version: String
        var product: String
        var cycle: String
    }

    /// The release line of `version`: "3.9.21" with 2 parts is "3.9".
    static func cycle(_ version: String, parts: Int) -> String {
        version.split(separator: "_").first.map { $0.split(separator: ".").prefix(parts).joined(separator: ".") }
            ?? version
    }

    /// When a release line stops getting fixes: a date, or nil if endoflife.date has none yet.
    /// `true` (already ended, no date) is returned as the distant past.
    static func endDate(_ cycle: [String: Any]) -> Date? {
        if let ended = cycle["eol"] as? Bool { return ended ? .distantPast : nil }
        guard let s = cycle["eol"] as? String else { return nil }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return f.date(from: s)
    }

    static let endOfLife = AuditCheck(id: "eol", title: "End of life") { runner in
        var tracked: [Tracked] = []
        let brew = await brewInfo(runner)
        if let formulae = brew?.info["formulae"] as? [[String: Any]] {
            for f in formulae {
                guard let name = f["name"] as? String,
                    let installed = (f["installed"] as? [[String: Any]])?.last?["version"] as? String
                else { continue }
                let base = String(name.split(separator: "@").first ?? Substring(name))
                if let p = eolProducts[base] {
                    tracked.append(
                        Tracked(
                            name: name, brewTarget: (f["full_name"] as? String) ?? name, version: installed,
                            product: p.product, cycle: cycle(installed, parts: p.parts))
                    )
                }
            }
        }
        if let mac = await runner.run("/usr/bin/sw_vers", ["-productVersion"]), mac.status == 0 {
            tracked.append(
                Tracked(
                    name: "macOS", brewTarget: nil, version: mac.text, product: "macos",
                    cycle: cycle(mac.text, parts: 1)))
        }
        let cmd = "endoflife.date/api/<product>.json"
        var results: [AuditResult] = []
        var supported: [String] = []
        var unknown: [String] = []
        var cache: [String: [[String: Any]]] = [:]
        let soon = Date().addingTimeInterval(90 * 86_400)
        let df = DateFormatter()
        df.dateStyle = .long
        for t in tracked {
            if cache[t.product] == nil {
                let out = await runner.run(
                    "/usr/bin/curl", ["-sf", "--max-time", "15", "https://endoflife.date/api/\(t.product).json"])
                cache[t.product] =
                    out.flatMap { $0.text.data(using: .utf8) }
                    .flatMap { try? JSONSerialization.jsonObject(with: $0) as? [[String: Any]] } ?? []
            }
            guard let line = cache[t.product]?.first(where: { ($0["cycle"] as? String) == t.cycle }) else {
                unknown.append("\(t.name) \(t.version)")
                continue
            }
            let end = endDate(line)
            let isMac = t.product == "macos"
            let label = isMac ? "macOS \(t.cycle)" : t.name
            let returned = "\(t.product) \(t.cycle): eol \(line["eol"].map { "\($0)" } ?? "unknown")"
            let ref = "endoflife.date/\(t.product)"
            guard let end, end <= soon else {
                supported.append(end.map { "\(label) (until \(df.string(from: $0)))" } ?? label)
                continue
            }
            let past = end <= Date()
            let when = end == .distantPast ? "" : (past ? " on \(df.string(from: end))" : " on \(df.string(from: end))")
            var removal: (step: String, command: String?)?
            if let brew, let target = t.brewTarget {
                removal = await formulaRemoval(target, brew: brew.path, runner: runner)
            }
            var steps =
                isMac
                ? [
                    "Open System Settings › General › Software Update.",
                    "Install the newest macOS this Mac supports. If it can't run a supported version, consider replacing it.",
                ]
                : [
                    "Install a supported version with Homebrew (brew search \(t.name.split(separator: "@").first ?? "")).",
                    "Move anything that uses \(t.name) over to it.",
                ]
            if let removal { steps.append(removal.step) }
            results.append(
                AuditResult(
                    id: "eol:\(t.name)", group: .software, status: past ? .recommended : .consider,
                    title: past ? "Replace \(label): it no longer gets fixes" : "\(label) stops getting fixes soon",
                    finding: past
                        ? "\(label) \(t.version) reached end of life\(when)."
                        : "\(label) \(t.version) reaches end of life\(when).",
                    why: past
                        ? "Software past its end of life gets no security fixes, so new holes stay open even if no CVE names them yet. There's no update for D-Patch to offer, because there isn't one."
                        : "After that date it gets no more security fixes. Moving to a newer version before then means you're never running unsupported software.",
                    steps: steps, pane: isMac ? .softwareUpdate : nil,
                    command: removal?.command,
                    checkedWith: "\(t.name) \(t.version) · \(cmd)", returned: returned, reference: ref))
        }
        if tracked.isEmpty {
            return [
                AuditResult(
                    id: "eol", group: .software, status: .passed, title: "No tracked software to check",
                    finding: "None of the installed software has end-of-life dates D-Patch knows about.",
                    checkedWith: "brew info --installed · sw_vers", returned: "nothing tracked")
            ]
        }
        if cache.values.allSatisfy(\.isEmpty) {
            return [
                AuditResult(
                    id: "eol", group: .software, status: .couldntCheck, title: "End of life",
                    finding: "D-Patch couldn't reach endoflife.date.",
                    why:
                        "Its end-of-life dates come from endoflife.date, which didn't answer. Check the connection and run the audit again.",
                    checkedWith: cmd, returned: "no answer")
            ]
        }
        if !supported.isEmpty {
            results.append(
                AuditResult(
                    id: "eol", group: .software, status: .passed,
                    title: supported.count == 1
                        ? "Tracked software is supported" : "\(supported.count) tracked products are supported",
                    finding: supported.joined(separator: "; ") + ".", checkedWith: cmd,
                    returned: unknown.isEmpty ? "all supported" : "not listed: " + unknown.joined(separator: ", "),
                    reference: "endoflife.date"))
        }
        return results
    }
}

// MARK: Electron

extension SoftwareHealthChecks {
    /// Apps built on an Electron release line that Electron no longer fixes: the Chromium inside them
    /// gets no security fixes, whatever the app's own version (docs/plans/bundled-components.md).
    static let electron = AuditCheck(id: "electron", title: "Apps on old Electron") { runner in
        let cmd = "Electron Framework's Info.plist · releases.electronjs.org/releases.json"
        let checked = await each(await apps(runner)) { app -> String? in
            guard
                let out = await runner.run(
                    "/usr/bin/defaults",
                    [
                        "read",
                        "\(app)/\(BundledComponents.electronPlist.replacingOccurrences(of: ".plist", with: ""))",
                        "CFBundleVersion",
                    ]),
                out.status == 0
            else { return nil }
            return BundledComponents.leadingVersion(out.text)
        }
        let electronApps = checked.compactMap { app, v in v.map { (name: appName(app), version: $0) } }
        if electronApps.isEmpty {
            return AuditResult(
                id: "electron", group: .software, status: .passed, title: "No apps use Electron",
                finding: "No app bundles Electron, so none carries its own copy of Chromium.",
                checkedWith: cmd, returned: "no Electron apps")
        }
        guard
            let out = await runner.run(
                "/usr/bin/curl", ["-sf", "--max-time", "30", ElectronReleases.url.absoluteString]),
            out.status == 0, let data = out.text.data(using: .utf8), let releases = try? ElectronReleases(data: data)
        else {
            return AuditResult(
                id: "electron", group: .software, status: .couldntCheck, title: "Apps on old Electron",
                finding: "D-Patch couldn't download Electron's release list.",
                why:
                    "It says which Electron versions still get security fixes. Check the connection and run the audit again.",
                checkedWith: cmd, returned: "no answer")
        }
        let old = electronApps.filter { releases.line(for: $0.version)?.status == .unsupported }
        let evidence = electronApps.map { "\($0.name): Electron \($0.version)" }.joined(separator: ", ")
        guard !old.isEmpty else {
            return AuditResult(
                id: "electron", group: .software, status: .passed,
                title: electronApps.count == 1
                    ? "1 Electron app is supported" : "\(electronApps.count) Electron apps are supported",
                finding: "Every app built on Electron uses a release line that still gets security fixes ("
                    + releases.supportedMajors.map(String.init).joined(separator: ", ") + ").",
                checkedWith: cmd, returned: evidence)
        }
        let names = old.map(\.name)
        return AuditResult(
            id: "electron", group: .software, status: .recommended,
            title: old.count == 1
                ? "Update \(names[0]): its Electron no longer gets fixes" : "Update \(old.count) apps on old Electron",
            finding: old.map { "\($0.name) uses Electron \($0.version)" }.joined(separator: "; ")
                + ". Electron only fixes its newest three release lines ("
                + releases.supportedMajors.map(String.init).joined(separator: ", ") + ").",
            why:
                "Electron apps carry their own copy of Chromium, and an unsupported Electron line gets none of Chrome's security fixes, so the app is open to them whatever its own version.",
            steps: [
                "Update \(listed(names)) to the newest version: the developer may have moved to a supported Electron.",
                "If the newest version still uses an old Electron, ask the developer, or look for an alternative that's maintained.",
            ],
            checkedWith: cmd, returned: evidence, reference: "electronjs.org/docs/latest/tutorial/electron-timelines")
    }
}

// MARK: Homebrew deprecations

extension SoftwareHealthChecks {
    static let deprecated = AuditCheck(id: "deprecated", title: "Homebrew deprecations") { runner in
        let cmd = "brew info --json=v2 --installed"
        guard let (brew, info) = await brewInfo(runner) else {
            return [
                AuditResult(
                    id: "deprecated", group: .software, status: .passed, title: "Homebrew isn't installed",
                    finding: "Nothing to check.", checkedWith: cmd, returned: "brew not found")
            ]
        }
        var results: [AuditResult] = []
        let items =
            ((info["formulae"] as? [[String: Any]]) ?? []).map { ($0, "formula") }
            + ((info["casks"] as? [[String: Any]]) ?? []).map { ($0, "cask") }
        for (item, kind) in items {
            let disabled = item["disabled"] as? Bool ?? false
            guard disabled || (item["deprecated"] as? Bool ?? false),
                let name = (item[kind == "formula" ? "name" : "token"] as? String)
            else { continue }
            let reason = (item[disabled ? "disable_reason" : "deprecation_reason"] as? String)?
                .replacingOccurrences(of: "_", with: " ")
            let replacement =
                (item["deprecation_replacement_formula"] as? String)
                ?? (item["deprecation_replacement_cask"] as? String)
            var steps = ["See why, and what replaces it: brew info \(name)"]
            if let replacement { steps.append("Install the replacement: brew install \(replacement)") }
            var command: String?
            if kind == "formula" {
                let target = (item["full_name"] as? String) ?? name
                let removal = await formulaRemoval(target, brew: brew, runner: runner)
                steps.append(removal.step)
                command = removal.command
            } else {
                steps.append("Remove once you no longer need it.")
                command = "brew uninstall --cask \(name)"
            }
            results.append(
                AuditResult(
                    id: "deprecated:\(name)", group: .software, status: disabled ? .recommended : .consider,
                    title: disabled ? "Replace \(name): Homebrew has disabled it" : "\(name) is deprecated in Homebrew",
                    finding: "Homebrew \(disabled ? "has disabled" : "has deprecated") this \(kind)"
                        + (reason.map { " (\($0))" } ?? "") + ".",
                    why: disabled
                        ? "A disabled \(kind) can't be installed or upgraded any more, so it gets no fixes through Homebrew."
                        : "Homebrew is phasing it out: it still works, but will stop getting updates and will later be disabled.",
                    steps: steps, command: command,
                    checkedWith: cmd,
                    returned: "\(disabled ? "disabled" : "deprecated"): \(reason ?? "no reason given")",
                    reference: "docs.brew.sh/Deprecating-Disabling-and-Removing-Formulae"))
        }
        if results.isEmpty {
            results.append(
                AuditResult(
                    id: "deprecated", group: .software, status: .passed, title: "Nothing installed is deprecated",
                    finding: "Homebrew still supports everything installed.", checkedWith: cmd, returned: "none"))
        }
        return results
    }
}

// MARK: Apps

extension SoftwareHealthChecks {
    /// Runs `body` on each item, at most `width` at a time (Gatekeeper is slow on big apps and
    /// slower still with many at once), keeping the items' order.
    static func each<T: Sendable>(
        _ items: [String], width: Int = 6, _ body: @escaping @Sendable (String) async -> T
    ) async -> [(String, T)] {
        await withTaskGroup(of: (Int, String, T).self) { group in
            var next = 0
            var out: [(Int, String, T)] = []
            func start() {
                guard next < items.count else { return }
                let (i, item) = (next, items[next])
                group.addTask { (i, item, await body(item)) }
                next += 1
            }
            for _ in 0..<width { start() }
            for await r in group {
                out.append(r)
                start()
            }
            return out.sorted { $0.0 < $1.0 }.map { ($0.1, $0.2) }
        }
    }

    /// Notarized, from the App Store, or Apple's own, per Gatekeeper's assessment (which reports the
    /// source even when Gatekeeper is off).
    static func isTrusted(_ assessment: String) -> Bool {
        ["source=Notarized Developer ID", "source=Mac App Store", "source=Apple System", "source=Apple"].contains {
            assessment.contains($0)
        }
    }

    /// What an app that isn't notarized is: signed by its developer (who), or not signed at all.
    enum Signing: Equatable {
        case trusted
        /// Signed, and Gatekeeper said "source=Developer ID": not notarized.
        case developer(String)
        /// Signed, but Gatekeeper named no source (as it can when it's off), so notarization is unconfirmed.
        case unconfirmed(String)
        case unsigned
    }

    /// `codesign -dv --verbose=2` output: the first Authority line names the signer, else its team
    /// ID; ad hoc or none means unsigned.
    static func signer(_ codesign: String) -> String? {
        guard !codesign.contains("Signature=adhoc"), !codesign.contains("not signed") else { return nil }
        let lines = codesign.split(separator: "\n")
        guard let line = lines.first(where: { $0.hasPrefix("Authority=") }) else {
            let team = lines.first { $0.hasPrefix("TeamIdentifier=") }?.dropFirst("TeamIdentifier=".count)
            return team.flatMap { $0 == "not set" ? nil : "developer team \($0)" }
        }
        let who = line.dropFirst("Authority=".count)
            .replacingOccurrences(of: "Developer ID Application: ", with: "")
            .replacingOccurrences(of: #" \([A-Z0-9]+\)$"#, with: "", options: .regularExpression)
        return who
    }

    static let notarization = AuditCheck(id: "notarized", title: "Notarized apps") { runner in
        let apps = await apps(runner)
        let cmd = "spctl -a -t exec -vv <app>, codesign -dv --verbose=2 <app>"
        let checked = await each(apps) { app -> Signing? in
            // App Store apps carry a receipt, which skips Gatekeeper's slow check of big apps like Xcode.
            if await runner.run("/bin/test", ["-e", "\(app)/Contents/_MASReceipt/receipt"])?.status == 0 {
                return .trusted
            }
            guard let assessment = await runner.run("/usr/sbin/spctl", ["-a", "-t", "exec", "-vv", app]) else {
                return nil
            }
            if isTrusted(assessment.text) { return .trusted }
            let sig = await runner.run("/usr/bin/codesign", ["-dv", "--verbose=2", app])
            guard let who = signer(sig?.text ?? "") else { return .unsigned }
            return assessment.text.contains("source=Developer ID") ? .developer(who) : .unconfirmed(who)
        }
        let signedOnly = checked.compactMap { item -> String? in
            if case .developer(let who)? = item.1 { return "\(appName(item.0)) (signed by \(who))" }
            return nil
        }
        let unconfirmed = checked.compactMap { item -> String? in
            if case .unconfirmed(let who)? = item.1 { return "\(appName(item.0)) (signed by \(who))" }
            return nil
        }
        let unsigned = checked.filter { $0.1 == .unsigned }.map { appName($0.0) }
        let unanswered = checked.filter { $0.1 == nil }.map { appName($0.0) }
        let notes = unanswered.isEmpty ? "" : " Not checked (no answer): \(listed(unanswered))."
        if signedOnly.isEmpty && unsigned.isEmpty && unconfirmed.isEmpty {
            return AuditResult(
                id: "notarized", group: .software, status: .passed, title: "Every app is notarized",
                finding:
                    "\(apps.count - unanswered.count) apps come from identified developers, the App Store or Apple."
                    + notes,
                checkedWith: cmd, returned: "all accepted")
        }
        let n = signedOnly.count + unsigned.count + unconfirmed.count
        var finding: [String] = []
        if !unsigned.isEmpty { finding.append("Not signed: \(listed(unsigned, max: 6)).") }
        if !signedOnly.isEmpty { finding.append("Signed but not notarized: \(listed(signedOnly, max: 6)).") }
        if !unconfirmed.isEmpty {
            finding.append("Signed, but Gatekeeper couldn't confirm notarization: \(listed(unconfirmed, max: 6)).")
        }
        return AuditResult(
            id: "notarized", group: .software, status: .info,
            title: n == 1 ? "1 app isn't confirmed as notarized" : "\(n) apps aren't confirmed as notarized",
            finding: finding.joined(separator: " ") + notes,
            why:
                "Apple notarizes apps from identified developers after scanning them for malware. One that isn't "
                + "can be fine: an older app from a known developer, open-source software, or one you built yourself. "
                + "But if you don't recognise where one came from, replace it with a copy from the developer.",
            steps: [
                "For each app, check you know where it came from.",
                "If not, delete it and download it again from the developer's own site or the App Store.",
                "For a signed app, the developer may have a newer, notarized version.",
            ],
            checkedWith: cmd, returned: (unsigned + signedOnly + unconfirmed).joined(separator: ", "))
    }

    static let intelOnly = AuditCheck(id: "intel", title: "Intel-only apps") { runner in
        let apps = await apps(runner)
        let cmd = "lipo -archs <app executable>"
        let checked = await each(apps) { app -> String? in
            guard
                let exe = await runner.run(
                    "/usr/bin/defaults", ["read", "\(app)/Contents/Info", "CFBundleExecutable"]),
                exe.status == 0
            else { return nil }
            return await runner.run("/usr/bin/lipo", ["-archs", "\(app)/Contents/MacOS/\(exe.text)"])?.text
        }
        let intel = checked.filter { ($0.1 ?? "").split(separator: " ") == ["x86_64"] }.map { appName($0.0) }
        if intel.isEmpty {
            return AuditResult(
                id: "intel", group: .software, status: .passed, title: "Every app runs natively",
                finding: "None needs Rosetta.", checkedWith: cmd, returned: "no x86_64-only apps")
        }
        return AuditResult(
            id: "intel", group: .software, status: .consider,
            title: intel.count == 1 ? "1 app needs Rosetta" : "\(intel.count) apps need Rosetta",
            finding: listed(intel) + (intel.count == 1 ? " is" : " are") + " built for Intel Macs only.",
            why:
                "Intel-only apps run through Rosetta, which Apple has said will be limited after macOS 27. They're also often apps that are no longer maintained, so they may stop getting security fixes.",
            steps: [
                "Check the developer's site or the App Store for a version for Apple silicon (or Universal).",
                "If there isn't one, look for an alternative that's still maintained.",
            ],
            checkedWith: cmd, returned: intel.joined(separator: ", "))
    }
}

// MARK: Background items

extension SoftwareHealthChecks {
    static let launchDirectories: [String] = {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return ["\(home)/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"]
    }()

    static let backgroundItems = AuditCheck(id: "background", title: "Background items") { runner in
        let cmd = "find ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons -name *.plist"
        guard let found = await runner.run("/usr/bin/find", launchDirectories + ["-maxdepth", "1", "-name", "*.plist"])
        else {
            return AuditResult(
                id: "background", group: .software, status: .couldntCheck, title: "Background items",
                finding: "D-Patch couldn't list them.", why: "Check them in System Settings › General › Login Items.",
                checkedWith: cmd, returned: "no answer")
        }
        let plists = found.text.split(separator: "\n").map(String.init).filter {
            !(($0 as NSString).lastPathComponent.hasPrefix("com.apple."))
        }
        let checked = await each(plists) { plist -> (program: String?, exists: Bool, signed: Bool) in
            var program = await runner.run("/usr/bin/plutil", ["-extract", "Program", "raw", "-o", "-", plist])
            if program?.status != 0 {
                program = await runner.run(
                    "/usr/bin/plutil", ["-extract", "ProgramArguments.0", "raw", "-o", "-", plist])
            }
            guard let path = program, path.status == 0, !path.text.isEmpty else { return (nil, true, true) }
            let exists = await runner.run("/bin/test", ["-e", path.text])?.status == 0
            let signed = exists ? await runner.run("/usr/bin/codesign", ["-v", path.text])?.status == 0 : true
            return (path.text, exists, signed)
        }
        let label = { (plist: String) in ((plist as NSString).lastPathComponent as NSString).deletingPathExtension }
        let missing = checked.filter { $0.1.program != nil && !$0.1.exists }.map { label($0.0) }
        let unsigned = checked.filter { $0.1.exists && !$0.1.signed }.map { label($0.0) }
        if !missing.isEmpty {
            return AuditResult(
                id: "background", group: .software, status: .consider,
                title: missing.count == 1
                    ? "1 background item is left over" : "\(missing.count) background items are left over",
                finding: listed(missing) + " point\(missing.count == 1 ? "s" : "") to a program that no longer exists.",
                why:
                    "These start at login but their app has been deleted. They do nothing now, but a leftover item is a place something else could hide, and they clutter Login Items."
                    + (unsigned.isEmpty
                        ? "" : " Also, \(listed(unsigned)) run\(unsigned.count == 1 ? "s" : "") an unsigned program."),
                steps: [
                    "Open System Settings › General › Login Items & Extensions.",
                    "Under Allow in the Background, turn off the items for apps you've removed.",
                    "To remove one completely, delete its .plist file from the LaunchAgents or LaunchDaemons folder.",
                ],
                checkedWith: cmd, returned: "missing: " + missing.joined(separator: ", "))
        }
        if !unsigned.isEmpty {
            return AuditResult(
                id: "background", group: .software, status: .info,
                title: unsigned.count == 1
                    ? "1 background item runs an unsigned program"
                    : "\(unsigned.count) background items run unsigned programs",
                finding: listed(unsigned) + ".",
                why:
                    "Programs that start in the background are usually signed by their developer. Unsigned ones are common for tools you installed yourself (with Homebrew, say), but if you don't recognise one, find out what installed it.",
                steps: [
                    "Open System Settings › General › Login Items & Extensions to see what each belongs to.",
                    "Turn off any you don't recognise.",
                ],
                checkedWith: cmd, returned: "unsigned: " + unsigned.joined(separator: ", "))
        }
        return AuditResult(
            id: "background", group: .software, status: .passed, title: "Background items look right",
            finding: plists.isEmpty
                ? "No third-party items start at login."
                : "\(plists.count) third-party item\(plists.count == 1 ? "" : "s"), each signed and present.",
            checkedWith: cmd, returned: "\(plists.count) checked")
    }
}
