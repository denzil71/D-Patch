import Foundation

/// Builds a bash script that installs the fixes for the selected findings.
enum ScriptGenerator {
    /// `confirm`: ask before changing anything (the app asks itself before it runs a script).
    /// `rescan`: path of the D-Patch executable to rescan with afterwards, so the app's list refreshes.
    static func script(
        for findings: [Finding], confirm: Bool = true, rescan: String? = nil,
        date: Date = Date()
    ) -> String {
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd HH:mm"
        let os = Inventory.macOSItem().version
        let host = Host.current().localizedName ?? ProcessInfo.processInfo.hostName

        var lines = [
            "#!/usr/bin/env bash",
            "# D-Patch remediation script",
            "# Generated \(df.string(from: date)) on \(host) (macOS \(os))",
            "#",
            "# Addresses:",
        ]
        for f in findings.sorted(by: { $0.cve.id < $1.cve.id }) {
            let line =
                "#   \(f.cve.id)  \(f.cve.severity.rawValue) \(f.cve.score)  \(f.item.name) \(f.item.version), fixed in \(f.fixedIn)"
            lines.append(line.components(separatedBy: .newlines).joined(separator: " "))
        }

        let fixes = self.fixes(for: findings)
        let needsBrew = fixes.contains { [.brewFormula, .brewCask, .brewCaskReplace].contains($0.method) }

        lines += [
            "",
            "set -uo pipefail",
            "",
            "failures=()",
            "run() {",
            "  echo",
            "  echo \"==> $*\"",
            "  if ! \"$@\"; then",
            "    failures+=(\"$*\")",
            "    echo \"!! failed: $*\"",
            "  fi",
            "}",
            "",
            "echo \"D-Patch will apply \(fixes.count) update(s):\"",
        ]
        for fix in fixes { lines.append("echo \"  - \(escapeDQ(fix.summary))\"") }
        if confirm {
            lines += [
                "if [[ \"${1:-}\" != \"-y\" ]]; then",
                "  read -r -p \"Continue? [y/N] \" answer",
                "  [[ \"$answer\" =~ ^[Yy]$ ]] || { echo \"Cancelled.\"; exit 0; }",
                "fi",
            ]
        }

        if needsBrew {
            lines += [
                "",
                "BREW=\"$(command -v brew || true)\"",
                "for p in /opt/homebrew/bin/brew /usr/local/bin/brew; do [[ -z \"$BREW\" && -x \"$p\" ]] && BREW=\"$p\"; done",
                "if [[ -z \"$BREW\" ]]; then echo \"Homebrew is required but was not found.\"; exit 1; fi",
                "run \"$BREW\" update",
            ]
        }

        var section: FixMethod?
        for fix in fixes {
            if fix.method != section {
                section = fix.method
                lines.append("")
                switch fix.method {
                case .brewFormula: lines.append("# Homebrew formulae")
                case .brewCask: lines.append("# Homebrew casks")
                case .brewCaskReplace:
                    lines.append("# Apps installed outside Homebrew: replace them with the current Homebrew cask")
                case .appStore:
                    lines.append(
                        "# Mac App Store apps can't be updated by a script: open each one's page to finish there")
                case .softwareUpdate:
                    lines.append("# Apple software updates (needs an administrator password)")
                case .vendor:
                    lines.append(
                        "# Apps that update themselves: open each one, then choose Check for Updates in its menu")
                }
            }
            lines.append("run " + command(for: fix, brew: "\"$BREW\""))
        }

        if let exe = rescan {
            lines += [
                "", "echo", "echo \"==> Rescanning so D-Patch shows what is still open…\"",
                "\(shellQuote(exe)) --scan | tail -1",
            ]
        }
        lines += [
            "",
            "echo",
            "if (( ${#failures[@]} )); then",
            "  echo \"Finished with ${#failures[@]} failure(s):\"",
            "  printf '  %s\\n' \"${failures[@]}\"",
            "  exit 1",
            "fi",
            "echo \"All updates applied.\"",
        ]
        if fixes.contains(where: { $0.method == .softwareUpdate }) {
            lines.append("echo \"Apple updates may need a restart to take effect.\"")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// One action per fix target, even when it closes several CVEs, in the order the script runs them.
    static func fixes(for findings: [Finding]) -> [Fix] {
        var fixes: [Fix] = []
        for fix in findings.compactMap(\.fix)
        where !fixes.contains(where: { $0.method == fix.method && $0.target == fix.target }) {
            fixes.append(fix)
        }
        // A newer macOS update includes the fixes of an older one; install only the newest.
        let macOS = fixes.filter { $0.method == .softwareUpdate && $0.target.hasPrefix("macOS") }
        if let newest = macOS.max(by: { Version.isLess($0.toVersion, $1.toVersion) }) {
            fixes.removeAll {
                $0.method == .softwareUpdate && $0.target.hasPrefix("macOS") && $0.target != newest.target
            }
        }
        let order: [FixMethod] = [.brewFormula, .brewCask, .brewCaskReplace, .vendor, .appStore, .softwareUpdate]
        fixes.sort { (order.firstIndex(of: $0.method)!, $0.target) < (order.firstIndex(of: $1.method)!, $1.target) }
        return fixes
    }

    /// What `script(for:confirm:rescan:)` does, step by step, in plain English (Markdown).
    static func steps(for findings: [Finding], rescan: Bool) -> [String] {
        let fixes = self.fixes(for: findings)
        func name(_ fix: Fix) -> String {
            findings.first { $0.fix?.method == fix.method && $0.fix?.target == fix.target }?.item.updateName
                ?? fix.target
        }
        var steps: [String] = []
        if fixes.contains(where: { [.brewFormula, .brewCask, .brewCaskReplace].contains($0.method) }) {
            steps.append("Refresh Homebrew's list of available versions (`brew update`).")
        }
        for fix in fixes {
            let to = FixResolver.plain(fix.toVersion)
            switch fix.method {
            case .brewFormula:
                steps.append("Upgrade **\(fix.target)** to \(to) with Homebrew.")
            case .brewCask:
                steps.append("Upgrade the **\(name(fix))** app to \(to) with Homebrew.")
            case .brewCaskReplace:
                steps.append(
                    "Replace **\(name(fix))**, which was installed outside Homebrew, with Homebrew's copy (\(to)). Homebrew keeps it updated from then on."
                )
            case .appStore:
                steps.append("Open **\(name(fix))** in the App Store so you can finish its update to \(to) there.")
            case .vendor:
                steps.append(
                    "Open **\(name(fix))** so you can update it to \(to) from its developer: choose **Check for Updates** in its app menu."
                )
            case .softwareUpdate:
                let notes = fix.notesLink.map { " [Read Apple's notes](\($0.url.absoluteString))" } ?? ""
                steps.append(
                    "Install **\(name(fix)) \(to)** with Apple Software Update. It asks for your administrator password, and the Mac may need to restart.\(notes)"
                )
            }
        }
        if rescan {
            steps.append("Rescan this Mac so D-Patch's list shows what is still open.")
        }
        steps.append("Carry on if a step fails, and list any failures at the end.")
        return steps
    }

    /// The shell command that applies one fix, as run by the script and shown in the app.
    static func command(for fix: Fix, brew: String = "brew") -> String {
        let t = shellQuote(fix.target)
        switch fix.method {
        case .brewFormula: return "\(brew) upgrade --formula \(t)"
        case .brewCask: return "\(brew) upgrade --cask --greedy \(t)"
        case .brewCaskReplace: return "\(brew) install --cask --force \(t)"
        case .appStore: return "open \(shellQuote(appStoreURL(fix.target)))"
        case .softwareUpdate: return "sudo /usr/sbin/softwareupdate --install \(t)"
        case .vendor: return "open \(t)"
        }
    }

    /// The App Store page of an app, by its App Store ID.
    static func appStoreURL(_ id: String) -> String { "macappstore://apps.apple.com/app/id\(id)" }

    static func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    static func escapeDQ(_ s: String) -> String {
        s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "$", with: "\\$").replacingOccurrences(of: "`", with: "\\`")
    }
}
