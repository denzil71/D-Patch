import Foundation

/// The audit's commands answered with made-up output, for demo data (`--fixtures`): every check
/// runs, with a mix of results, and nothing is read from this Mac.
struct DemoAuditRunner: CommandRunning {
    let answers: [String: CommandOutput]

    init(now: Date = Date()) {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let swu = "/Library/Preferences/com.apple.SoftwareUpdate"
        let lw = "/Library/Preferences/com.apple.loginwindow"
        let xp = "/Library/Apple/System/Library/CoreServices/XProtect.bundle"
        let day = { (offset: Double) -> String in
            let f = DateFormatter()
            f.locale = Locale(identifier: "en_US_POSIX")
            f.dateFormat = "yyyy-MM-dd"
            return f.string(from: now.addingTimeInterval(offset * 86_400))
        }
        func ok(_ text: String) -> CommandOutput { CommandOutput(status: 0, text: text) }
        let no = CommandOutput(status: 1, text: "")
        let brew = """
            {"formulae": [
              {"name": "python@3.9", "installed": [{"version": "3.9.21"}], "deprecated": false, "disabled": false},
              {"name": "node", "installed": [{"version": "22.11.0"}], "deprecated": false, "disabled": false},
              {"name": "openssl@3", "installed": [{"version": "3.0.15"}], "deprecated": false, "disabled": false},
              {"name": "icu4c@76", "installed": [{"version": "76.1"}], "deprecated": true, "deprecation_reason": "versioned_formula", "disabled": false},
              {"name": "youtube-dl", "installed": [{"version": "2021.12.17"}], "deprecated": true, "disabled": true, "disable_reason": "unmaintained", "deprecation_replacement_formula": "yt-dlp"}
            ], "casks": []}
            """
        let apps = ["Slack", "OldGame", "HomeMade", "Keynote"].map { "/Applications/\($0).app" }
        var a: [String: CommandOutput] = [
            // Security settings
            "/usr/bin/fdesetup status": ok("FileVault is On."),
            "\(fw) --getglobalstate": ok("Firewall is enabled. (State = 1)"),
            "\(fw) --getstealthmode": ok("Firewall stealth mode is off"),
            "/usr/sbin/spctl --status": ok("assessments disabled"),
            "/usr/bin/csrutil status": ok("System Integrity Protection status: enabled."),
            "/usr/bin/defaults read \(swu) CriticalUpdateInstall": ok("1"),
            "/usr/bin/defaults read \(swu) ConfigDataInstall": ok("1"),
            "/usr/bin/stat -f %m \(xp)": ok(String(Int(now.timeIntervalSince1970) - 60 * 86_400)),
            "/usr/bin/defaults read \(xp)/Contents/Info CFBundleShortVersionString": ok("5300"),
            "/usr/sbin/sysadminctl -screenLock status": ok("sysadminctl[1:1] screenLock delay is 300 seconds"),
            "/usr/bin/defaults read \(lw) GuestEnabled": ok("1"),
            "/usr/bin/nc -z -G 1 127.0.0.1 22": no,
            "/usr/bin/nc -z -G 1 127.0.0.1 5900": ok(""),
            "/usr/bin/nc -z -G 1 127.0.0.1 445": no,
            "/usr/bin/dscl . -read /Groups/admin GroupMembership": ok("GroupMembership: root alex sam"),
            "/usr/sbin/lsof +c 0 -nP -iTCP -sTCP:LISTEN -F cn": ok(
                "p1\ncControlCenter\nn*:5000\nn*:7000\np2\ncPlex Media Server\nn*:32400"),
            // Software health
            "/opt/homebrew/bin/brew info --json=v2 --installed": ok(brew),
            "/opt/homebrew/bin/brew uses --installed python@3.9": ok(""),
            "/opt/homebrew/bin/brew uses --installed icu4c@76": ok("node"),
            "/opt/homebrew/bin/brew uses --installed youtube-dl": ok(""),
            "/usr/bin/sw_vers -productVersion": ok("27.2.1"),
            "/usr/bin/curl -sf --max-time 15 https://endoflife.date/api/python.json": ok(
                #"[{"cycle":"3.9","eol":"2025-10-31"}]"#),
            "/usr/bin/curl -sf --max-time 15 https://endoflife.date/api/nodejs.json": ok(
                #"[{"cycle":"22","eol":"\#(day(40))"}]"#),
            "/usr/bin/curl -sf --max-time 15 https://endoflife.date/api/openssl.json": ok(
                #"[{"cycle":"3.0","eol":"\#(day(-90))"}]"#),
            "/usr/bin/curl -sf --max-time 15 https://endoflife.date/api/macos.json": ok(
                #"[{"cycle":"27","eol":false}]"#),
            "/usr/bin/find /Applications \(home)/Applications -maxdepth 1 -name *.app": ok(
                apps.joined(separator: "\n")),
            "/bin/test -e /Applications/Keynote.app/Contents/_MASReceipt/receipt": ok(""),
            "/usr/sbin/spctl -a -t exec -vv /Applications/Slack.app": ok("accepted\nsource=Notarized Developer ID"),
            "/usr/sbin/spctl -a -t exec -vv /Applications/OldGame.app": ok("accepted\nsource=Developer ID"),
            "/usr/sbin/spctl -a -t exec -vv /Applications/HomeMade.app": ok("accepted\noverride=security disabled"),
            "/usr/bin/codesign -dv --verbose=2 /Applications/OldGame.app": ok(
                "Authority=Developer ID Application: Old Games Ltd (AB12CD34EF)"),
            "/usr/bin/codesign -dv --verbose=2 /Applications/HomeMade.app": ok("Signature=adhoc"),
            "/usr/bin/find \(home)/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons -maxdepth 1 -name *.plist":
                ok(
                    "\(home)/Library/LaunchAgents/com.example.updater.plist\n/Library/LaunchDaemons/com.vpn.helper.plist"
                ),
            "/usr/bin/plutil -extract Program raw -o - \(home)/Library/LaunchAgents/com.example.updater.plist": ok(
                "/Applications/Removed.app/Contents/MacOS/updater"),
            "/bin/test -e /Applications/Removed.app/Contents/MacOS/updater": no,
            "/usr/bin/plutil -extract Program raw -o - /Library/LaunchDaemons/com.vpn.helper.plist": no,
            "/usr/bin/plutil -extract ProgramArguments.0 raw -o - /Library/LaunchDaemons/com.vpn.helper.plist": ok(
                "/Library/PrivilegedHelperTools/com.vpn.helper"),
            "/bin/test -e /Library/PrivilegedHelperTools/com.vpn.helper": ok(""),
            "/usr/bin/codesign -v /Library/PrivilegedHelperTools/com.vpn.helper": no,
            // Post-quantum
            "/usr/bin/ssh -G example.com": ok(
                "user alex\nkexalgorithms curve25519-sha256,mlkem768x25519-sha256\nport 22"),
            "/usr/bin/ssh -V": ok("OpenSSH_10.5p1, LibreSSL 3.3.6"),
            "/usr/bin/find \(home)/.ssh -maxdepth 1 -name *.pub": ok(
                "\(home)/.ssh/id_ed25519.pub\n\(home)/.ssh/id_rsa.pub"),
            "/usr/bin/ssh-keygen -lf \(home)/.ssh/id_rsa.pub": ok("2048 SHA256:demo alex@demo (RSA)"),
            "/usr/bin/ssh-keygen -lf \(home)/.ssh/id_ed25519.pub": ok("256 SHA256:demo alex@demo (ED25519)"),
            "/opt/homebrew/opt/openssl@3/bin/openssl version": ok("OpenSSL 3.0.15 3 Sep 2024"),
            "/opt/homebrew/opt/openssl@3/bin/openssl list -kem-algorithms": ok(
                "{ 1.2.840.113549.1.1.1, RSA } @ default"),
        ]
        for name in ["Slack", "OldGame", "HomeMade"] {
            a["/bin/test -e /Applications/\(name).app/Contents/_MASReceipt/receipt"] = no
        }
        for (name, archs) in [
            ("Slack", "x86_64 arm64"), ("OldGame", "x86_64"), ("HomeMade", "arm64"), ("Keynote", "arm64"),
        ] {
            a["/usr/bin/defaults read /Applications/\(name).app/Contents/Info CFBundleExecutable"] = ok(name)
            a["/usr/bin/lipo -archs /Applications/\(name).app/Contents/MacOS/\(name)"] = ok(archs)
        }
        a.merge(Self.electronAnswers(day: day), uniquingKeysWith: { $1 })
        answers = a
    }

    /// Slack on an Electron line that no longer gets fixes, and Electron's release list.
    private static func electronAnswers(day: (Double) -> String) -> [String: CommandOutput] {
        let electron = BundledComponents.electronPlist.replacingOccurrences(of: ".plist", with: "")
        return [
            "/usr/bin/defaults read /Applications/Slack.app/\(electron) CFBundleVersion": CommandOutput(
                status: 0, text: "39.8.1"),
            "/usr/bin/curl -sf --max-time 30 \(ElectronReleases.url.absoluteString)": CommandOutput(
                status: 0,
                text: """
                    [{"version": "45.8.2", "date": "\(day(-6))", "chrome": "156.0.8078.159"},
                     {"version": "44.13.3", "date": "\(day(-6))", "chrome": "152.0.7977.169"},
                     {"version": "43.10.1", "date": "\(day(-6))", "chrome": "150.0.7871.250"},
                     {"version": "39.8.4", "date": "\(day(-120))", "chrome": "140.0.7339.249"}]
                    """),
        ]
    }

    func run(_ path: String, _ args: [String]) async -> CommandOutput? {
        answers[([path] + args).joined(separator: " ")]
    }
}
