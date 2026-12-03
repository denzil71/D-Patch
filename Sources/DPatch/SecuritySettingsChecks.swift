import Foundation

/// Security settings, read without an administrator password. References are rules from Apple and
/// NIST's macOS Security Compliance Project (github.com/usnistgov/macos_security).
enum SecuritySettingsChecks {
    static let all: [AuditCheck] = [
        fileVault, firewall, stealthMode, gatekeeper, sip, securityUpdates, xprotect, screenLock,
        autoLogin, guestAccount, remoteLogin, screenSharing, fileSharing, admins, listening,
    ]

    private static func mscp(_ rule: String) -> String { "macOS Security Compliance Project: \(rule)" }
    private static let firewallTool = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    private static let adminNote = "Asks for your administrator password."

    /// A result for a check whose command couldn't run or gave an answer D-Patch doesn't recognise.
    private static func unreadable(
        _ id: String, _ title: String, _ command: String, _ output: CommandOutput?, pane: SettingsPane?
    ) -> AuditResult {
        AuditResult(
            id: id, group: .settings, status: .couldntCheck, title: title,
            finding: "D-Patch couldn't read this setting.",
            why: "The command that reads it didn't give an answer D-Patch recognises, so check it yourself.",
            steps: pane.map { ["Open System Settings › \($0.name) and check the setting there."] } ?? [],
            pane: pane, checkedWith: command, returned: output?.text.isEmpty == false ? output!.text : "no answer")
    }

}

// MARK: Encryption and protection

extension SecuritySettingsChecks {

    static let fileVault = AuditCheck(id: "filevault", title: "FileVault") { runner in
        let cmd = "fdesetup status"
        let out = await runner.run("/usr/bin/fdesetup", ["status"])
        guard let text = out?.text else { return unreadable("filevault", "FileVault", cmd, out, pane: .fileVault) }
        if text.contains("FileVault is On") {
            return AuditResult(
                id: "filevault", group: .settings, status: .passed, title: "FileVault is on",
                finding: "The startup disk is encrypted.", checkedWith: cmd, returned: text,
                reference: mscp("system_settings_filevault_enforce"))
        }
        if text.contains("FileVault is Off") {
            return AuditResult(
                id: "filevault", group: .settings, status: .recommended, title: "Turn on FileVault",
                finding: "The startup disk isn't encrypted.",
                why:
                    "Without FileVault, anyone who has this Mac in their hands, if it's lost or stolen, can read everything on it by starting it from another disk. FileVault encrypts the disk so only someone who can sign in can read it.",
                steps: [
                    "Open System Settings › Privacy & Security › FileVault.", "Click Turn On…",
                    "Choose how to keep the recovery key: your iCloud account, or a key you write down and keep somewhere safe.",
                    "Leave the Mac plugged in while it encrypts. You can keep using it.",
                ],
                pane: .fileVault, command: "sudo fdesetup enable",
                commandNote: adminNote + " It shows a recovery key: keep it somewhere safe.", checkedWith: cmd,
                returned: text, reference: mscp("system_settings_filevault_enforce"))
        }
        return unreadable("filevault", "FileVault", cmd, out, pane: .fileVault)
    }

    static let firewall = AuditCheck(id: "firewall", title: "Firewall") { runner in
        let cmd = "socketfilterfw --getglobalstate"
        let out = await runner.run(firewallTool, ["--getglobalstate"])
        guard let text = out?.text else { return unreadable("firewall", "Firewall", cmd, out, pane: .firewall) }
        if text.contains("enabled") {
            return AuditResult(
                id: "firewall", group: .settings, status: .passed, title: "The firewall is on",
                finding: "Incoming connections are checked.", checkedWith: cmd, returned: text,
                reference: mscp("system_settings_firewall_enable"))
        }
        if text.contains("disabled") {
            return AuditResult(
                id: "firewall", group: .settings, status: .recommended, title: "Turn on the firewall",
                finding: "Any app can accept connections from the network.",
                why:
                    "The firewall stops apps accepting connections from other computers unless you allow them. It matters most on shared networks, such as café or hotel Wi-Fi.",
                steps: [
                    "Open System Settings › Network › Firewall.", "Turn on Firewall.",
                    "If an app you use needs incoming connections, macOS asks the first time; click Allow.",
                ],
                pane: .firewall, command: "sudo \(firewallTool) --setglobalstate on", commandNote: adminNote,
                checkedWith: cmd, returned: text, reference: mscp("system_settings_firewall_enable"))
        }
        return unreadable("firewall", "Firewall", cmd, out, pane: .firewall)
    }

    static let stealthMode = AuditCheck(id: "stealth", title: "Firewall stealth mode") { runner in
        let cmd = "socketfilterfw --getstealthmode"
        let out = await runner.run(firewallTool, ["--getstealthmode"])
        guard let text = out?.text else {
            return unreadable("stealth", "Firewall stealth mode", cmd, out, pane: .firewall)
        }
        if text.contains("mode is on") {
            return AuditResult(
                id: "stealth", group: .settings, status: .passed, title: "Firewall stealth mode is on",
                finding: "This Mac ignores probes from the network.", checkedWith: cmd, returned: text,
                reference: mscp("system_settings_firewall_stealth_mode_enable"))
        }
        if text.contains("mode is off") {
            return AuditResult(
                id: "stealth", group: .settings, status: .recommended, title: "Turn on stealth mode in the firewall",
                finding: "This Mac answers pings and probes from the network.",
                why:
                    "In stealth mode the Mac ignores pings and connection probes, so it's harder to find on shared networks such as café or hotel Wi-Fi. Apps you've allowed keep working.",
                steps: [
                    "Open System Settings › Network › Firewall.", "Click Options…",
                    "Turn on “Enable stealth mode”, then click OK.",
                ],
                pane: .firewall, command: "sudo \(firewallTool) --setstealthmode on", commandNote: adminNote,
                checkedWith: cmd, returned: text, reference: mscp("system_settings_firewall_stealth_mode_enable"))
        }
        return unreadable("stealth", "Firewall stealth mode", cmd, out, pane: .firewall)
    }

    static let gatekeeper = AuditCheck(id: "gatekeeper", title: "Gatekeeper") { runner in
        let cmd = "spctl --status"
        let out = await runner.run("/usr/sbin/spctl", ["--status"])
        guard let text = out?.text else {
            return unreadable("gatekeeper", "Gatekeeper", cmd, out, pane: .privacySecurity)
        }
        if text.contains("assessments enabled") {
            return AuditResult(
                id: "gatekeeper", group: .settings, status: .passed, title: "Gatekeeper is on",
                finding: "Apps are checked before they first open.", checkedWith: cmd, returned: text,
                reference: mscp("os_gatekeeper_enable"))
        }
        if text.contains("assessments disabled") {
            return AuditResult(
                id: "gatekeeper", group: .settings, status: .recommended, title: "Turn Gatekeeper back on",
                finding: "Apps from anywhere open without a check.",
                why:
                    "Gatekeeper checks that an app comes from an identified developer and has been notarized by Apple before it opens for the first time. With it off, malware disguised as a download opens without any warning.",
                steps: [
                    "Open System Settings › Privacy & Security.", "Scroll to Security.",
                    "Set “Allow applications from” to App Store & Known Developers.",
                    "If an app you rely on then won't open, Control-click it in Finder and choose Open once to allow just that app.",
                ],
                pane: .privacySecurity, command: "sudo spctl --master-enable", commandNote: adminNote,
                checkedWith: cmd, returned: text, reference: mscp("os_gatekeeper_enable"))
        }
        return unreadable("gatekeeper", "Gatekeeper", cmd, out, pane: .privacySecurity)
    }

    static let sip = AuditCheck(id: "sip", title: "System Integrity Protection") { runner in
        let cmd = "csrutil status"
        let out = await runner.run("/usr/bin/csrutil", ["status"])
        guard let text = out?.text else { return unreadable("sip", "System Integrity Protection", cmd, out, pane: nil) }
        if text.contains("status: enabled") {
            return AuditResult(
                id: "sip", group: .settings, status: .passed, title: "System Integrity Protection is on",
                finding: "Core macOS files are protected.", checkedWith: cmd, returned: text,
                reference: mscp("os_sip_enable"))
        }
        if text.contains("disabled") {
            return AuditResult(
                id: "sip", group: .settings, status: .recommended, title: "Turn System Integrity Protection back on",
                finding: "Core macOS files can be changed, even by malware running as an administrator.",
                why:
                    "System Integrity Protection stops anything, even software with administrator rights, from changing macOS itself. It's usually turned off only for development work, and should be turned back on afterwards.",
                steps: [
                    "Shut down the Mac.",
                    "Press and hold the power button until “Loading startup options” appears, then choose Options › Continue.",
                    "Choose Utilities › Terminal, type csrutil enable and press Return.",
                    "Choose Apple menu › Restart.",
                ],
                command: "csrutil enable", commandNote: "Only works in macOS Recovery, as the steps describe.",
                checkedWith: cmd, returned: text, reference: mscp("os_sip_enable"))
        }
        return unreadable("sip", "System Integrity Protection", cmd, out, pane: nil)
    }

}

// MARK: Updates

extension SecuritySettingsChecks {

    static let securityUpdates = AuditCheck(id: "updates", title: "Automatic security updates") { runner in
        let domain = "/Library/Preferences/com.apple.SoftwareUpdate"
        let keys = ["AutomaticCheckEnabled", "CriticalUpdateInstall", "ConfigDataInstall"]
        var values: [String: String] = [:]
        for key in keys {
            // A missing key means the macOS default, which is on.
            if let out = await runner.run("/usr/bin/defaults", ["read", domain, key]), out.status == 0 {
                values[key] = out.text
            }
        }
        let off = keys.filter { values[$0] == "0" }
        let returned = keys.map { "\($0) = \(values[$0] ?? "default (on)")" }.joined(separator: ", ")
        let cmd = "defaults read \(domain)"
        if off.isEmpty {
            return AuditResult(
                id: "updates", group: .settings, status: .passed, title: "Security updates install automatically",
                finding: "Including XProtect and security responses.", checkedWith: cmd, returned: returned,
                reference: mscp("system_settings_critical_update_install_enforce"))
        }
        return AuditResult(
            id: "updates", group: .settings, status: .recommended, title: "Turn on automatic security updates",
            finding: "Some security updates wait for you to install them.",
            why:
                "Apple sends urgent fixes and malware definitions (XProtect) as small background updates. With these off, they wait for you, sometimes for weeks.",
            steps: [
                "Open System Settings › General › Software Update.", "Click the info button next to Automatic Updates.",
                "Turn on “Check for updates”, “Install Security Responses and system files”.",
            ],
            pane: .softwareUpdate, checkedWith: cmd, returned: returned,
            reference: mscp("system_settings_critical_update_install_enforce"))
    }

    static let xprotect = AuditCheck(id: "xprotect", title: "XProtect") { runner in
        let bundle = "/Library/Apple/System/Library/CoreServices/XProtect.bundle"
        let cmd = "stat -f %m \(bundle)"
        let out = await runner.run("/usr/bin/stat", ["-f", "%m", bundle])
        let version = await runner.run(
            "/usr/bin/defaults", ["read", "\(bundle)/Contents/Info", "CFBundleShortVersionString"])
        guard let stamp = out.flatMap({ TimeInterval($0.text) }) else {
            return unreadable("xprotect", "XProtect", cmd, out, pane: .softwareUpdate)
        }
        let days = Int(Date().timeIntervalSince(Date(timeIntervalSince1970: stamp)) / 86_400)
        let returned = "version \(version?.text ?? "unknown"), updated \(days) day\(days == 1 ? "" : "s") ago"
        if days <= 45 {
            return AuditResult(
                id: "xprotect", group: .settings, status: .passed, title: "XProtect is up to date",
                finding: days == 0 ? "Updated today." : "Updated \(days) day\(days == 1 ? "" : "s") ago.",
                checkedWith: cmd, returned: returned)
        }
        return AuditResult(
            id: "xprotect", group: .settings, status: .consider, title: "XProtect hasn't updated for a while",
            finding: "Its malware definitions were last updated \(days) days ago.",
            why:
                "XProtect is the malware scanner built into macOS. Apple usually updates it every few weeks. A long gap usually means automatic security updates are off, or the Mac hasn't been online for a while.",
            steps: [
                "Open System Settings › General › Software Update and let it check for updates.",
                "Make sure “Install Security Responses and system files” is on under Automatic Updates.",
            ],
            pane: .softwareUpdate, command: "softwareupdate --background-critical",
            commandNote: "Asks macOS to fetch security data files now.", checkedWith: cmd, returned: returned)
    }

}

// MARK: Signing in

extension SecuritySettingsChecks {

    static let screenLock = AuditCheck(id: "screenlock", title: "Screen lock") { runner in
        let cmd = "sysadminctl -screenLock status"
        let out = await runner.run("/usr/sbin/sysadminctl", ["-screenLock", "status"])
        guard let text = out?.text,
            let line = text.components(separatedBy: "\n").last(where: { $0.contains("screenLock") })
        else { return unreadable("screenlock", "Screen lock", cmd, out, pane: .lockScreen) }
        let shown = line.components(separatedBy: "] ").last ?? line
        let ref = mscp("system_settings_screensaver_ask_for_password_delay_enforce")
        if line.contains("is off") {
            return AuditResult(
                id: "screenlock", group: .settings, status: .recommended,
                title: "Require a password after the screen locks",
                finding: "Anyone can wake this Mac without a password.",
                why:
                    "Without it, anyone who walks up to the Mac while you're away can use it as you, with your email, files and saved passwords.",
                steps: [
                    "Open System Settings › Lock Screen.",
                    "Set “Require password after screen saver begins or display is turned off” to Immediately.",
                ],
                pane: .lockScreen, checkedWith: cmd, returned: shown, reference: ref)
        }
        let seconds =
            line.contains("immediate")
            ? 0 : Int(line.components(separatedBy: " ").compactMap { Int($0) }.first ?? -1)
        if seconds < 0 { return unreadable("screenlock", "Screen lock", cmd, out, pane: .lockScreen) }
        if seconds <= 60 {
            return AuditResult(
                id: "screenlock", group: .settings, status: .passed, title: "The screen locks promptly",
                finding: seconds == 0
                    ? "A password is needed straight away." : "A password is needed after \(seconds) seconds.",
                checkedWith: cmd, returned: shown, reference: ref)
        }
        let minutes = seconds / 60
        return AuditResult(
            id: "screenlock", group: .settings, status: .consider, title: "Ask for your password sooner after locking",
            finding: "The password is asked \(minutes) minute\(minutes == 1 ? "" : "s") after the screen saver starts.",
            why:
                "For those \(minutes) minute\(minutes == 1 ? "" : "s") anyone at the Mac can carry on where you left off. Immediately, or after 1 minute, closes that gap.",
            steps: [
                "Open System Settings › Lock Screen.",
                "Set “Require password after screen saver begins or display is turned off” to Immediately or After 1 minute.",
            ],
            pane: .lockScreen, checkedWith: cmd, returned: shown, reference: ref)
    }

    private static let loginwindow = "/Library/Preferences/com.apple.loginwindow"

    static let autoLogin = AuditCheck(id: "autologin", title: "Automatic login") { runner in
        let cmd = "defaults read \(loginwindow) autoLoginUser"
        let out = await runner.run("/usr/bin/defaults", ["read", loginwindow, "autoLoginUser"])
        let ref = mscp("system_settings_automatic_login_disable")
        if let out, out.status == 0, !out.text.isEmpty {
            return AuditResult(
                id: "autologin", group: .settings, status: .recommended, title: "Turn off automatic login",
                finding: "The Mac signs in as \(out.text) without a password when it starts.",
                why:
                    "Anyone who restarts the Mac gets straight into that account. With FileVault on, macOS turns automatic login off; if it's on here, FileVault is probably off too.",
                steps: [
                    "Open System Settings › Users & Groups.", "Set “Automatically log in as” to Off.",
                ],
                pane: .usersGroups, checkedWith: cmd, returned: out.text, reference: ref)
        }
        return AuditResult(
            id: "autologin", group: .settings, status: .passed, title: "Automatic login is off",
            finding: "A password is needed after a restart.", checkedWith: cmd, returned: "not set", reference: ref)
    }

    static let guestAccount = AuditCheck(id: "guest", title: "Guest account") { runner in
        let cmd = "defaults read \(loginwindow) GuestEnabled"
        let out = await runner.run("/usr/bin/defaults", ["read", loginwindow, "GuestEnabled"])
        let ref = mscp("system_settings_guest_account_disable")
        if let out, out.status == 0, out.text == "1" {
            return AuditResult(
                id: "guest", group: .settings, status: .consider, title: "Turn off the guest account",
                finding: "Anyone can sign in to this Mac as a guest.",
                why:
                    "A guest can use the Mac and its network connection without a password. Their files are deleted when they sign out, but it's still a way onto the Mac that most people don't need.",
                steps: [
                    "Open System Settings › Users & Groups.", "Click the info button next to Guest User.",
                    "Turn off “Allow guests to log in to this computer”.",
                ],
                pane: .usersGroups, checkedWith: cmd, returned: out.text, reference: ref)
        }
        return AuditResult(
            id: "guest", group: .settings, status: .passed, title: "The guest account is off",
            finding: "Only accounts with a password can sign in.", checkedWith: cmd,
            returned: out?.status == 0 ? out!.text : "not set", reference: ref)
    }

    static let admins = AuditCheck(id: "admins", title: "Administrator accounts") { runner in
        let cmd = "dscl . -read /Groups/admin GroupMembership"
        let out = await runner.run("/usr/bin/dscl", [".", "-read", "/Groups/admin", "GroupMembership"])
        guard let text = out?.text, text.hasPrefix("GroupMembership:") else {
            return unreadable("admins", "Administrator accounts", cmd, out, pane: .usersGroups)
        }
        let names = text.dropFirst("GroupMembership:".count).split(separator: " ").map(String.init).filter {
            $0 != "root"
        }
        if names.count <= 1 {
            return AuditResult(
                id: "admins", group: .settings, status: .passed, title: "One administrator account",
                finding: names.first.map { "\($0) is the only administrator." } ?? "No other administrators.",
                checkedWith: cmd, returned: text)
        }
        return AuditResult(
            id: "admins", group: .settings, status: .info, title: "\(names.count) administrator accounts",
            finding: names.joined(separator: ", ") + " can change any setting and install software.",
            why:
                "Each administrator can change security settings and install software for everyone. If one of these is an old or shared account, making it a standard account reduces the risk if its password is ever guessed or reused.",
            steps: [
                "Open System Settings › Users & Groups.",
                "For any account that doesn't need to manage the Mac, click its info button and turn off “Allow this user to administer this computer”.",
            ],
            pane: .usersGroups, checkedWith: cmd, returned: text,
            reference: mscp("system_settings_admin_group_membership_defined"))
    }

}

// MARK: Sharing and the network

extension SecuritySettingsChecks {

    /// Whether something on this Mac accepts connections on `port`: a local connection test, which
    /// needs no password (the settings themselves can't be read without one).
    private static func portOpen(_ runner: CommandRunning, _ port: Int) async -> Bool? {
        guard let out = await runner.run("/usr/bin/nc", ["-z", "-G", "1", "127.0.0.1", String(port)]) else {
            return nil
        }
        return out.status == 0
    }

    private static func sharingCheck(
        id: String, name: String, port: Int, service: String, why: String, rule: String
    ) -> AuditCheck {
        AuditCheck(id: id, title: name) { runner in
            let cmd = "nc -z 127.0.0.1 \(port)"
            guard let open = await portOpen(runner, port) else {
                return AuditResult(
                    id: id, group: .settings, status: .couldntCheck, title: name,
                    finding: "D-Patch couldn't tell whether it's on.",
                    why: why + " Reading the setting itself needs an administrator password, so check it yourself.",
                    steps: [
                        "Open System Settings › General › Sharing.", "Make sure \(name) is off unless you use it.",
                    ],
                    pane: .sharing, checkedWith: cmd, returned: "no answer", reference: mscp(rule))
            }
            if !open {
                return AuditResult(
                    id: id, group: .settings, status: .passed, title: "\(name) is off",
                    finding: "Nothing accepts \(service) connections on port \(port).", checkedWith: cmd,
                    returned: "port \(port) closed", reference: mscp(rule))
            }
            return AuditResult(
                id: id, group: .settings, status: .consider, title: "\(name) is on",
                finding: "This Mac accepts \(service) connections on port \(port).",
                why: why + " Leave it on only if you use it.",
                steps: ["Open System Settings › General › Sharing.", "Turn off \(name) if you don't use it."],
                pane: .sharing, checkedWith: cmd, returned: "port \(port) open", reference: mscp(rule))
        }
    }

    static let remoteLogin = sharingCheck(
        id: "remotelogin", name: "Remote Login", port: 22, service: "SSH",
        why: "Remote Login lets anyone with an account on this Mac sign in over the network.",
        rule: "system_settings_ssh_disable")

    static let screenSharing = sharingCheck(
        id: "screensharing", name: "Screen Sharing", port: 5900, service: "screen sharing",
        why: "Screen Sharing lets people on the network see and control this Mac's screen.",
        rule: "system_settings_screen_sharing_disable")

    static let fileSharing = sharingCheck(
        id: "filesharing", name: "File Sharing", port: 445, service: "file sharing (SMB)",
        why: "File Sharing lets people on the network open shared folders on this Mac.",
        rule: "system_settings_smbd_disable")

    static let listening = AuditCheck(id: "listening", title: "Network services") { runner in
        let cmd = "lsof +c 0 -nP -iTCP -sTCP:LISTEN -F cn"
        guard let out = await runner.run("/usr/sbin/lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"])
        else {
            return unreadable("listening", "Network services", cmd, nil, pane: nil)
        }
        let services = listeningServices(out.text)
        guard !services.isEmpty else {
            return AuditResult(
                id: "listening", group: .settings, status: .passed, title: "No apps accept network connections",
                finding: "Nothing running as you listens beyond this Mac.", checkedWith: cmd, returned: "none")
        }
        let list = services.map { "\($0.name) (\($0.ports.joined(separator: ", ")))" }.joined(separator: "; ")
        return AuditResult(
            id: "listening", group: .settings, status: .info,
            title: services.count == 1
                ? "1 app accepts network connections" : "\(services.count) apps accept network connections",
            finding: list,
            why:
                "Each of these is reachable from other devices on the same network, unless the firewall blocks it. That's normal for apps such as AirPlay Receiver or a media server; anything you don't recognise is worth a look. Only programs running as you are listed.",
            steps: [
                "For each app, decide whether it needs to be reachable from other devices.",
                "Turn off the feature in the app (or quit it) if not. AirPlay Receiver (ControlCenter) is in System Settings › General › AirDrop & Handoff.",
            ],
            checkedWith: cmd, returned: list)
    }

    /// Familiar macOS services, by process name.
    private static let knownServices = [
        "ControlCenter": "AirPlay Receiver (ControlCenter)", "rapportd": "Continuity (rapportd)",
        "sharingd": "AirDrop (sharingd)",
    ]

    /// Programs listening on an address other people can reach (not loopback or link-local), with
    /// their ports, from `lsof -F cn` output: a `c` line names the program, `n` lines its addresses.
    static func listeningServices(_ lsof: String) -> [(name: String, ports: [String])] {
        var ports: [String: [String]] = [:]
        var order: [String] = []
        var current = ""
        for line in lsof.split(separator: "\n").map(String.init) {
            if line.hasPrefix("c") {
                current = String(line.dropFirst())
            } else if line.hasPrefix("n"), !current.isEmpty {
                let address = String(line.dropFirst())
                let host = address.components(separatedBy: ":").dropLast().joined(separator: ":")
                if host.hasPrefix("127.") || host == "[::1]" || host.hasPrefix("[fe80:") || host == "localhost" {
                    continue
                }
                let port = address.components(separatedBy: ":").last ?? ""
                let name = knownServices[current] ?? current
                if ports[name] == nil { order.append(name) }
                if !(ports[name] ?? []).contains(port) { ports[name, default: []].append(port) }
            }
        }
        return order.map { ($0, ports[$0]!.sorted { (Int($0) ?? 0) < (Int($1) ?? 0) }) }
    }
}
