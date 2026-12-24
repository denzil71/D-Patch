import Foundation

/// Frameworks apps bundle inside themselves, with CVEs of their own: Electron (and the Chromium in
/// it), the Chromium Embedded Framework, and Sparkle (docs/plans/bundled-components.md). Found from
/// the frameworks' own Info.plist files; nothing is sent anywhere.
enum BundledComponents {
    static let electronPlist = "Contents/Frameworks/Electron Framework.framework/Resources/Info.plist"
    static let cefPlist = "Contents/Frameworks/Chromium Embedded Framework.framework/Resources/Info.plist"
    static let sparklePlist = "Contents/Frameworks/Sparkle.framework/Resources/Info.plist"

    /// The components inside an app. Chromium inside Electron needs Electron's release list, so it's
    /// added later by `chromium(in:releases:)`.
    static func find(in app: InventoryItem) -> [InventoryItem] {
        guard let path = app.path else { return [] }
        func plist(_ relative: String) -> [String: Any]? {
            NSDictionary(contentsOfFile: "\(path)/\(relative)") as? [String: Any]
        }
        var found: [InventoryItem] = []
        if let p = plist(electronPlist), let v = p["CFBundleVersion"] as? String, let version = leadingVersion(v) {
            found.append(item(.electron, version: version, in: app))
        }
        if let p = plist(cefPlist), let chromium = cefChromium(p) {
            var c = item(.chromium, version: chromium, in: app)
            let cef = (p["CFBundleShortVersionString"] as? String).flatMap { $0.split(separator: "+").first }
            c.component?.via = "CEF" + (cef.map { " \($0)" } ?? "")
            found.append(c)
        }
        if let p = plist(sparklePlist),
            let v = (p["CFBundleShortVersionString"] ?? p["CFBundleVersion"]) as? String,
            let version = leadingVersion(v)
        {
            found.append(item(.sparkle, version: version, in: app))
        }
        return found
    }

    /// An inventory item for a component of `app`.
    static func item(_ kind: BundledComponent.Kind, version: String, in app: InventoryItem) -> InventoryItem {
        let (name, aliases, vendor): (String, [String], String) =
            switch kind {
            case .electron: ("Electron", ["electron", "electronjselectron"], "electronjs")
            case .chromium: ("Chromium", ["chrome", "chromium", "googlechrome"], "google")
            case .sparkle: ("Sparkle", ["sparkle", "sparkleprojectsparkle"], "sparkleproject")
            }
        return InventoryItem(
            kind: .component, name: "\(name) in \(app.name)", version: version, aliases: aliases,
            vendorHint: vendor, bundleID: "\(app.bundleID ?? app.name)#\(kind.rawValue)", path: app.path,
            component: BundledComponent(
                kind: kind, hostKey: app.key, hostName: app.name, hostVersion: app.version))
    }

    /// "2.6.1" from "2.6.1-3-gec74e416", "1.16.0 git-24253-g6de05adcba" or "45.8.2".
    static func leadingVersion(_ s: String) -> String? {
        guard let r = s.range(of: #"^\d+(\.\d+)+"#, options: .regularExpression) else { return nil }
        return String(s[r])
    }

    /// The Chromium version a CEF build bundles: "…+chromium-128.0.6613.138" in any of its version
    /// strings, or a version shaped like Chromium's (major.0.build.patch, the build 4 digits or more).
    static func cefChromium(_ plist: [String: Any]) -> String? {
        let strings = ["CFBundleShortVersionString", "CFBundleVersion", "CFBundleGetInfoString"]
            .compactMap { plist[$0] as? String }
        for s in strings {
            if let r = s.range(of: #"chromium-\d+\.\d+\.\d+\.\d+"#, options: .regularExpression) {
                return String(s[r].dropFirst("chromium-".count))
            }
        }
        return strings.first { $0.range(of: #"^\d{2,3}\.\d+\.\d{4,}\.\d+$"#, options: .regularExpression) != nil }
    }

    /// The Chromium inside each Electron component, from Electron's release list. An Electron
    /// version the list doesn't have (a custom build) gets none: its Chromium can't be known.
    static func chromium(in items: [InventoryItem], releases: ElectronReleases) -> [InventoryItem] {
        items.compactMap { e in
            guard let c = e.component, c.kind == .electron, let release = releases.release(e.version),
                let line = releases.line(for: e.version)
            else { return nil }
            var item = e
            item.name = "Chromium in \(c.hostName)"
            item.version = release.chrome
            item.aliases = ["chrome", "chromium", "googlechrome"]
            item.vendorHint = "google"
            item.bundleID = item.bundleID?.replacingOccurrences(of: "#electron", with: "#chromium")
            item.component?.kind = .chromium
            item.component?.via = "Electron \(e.version)"
            item.component?.electronLine = line
            return item
        }
    }

    /// Chrome's CVEs for other platforms ("Google Chrome on Android prior to…") aren't in a Mac app.
    static let otherPlatforms = ["on Android", "on Windows", "on iOS", "on Linux", "on ChromeOS", "on Chrome OS"]

    /// Parts of Chrome that Electron doesn't include: the browser's own interface and services.
    static let browserOnly = [
        "Omnibox", "SidePanel", "Side Panel", "Chromoting", "Autofill", "Passwords", "Password Manager",
        "Bookmarks", "Tab Strip", "TabStrip", "Tab Groups", "Tab Search", "Split View", "Reading List",
        "New Tab Page", "Customize Chrome", "Glic", "Lens", "Safe Browsing", "Updater", "Sync",
    ]

    /// Whether a CVE the matcher found applies to this component. Electron copies Chrome's security
    /// fixes into its Chromium without changing the Chromium version or naming the CVEs, so for
    /// Chromium inside Electron the version can't decide: a Chrome CVE counts only if it was published
    /// after the installed Electron release came out. Chrome CVEs for other platforms, or in parts of
    /// Chrome that Electron doesn't include, never count.
    static func applies(_ cve: CVERecord, to item: InventoryItem) -> Bool {
        guard let c = item.component, c.kind == .chromium else { return true }
        if otherPlatforms.contains(where: { cve.summary.contains("Google Chrome \($0)") }) { return false }
        if browserOnly.contains(where: { cve.summary.contains(" in \($0) in Google Chrome") }) { return false }
        guard let line = c.electronLine else { return true }
        return cve.published > line.released
    }
}

/// Electron's public release list (releases.electronjs.org), downloaded at most once a day: each
/// release's version, date and the Chromium version in it.
struct ElectronReleases {
    struct Release: Decodable {
        var version: String
        var date: String
        var chrome: String
    }

    static let url = URL(string: "https://releases.electronjs.org/releases.json")!
    static var cacheURL: URL { Storage.base.appendingPathComponent("electron-releases.json") }

    /// Stable releases only (no betas, alphas or nightlies).
    let releases: [Release]

    init(releases: [Release]) {
        self.releases = releases.filter { !$0.version.contains("-") && Version($0.version) != nil }
    }

    init(data: Data) throws {
        self.init(releases: try JSONDecoder().decode([LossyRelease].self, from: data).compactMap(\.release))
    }

    func release(_ version: String) -> Release? { releases.first { $0.version == version } }

    private static func major(_ v: String) -> Int? { v.split(separator: ".").first.flatMap { Int($0) } }

    /// The newest three major lines, newest first: the ones Electron still fixes.
    var supportedMajors: [Int] { Array(Set(releases.compactMap { Self.major($0.version) }).sorted(by: >).prefix(3)) }

    /// Whether Electron still fixes this version's major line; nil if the version can't be read.
    func isSupported(_ version: String) -> Bool? { Self.major(version).map(supportedMajors.contains) }

    /// Where `version` stands: its line's status and newest release.
    func line(for version: String) -> ElectronLine? {
        guard let m = Self.major(version) else { return nil }
        let sameLine = releases.filter { Self.major($0.version) == m }
        guard let newest = sameLine.max(by: { Version.isLess($0.version, $1.version) }),
            let date = Self.day(newest.date), let released = release(version).flatMap({ Self.day($0.date) })
        else { return nil }
        return ElectronLine(
            status: supportedMajors.contains(m) ? .supported : .unsupported, version: version, released: released,
            newest: newest.version, newestDate: date)
    }

    static func day(_ s: String) -> Date? {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyy-MM-dd"
        return f.date(from: String(s.prefix(10)))
    }

    /// The list, downloaded again when the copy kept is over a day old. Nil, with a warning, when
    /// there's no copy and it can't be downloaded.
    static func load(online: Bool = true) async -> (ElectronReleases?, String?) {
        let age =
            (try? cacheURL.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate)
            .map { Date().timeIntervalSince($0) } ?? .infinity
        var warning: String?
        if online, age > 86_400 {
            do {
                let (data, resp) = try await URLSession.shared.data(from: url)
                guard (resp as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
                _ = try ElectronReleases(data: data)
                try data.write(to: cacheURL, options: .atomic)
            } catch {
                warning =
                    "Could not download Electron's release list (\(error.localizedDescription)), so Chromium inside Electron apps was checked from the copy kept, if any."
            }
        }
        guard let data = try? Data(contentsOf: cacheURL), let list = try? ElectronReleases(data: data) else {
            return (
                nil,
                warning ?? "Electron's release list isn't available, so Chromium inside Electron apps wasn't checked."
            )
        }
        return (list, warning)
    }
}

/// A release entry, or nil for one without the fields needed.
private struct LossyRelease: Decodable {
    var release: ElectronReleases.Release?
    init(from decoder: Decoder) throws { release = try? ElectronReleases.Release(from: decoder) }
}
