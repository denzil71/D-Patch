import Foundation

/// Finds an installable update that moves an item out of every affected range.
/// Sources are loaded lazily, once per scan, and only when an item needs them.
final class FixResolver {
    private struct SoftwareUpdate {
        var label: String
        var title: String
        var version: String
    }
    private struct CaskEntry {
        var token: String
        var version: String
    }

    private var softwareUpdates: [SoftwareUpdate]?
    private var caskByApp: [String: CaskEntry]?
    private var caskByToken: [String: String]?
    private var formulaLatest: [String: String?] = [:]
    private var reportedAPIFailure = false
    private var appStore: [String: (id: Int, version: String)?] = [:]
    private var noteTitles: [String: String]?
    /// False for demo data, which must not depend on the network.
    private let online: Bool
    var warnings: [String] = []

    init(online: Bool = true) { self.online = online }

    /// This Mac's macOS version, for apps' minimum-version requirements in their update feeds.
    private let macOSVersion: String = {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }()

    func fix(for item: InventoryItem, ranges: [ProductRange], references: [String] = []) async -> Fix? {
        guard let installed = Version(item.version) else { return nil }
        func fixes(_ candidate: String?) -> String? {
            guard let c = candidate, let v = Version(c), v > installed,
                !ranges.contains(where: { $0.contains(v) })
            else { return nil }
            return c
        }

        // A disabled formula or cask can't be installed or upgraded, whatever version Homebrew's list
        // shows: offering it would only repeat "already installed" (postgresql@14, December 2026).
        if item.homebrewDisabled != nil { return nil }
        let latest = await latestVersion(of: item)
        switch item.kind {
        case .formula:
            guard let to = fixes(latest) else { return nil }
            return Fix(
                method: .brewFormula, target: item.name, toVersion: to,
                summary: "Homebrew: upgrade formula \(item.name) \(item.version) → \(to)")
        case .cask:
            guard let token = item.caskToken, let to = fixes(latest) else { return nil }
            return Fix(
                method: .brewCask, target: token, toVersion: to,
                summary: "Homebrew: upgrade cask \(token) \(item.version) → \(Self.plain(to))")
        case .macos:
            return await softwareUpdateFix(item, references: references, matching: { $0.hasPrefix("macOS") }, fixes)
        case .component:
            // Fixed by updating the app it's inside: the scan asks for that app's fix instead.
            return nil
        case .app:
            if let token = item.caskToken {
                guard let to = fixes(latest) else { return nil }
                return Fix(
                    method: .brewCask, target: token, toVersion: to,
                    summary: "Homebrew: upgrade cask \(token) \(item.version) → \(Self.plain(to))")
            }
            if item.isAppStore {
                guard let id = item.bundleID, let entry = await appStoreEntry(bundleID: id),
                    let to = fixes(entry.version)
                else { return nil }
                return Fix(
                    method: .appStore, target: String(entry.id), toVersion: to,
                    summary: "Mac App Store: update \(item.name) \(item.version) → \(to)")
            }
            if item.bundleID?.hasPrefix("com.apple.") == true {
                return await softwareUpdateFix(
                    item, references: references,
                    matching: { $0.localizedCaseInsensitiveContains(item.name) }, fixes)
            }
            // The developer's own update first: it updates the app in place, where a Homebrew cask
            // would replace it.
            if online, Prefs.vendorFeeds, let feed = item.updateFeed, let path = item.path,
                let release = await VendorFeeds.latest(feed: feed, macOS: macOSVersion),
                let to = fixes(release.version)
            {
                return Fix(
                    method: .vendor, target: path, toVersion: to,
                    summary: "\(item.name)'s developer: update \(item.version) → \(to) from within the app",
                    notesURL: release.link, notesTitle: release.link == nil ? nil : "\(item.name) \(to) release notes")
            }
            guard let file = item.path.map({ ($0 as NSString).lastPathComponent }),
                let cask = await caskCatalog()[file], let to = fixes(cask.version)
            else { return nil }
            return Fix(
                method: .brewCaskReplace, target: cask.token, toVersion: to,
                summary:
                    "Homebrew: install cask \(cask.token) over the existing app, \(item.version) → \(Self.plain(to))")
        }
    }

    /// The newest version Homebrew offers. `brew info` reads Homebrew's local copy of its formula and
    /// cask lists, which is only as fresh as the last `brew update`, so the online lists are asked
    /// too and the newer of the two wins. The patch script runs `brew update` before upgrading.
    private func latestVersion(of item: InventoryItem) async -> String? {
        guard self.online else { return item.latestVersion }
        var online: String?
        if item.kind == .formula {
            online = await formulaVersion(item.name)
        } else if let token = item.caskToken {
            _ = await caskCatalog()
            online = caskByToken?[token]
        }
        return Self.newer(item.latestVersion, online)
    }

    /// The newer of two versions, either of which may be missing or unparseable.
    static func newer(_ a: String?, _ b: String?) -> String? {
        guard let a, Version(a) != nil else { return b }
        guard let b, Version(b) != nil else { return a }
        return Version.isLess(a, b) ? b : a
    }

    /// A core formula's stable version from formulae.brew.sh, once per scan.
    private func formulaVersion(_ name: String) async -> String? {
        // Formulae from other taps ("user/tap/name") aren't in Homebrew's API.
        guard !name.contains("/") else { return nil }
        if let cached = formulaLatest[name] { return cached }
        struct Formula: Decodable {
            struct Versions: Decodable { var stable: String? }
            var versions: Versions
            var disabled: Bool?
        }
        var result: String?
        let encoded = name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? name
        if let url = URL(string: "https://formulae.brew.sh/api/formula/\(encoded).json") {
            do {
                let (data, resp) = try await URLSession.shared.data(from: url)
                if (resp as? HTTPURLResponse)?.statusCode == 200 {
                    let formula = try JSONDecoder().decode(Formula.self, from: data)
                    // Disabled upstream since this Mac's last `brew update`: nothing to upgrade to.
                    result = formula.disabled == true ? nil : formula.versions.stable
                }
            } catch {
                if !reportedAPIFailure {
                    reportedAPIFailure = true
                    warnings.append(
                        "Could not ask Homebrew for its latest versions (\(error.localizedDescription)); used this Mac's copy, last updated by `brew update`."
                    )
                }
            }
        }
        formulaLatest[name] = result
        return result
    }

    /// Every macOS update softwareupdate offers, smallest first, whether or not it fixes a CVE.
    func macOSUpdates(installed: String?) async -> [MacOSUpdate] {
        Self.macOSUpdates(
            from: await loadSoftwareUpdates().map { ($0.label, $0.title, $0.version) }, installed: installed)
    }

    /// The macOS entries of softwareupdate's list that are newer than `installed`, smallest first.
    static func macOSUpdates(
        from updates: [(label: String, title: String, version: String)], installed: String?
    ) -> [MacOSUpdate] {
        let current = installed.flatMap(Version.init)
        let major = { (v: String) in v.split(separator: ".").first.map(String.init) }
        let installedMajor = installed.flatMap { major($0) }
        return
            updates
            .filter { $0.title.hasPrefix("macOS") }
            // Only real updates: softwareupdate can list the installed version again.
            .filter { u in
                guard let current, let v = Version(u.version) else { return true }
                return v > current
            }
            .sorted { Version.isLess($0.version, $1.version) }
            .map { u in
                MacOSUpdate(
                    label: u.label, title: u.title, version: u.version,
                    isMajor: installedMajor.map { $0 != major(u.version) } ?? false)
            }
    }

    /// Cask versions carry a build after a comma ("4.95.0,242831"); show only the version.
    static func plain(_ v: String) -> String { v.split(separator: ",").first.map(String.init) ?? v }

    private func softwareUpdateFix(
        _ item: InventoryItem, references: [String], matching: (String) -> Bool,
        _ fixes: (String?) -> String?
    ) async -> Fix? {
        // Smallest update that fixes it, so a point release wins over a major upgrade.
        let candidates = await loadSoftwareUpdates()
            .filter { matching($0.title) && fixes($0.version) != nil }
            .sorted { Version.isLess($0.version, $1.version) }
        guard let u = candidates.first else { return nil }
        let major = { (v: String) in v.split(separator: ".").first.map(String.init) }
        let note = item.kind == .macos && major(u.version) != major(item.version) ? " — major macOS upgrade" : ""
        let notes = await appleNotes(references, product: item.kind == .macos ? "macOS" : item.name, version: u.version)
        return Fix(
            method: .softwareUpdate, target: u.label, toVersion: u.version,
            summary: "Apple Software Update: install “\(u.title)” (\(item.version) → \(u.version))\(note)",
            notesURL: notes?.url, notesTitle: notes?.title)
    }

    /// Of a CVE's support.apple.com references, the security notes for this product and update:
    /// "About the security content of macOS Tahoe 26.7" matches macOS 26.7.1, not 27.0.1 or iOS 26.7.
    private func appleNotes(_ references: [String], product: String, version: String) async -> (
        url: String, title: String
    )? {
        guard let target = Version(version) else { return nil }
        var best: (url: String, title: String, depth: Int)?
        for url in references where url.contains("support.apple.com") {
            guard let raw = await appleNoteTitle(url) else { continue }
            let title = raw.replacingOccurrences(of: " - Apple Support", with: "")
                .replacingOccurrences(of: "About the security content of ", with: "")
            guard title.localizedCaseInsensitiveContains(product),
                let v = title.split(separator: " ").last.map(String.init), let nv = Version(v)
            else { continue }
            // The note's version must be a prefix of the update's: 26.7 for 26.7.1, 27 for 27.0.1.
            let depth = nv.parts.count
            guard depth <= target.parts.count, Array(target.parts.prefix(depth)) == nv.parts else { continue }
            if depth > best?.depth ?? 0 { best = (url, "Apple: security content of \(title)", depth) }
        }
        return best.map { ($0.url, $0.title) }
    }

    /// Page titles of Apple security notes, cached on disk (the pages don't change).
    private func appleNoteTitle(_ url: String) async -> String? {
        let cacheURL = Storage.base.appendingPathComponent("apple-notes.json")
        if noteTitles == nil { noteTitles = Storage.load([String: String].self, from: cacheURL) ?? [:] }
        if let t = noteTitles?[url] { return t }
        guard let u = URL(string: url) else { return nil }
        var req = URLRequest(url: u, timeoutInterval: 30)
        // support.apple.com serves an empty page to clients that don't look like a browser.
        req.setValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) D-Patch", forHTTPHeaderField: "User-Agent")
        guard let (data, resp) = try? await URLSession.shared.data(for: req),
            (resp as? HTTPURLResponse)?.statusCode == 200
        else { return nil }
        let html = String(decoding: data, as: UTF8.self)
        guard let r = html.range(of: #"<title[^>]*>[^<]*"#, options: .regularExpression) else { return nil }
        let title = String(html[r]).replacingOccurrences(of: #"<title[^>]*>"#, with: "", options: .regularExpression)
            .replacingOccurrences(of: "&amp;", with: "&").replacingOccurrences(of: "&nbsp;", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        noteTitles?[url] = title
        try? Storage.save(noteTitles, to: cacheURL)
        return title
    }

    private func loadSoftwareUpdates() async -> [SoftwareUpdate] {
        if let s = softwareUpdates { return s }
        var list: [SoftwareUpdate] = []
        do {
            let out = try await Shell.run("/usr/sbin/softwareupdate", ["--list"], timeout: 240)
            // * Label: macOS Tahoe 26.7-25H5
            // \tTitle: macOS Tahoe 26.7, Version: 26.7, Size: 7G, Recommended: YES, Action: restart,
            var label: String?
            for line in (out.text + "\n" + out.stderr).split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("* Label:") {
                    label = t.dropFirst("* Label:".count).trimmingCharacters(in: .whitespaces)
                } else if t.hasPrefix("Title:"), let l = label {
                    var fields: [String: String] = [:]
                    for part in t.split(separator: ",") {
                        let kv = part.split(separator: ":", maxSplits: 1).map {
                            $0.trimmingCharacters(in: .whitespaces)
                        }
                        if kv.count == 2 { fields[kv[0]] = kv[1] }
                    }
                    if let title = fields["Title"], let v = fields["Version"] {
                        list.append(SoftwareUpdate(label: l, title: title, version: v))
                    }
                    label = nil
                }
            }
        } catch {
            warnings.append("softwareupdate failed: \(error.localizedDescription)")
        }
        softwareUpdates = list
        return list
    }

    private func appStoreEntry(bundleID: String) async -> (id: Int, version: String)? {
        if let cached = appStore[bundleID] { return cached }
        struct Lookup: Decodable {
            struct R: Decodable {
                var trackId: Int
                var version: String
            }
            var results: [R]
        }
        var result: (Int, String)?
        var c = URLComponents(string: "https://itunes.apple.com/lookup")!
        c.queryItems = [
            URLQueryItem(name: "bundleId", value: bundleID), URLQueryItem(name: "entity", value: "macSoftware"),
            URLQueryItem(name: "country", value: Locale.current.region?.identifier ?? "US"),
        ]
        if let (data, _) = try? await URLSession.shared.data(from: c.url!),
            let r = try? JSONDecoder().decode(Lookup.self, from: data).results.first
        {
            result = (r.trackId, r.version)
        }
        appStore[bundleID] = result
        return result
    }

    /// App bundle file name -> cask, from Homebrew's public cask index (cached for a day).
    private func caskCatalog() async -> [String: CaskEntry] {
        if let c = caskByApp { return c }
        struct Cask: Decodable {
            struct Artifact: Decodable {
                var app: [String]?
                init(from decoder: Decoder) throws {
                    let c = try? decoder.container(keyedBy: Key.self)
                    // Entries are strings or {"target": ...} objects; keep the strings.
                    app = (try? c?.decode([LossyString].self, forKey: .app))?.compactMap(\.value)
                }
                enum Key: String, CodingKey { case app }
            }
            var token: String
            var version: String
            var artifacts: [Artifact]
            var disabled: Bool?
        }
        let url = Storage.base.appendingPathComponent("cask.json")
        let age =
            (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate)
            .map { Date().timeIntervalSince($0) } ?? .infinity
        if age > 86_400 {
            do {
                let (data, resp) = try await URLSession.shared.data(
                    from: URL(string: "https://formulae.brew.sh/api/cask.json")!)
                if (resp as? HTTPURLResponse)?.statusCode == 200 { try data.write(to: url, options: .atomic) }
            } catch {
                warnings.append("Could not download the Homebrew cask index: \(error.localizedDescription)")
            }
        }
        var map: [String: CaskEntry] = [:]
        var tokens: [String: String] = [:]
        if let data = try? Data(contentsOf: url), let casks = try? JSONDecoder().decode([Cask].self, from: data) {
            for c in casks where c.version != "latest" && c.disabled != true {
                tokens[c.token] = c.version
                for app in c.artifacts.flatMap({ $0.app ?? [] }) where map[app] == nil {
                    map[app] = CaskEntry(token: c.token, version: c.version)
                }
            }
        }
        caskByApp = map
        caskByToken = tokens
        return map
    }
}

private struct LossyString: Decodable {
    var value: String?
    init(from decoder: Decoder) throws { value = try? decoder.singleValueContainer().decode(String.self) }
}
