import Foundation

/// Updates from app developers (docs/plans/next-three.md): many Mac apps update themselves with
/// Sparkle and name their update feed in their Info.plist (`SUFeedURL`). For an app installed from its
/// developer's website, D-Patch reads that feed to find the newest version, so a CVE fixed there isn't
/// marked "No fix yet". Only the vendor's public feed is fetched, which the app itself already does,
/// at most once a day per feed and only over HTTPS.
enum VendorFeeds {
    /// The newest release in a feed that this Mac can install.
    struct Release: Codable, Equatable {
        var version: String
        /// The release notes page, or the download page, when the feed gives one.
        var link: String?
    }

    private struct Cached: Codable {
        var checked: Date
        var release: Release?
    }

    static let maxAge: TimeInterval = 24 * 60 * 60
    static var cacheURL: URL { Storage.base.appendingPathComponent("vendor-feeds.json") }

    /// The newest release for this Mac in the feed at `feed`, or nil (not HTTPS, unreachable, or no
    /// release that runs on this macOS).
    static func latest(feed: String, macOS: String) async -> Release? {
        guard let url = URL(string: feed), url.scheme?.lowercased() == "https" else { return nil }
        var cache = Storage.load([String: Cached].self, from: cacheURL) ?? [:]
        if let hit = cache[feed], Date().timeIntervalSince(hit.checked) < maxAge { return hit.release }
        var request = URLRequest(url: url, timeoutInterval: 20)
        request.setValue("D-Patch", forHTTPHeaderField: "User-Agent")
        guard let (data, response) = try? await URLSession.shared.data(for: request),
            (response as? HTTPURLResponse)?.statusCode == 200
        else { return cache[feed]?.release }  // an older answer is better than none
        let release = newest(in: parse(data), macOS: macOS)
        cache[feed] = Cached(checked: Date(), release: release)
        cache = cache.filter { Date().timeIntervalSince($0.value.checked) < 7 * maxAge }
        try? Storage.save(cache, to: cacheURL)
        return release
    }

    /// One `<item>` of an appcast.
    struct Item: Equatable {
        var shortVersion: String?
        var version: String?
        var minimumSystemVersion: String?
        /// Set for betas and other opt-in channels, which aren't offered.
        var channel: String?
        var link: String?

        /// The version people see ("4.2"), falling back to the build number.
        var displayVersion: String? { shortVersion ?? version }
    }

    /// The newest release on the default channel that supports `macOS`.
    static func newest(in items: [Item], macOS: String) -> Release? {
        let mac = Version(macOS)
        let eligible = items.compactMap { item -> (Version, Item)? in
            guard item.channel == nil, let shown = item.displayVersion, let v = Version(shown) else { return nil }
            if let min = item.minimumSystemVersion.flatMap(Version.init), let mac, min > mac { return nil }
            return (v, item)
        }
        guard let best = eligible.max(by: { $0.0 < $1.0 }), let version = best.1.displayVersion else { return nil }
        return Release(version: version, link: best.1.link)
    }

    /// The items in a Sparkle appcast (RSS with the Sparkle namespace). Versions can be attributes of
    /// `<enclosure>` (older feeds) or elements of `<item>` (Sparkle 2).
    static func parse(_ data: Data) -> [Item] {
        let delegate = AppcastParser()
        let parser = XMLParser(data: data)
        parser.shouldProcessNamespaces = false
        parser.delegate = delegate
        parser.parse()
        return delegate.items
    }
}

private final class AppcastParser: NSObject, XMLParserDelegate {
    var items: [VendorFeeds.Item] = []
    private var current: VendorFeeds.Item?
    private var text = ""

    func parser(
        _ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?,
        attributes: [String: String] = [:]
    ) {
        text = ""
        if name == "item" { current = VendorFeeds.Item() }
        guard var item = current, name == "enclosure" else { return }
        item.shortVersion = item.shortVersion ?? attributes["sparkle:shortVersionString"]
        item.version = item.version ?? attributes["sparkle:version"]
        item.minimumSystemVersion = item.minimumSystemVersion ?? attributes["sparkle:minimumSystemVersion"]
        current = item
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        text = ""
        guard current != nil else { return }
        switch name {
        case "sparkle:shortVersionString": if !value.isEmpty { current?.shortVersion = value }
        case "sparkle:version": if !value.isEmpty { current?.version = value }
        case "sparkle:minimumSystemVersion": if !value.isEmpty { current?.minimumSystemVersion = value }
        case "sparkle:channel": if !value.isEmpty { current?.channel = value }
        case "sparkle:fullReleaseNotesLink", "sparkle:releaseNotesLink", "link":
            if current?.link == nil, value.hasPrefix("https://") { current?.link = value }
        case "item":
            if let item = current { items.append(item) }
            current = nil
        default: break
        }
    }
}
