import Foundation

enum Storage {
    /// ~/Library/Application Support/D-Patch, or $DPATCH_HOME / --home when set.
    static let base: URL = {
        let url = baseURL(arguments: CommandLine.arguments, environment: ProcessInfo.processInfo.environment)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }()

    /// `--home`, then `$DPATCH_HOME`, then ~/Library/Application Support/D-Patch. With demo data
    /// loaded (`--fixtures` / `$DPATCH_FIXTURES`) and no home given, its Demo subfolder instead, so
    /// a demo scan never replaces the real results.
    static func baseURL(arguments args: [String], environment: [String: String]) -> URL {
        if let i = args.firstIndex(of: "--home"), i + 1 < args.count, !args[i + 1].isEmpty {
            return URL(fileURLWithPath: args[i + 1])
        }
        if let home = environment["DPATCH_HOME"], !home.isEmpty {
            return URL(fileURLWithPath: home)
        }
        let standard = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("D-Patch")
        if FixtureData.directory(arguments: args, environment: environment) != nil {
            return standard.appendingPathComponent("Demo")
        }
        return standard
    }

    static var cacheURL: URL { base.appendingPathComponent("nvd-cache.json") }
    static var resultsURL: URL { base.appendingPathComponent("results.json") }
    /// The last security audit.
    static var auditURL: URL { base.appendingPathComponent("audit.json") }
    static var logURL: URL { base.appendingPathComponent("autoscan.log") }

    static func load<T: Decodable>(_ type: T.Type, from url: URL) -> T? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return try? d.decode(T.self, from: data)
    }

    static func save<T: Encodable>(_ value: T, to url: URL) throws {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        try e.encode(value).write(to: url, options: .atomic)
    }
}

/// User preferences, shared by the app and the scheduled headless scan.
enum Prefs {
    private static var d: UserDefaults { .standard }

    static var autoscanEnabled: Bool {
        get { d.bool(forKey: "autoscanEnabled") }
        set { d.set(newValue, forKey: "autoscanEnabled") }
    }
    static var autoscanHour: Int {
        get { d.object(forKey: "autoscanHour") as? Int ?? 9 }
        set { d.set(newValue, forKey: "autoscanHour") }
    }
    static var autoscanMinute: Int {
        get { d.object(forKey: "autoscanMinute") as? Int ?? 0 }
        set { d.set(newValue, forKey: "autoscanMinute") }
    }
    static var lookbackDays: Int {
        get { d.object(forKey: "lookbackDays") as? Int ?? 90 }
        set { d.set(newValue, forKey: "lookbackDays") }
    }
    /// CVE severity levels to scan for, stored as "CRITICAL,HIGH".
    static var severities: [Severity] {
        get {
            let list = (d.string(forKey: "severities") ?? "").split(separator: ",").compactMap {
                Severity(rawValue: String($0))
            }
            return list.isEmpty ? Severity.defaults : list.sorted(by: >)
        }
        set { d.set(newValue.sorted(by: >).map(\.rawValue).joined(separator: ","), forKey: "severities") }
    }
    static var nvdAPIKey: String {
        get { d.string(forKey: "nvdAPIKey") ?? "" }
        set { d.set(newValue, forKey: "nvdAPIKey") }
    }
    /// List CVEs that affect the Mac but have no fix yet (and mention them in notifications).
    static var showUnfixed: Bool {
        get { d.object(forKey: "showUnfixed") as? Bool ?? true }
        set { d.set(newValue, forKey: "showUnfixed") }
    }
    /// The list's order: by severity or by package.
    static var listOrder: ListOrder {
        get { d.string(forKey: "listOrder").flatMap(ListOrder.init(rawValue:)) ?? .severity }
        set { d.set(newValue.rawValue, forKey: "listOrder") }
    }
    /// Audit results the user chose to ignore, by `AuditResult.id`; they stay ignored in later audits.
    static var auditIgnored: Set<String> {
        get { Set(d.stringArray(forKey: "auditIgnored") ?? []) }
        set { d.set(newValue.sorted(), forKey: "auditIgnored") }
    }
    /// Scan again when an update run finishes, to confirm the CVEs it fixed are gone.
    static var rescanAfterUpdate: Bool {
        get { d.object(forKey: "rescanAfterUpdate") as? Bool ?? true }
        set { d.set(newValue, forKey: "rescanAfterUpdate") }
    }
    /// Notify when a scheduled scan finds that a CVE which had no fix now has one.
    static var notifyFixAvailable: Bool {
        get { d.object(forKey: "notifyFixAvailable") as? Bool ?? true }
        set { d.set(newValue, forKey: "notifyFixAvailable") }
    }
    /// Notify when a scheduled scan finds CVEs the previous scan didn't.
    static var notifyAfterAutoscan: Bool {
        get { d.object(forKey: "notifyAfterAutoscan") as? Bool ?? true }
        set { d.set(newValue, forKey: "notifyAfterAutoscan") }
    }
    /// Optional CVE databases to cross-check against (NVD is always used); CISA KEV is on by default.
    /// Check apps' own (Sparkle) update feeds for fixes (on by default).
    static var vendorFeeds: Bool {
        get { d.object(forKey: "vendorFeeds") as? Bool ?? true }
        set { d.set(newValue, forKey: "vendorFeeds") }
    }
    /// Download EPSS's exploit-likelihood scores with each scan (on by default).
    /// Settings › Databases › Components bundled inside apps (Electron, Chromium, Sparkle).
    static var bundledComponents: Bool {
        get { d.object(forKey: "bundledComponents") as? Bool ?? true }
        set { d.set(newValue, forKey: "bundledComponents") }
    }

    static var epssEnabled: Bool {
        get { d.object(forKey: "epssEnabled") as? Bool ?? true }
        set { d.set(newValue, forKey: "epssEnabled") }
    }
    static var cveSources: Set<CVESource> {
        get {
            guard let raw = d.string(forKey: "cveSources") else { return [.kev] }
            return Set(raw.split(separator: ",").compactMap { CVESource(rawValue: String($0)) })
                .intersection(CVESource.optional)
        }
        set {
            d.set(
                CVESource.optional.filter(newValue.contains).map(\.rawValue).joined(separator: ","),
                forKey: "cveSources")
        }
    }
    /// The automatic-check setting from before Sparkle (1.4.0 and earlier), until it's carried over.
    /// Clearing it also removes the old check's other keys.
    static var legacyCheckForUpdates: Bool? {
        get { d.object(forKey: "checkForUpdates") as? Bool }
        set {
            d.set(newValue, forKey: "checkForUpdates")
            if newValue == nil {
                for key in ["lastUpdateCheck", "skippedUpdateVersion"] { d.removeObject(forKey: key) }
            }
        }
    }
}
