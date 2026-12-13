import Foundation

/// A CVE's EPSS score (FIRST's Exploit Prediction Scoring System): the probability it's exploited in
/// the next 30 days, and how that ranks against every other CVE.
struct ExploitLikelihood: Codable, Hashable {
    /// 0–1.
    var probability: Double
    /// 0–1: the share of CVEs scored lower.
    var percentile: Double
    /// The day EPSS scored it, e.g. "2026-12-12".
    var date: String

    /// At or above this, a CVE is marked likely to be exploited and needs attention. In December 2026
    /// about 4% of CVEs scored this high.
    static let likelyThreshold = 0.1

    var isLikely: Bool { probability >= Self.likelyThreshold }

    /// "34%", or "<1%" for very small chances.
    var percent: String {
        probability < 0.01 ? "<1%" : "\(Int((probability * 100).rounded()))%"
    }

    /// "Higher than 96% of CVEs".
    var rank: String { "higher than \(Int((percentile * 100).rounded(.down)))% of CVEs" }
}

/// Downloads FIRST's daily EPSS file (every CVE, about 3 MB compressed) at most once a day and reads
/// the scores for the CVEs found. The whole file is downloaded so that nothing about this Mac is sent;
/// the per-CVE API would send the CVE IDs.
enum EPSS {
    static let url = URL(string: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")!
    static let maxAge: TimeInterval = 24 * 60 * 60
    static var fileURL: URL { Storage.base.appendingPathComponent("epss.csv.gz") }

    /// Scores for these CVE IDs, and a warning when the file couldn't be downloaded or read.
    static func scores(for ids: Set<String>) async -> (scores: [String: ExploitLikelihood], warning: String?) {
        guard !ids.isEmpty else { return ([:], nil) }
        let age = (try? fileURL.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate)
            .map { Date().timeIntervalSince($0) }
        var warning: String?
        if age == nil || age! >= maxAge {
            do {
                let (data, response) = try await URLSession.shared.data(for: URLRequest(url: url, timeoutInterval: 120))
                guard (response as? HTTPURLResponse)?.statusCode == 200, gunzip(data) != nil else {
                    throw URLError(.badServerResponse)
                }
                try data.write(to: fileURL, options: .atomic)
            } catch {
                warning =
                    age == nil
                    ? "The EPSS exploit-likelihood scores couldn't be downloaded, so they're missing from this scan."
                    : "The EPSS exploit-likelihood scores couldn't be updated; using the copy from earlier."
            }
        }
        guard let data = try? Data(contentsOf: fileURL), let text = gunzip(data) else {
            return ([:], warning ?? "The EPSS exploit-likelihood scores couldn't be read.")
        }
        return (parse(text, ids: ids), warning)
    }

    /// The scores in EPSS's CSV for `ids`. The file starts with a comment carrying the scoring date
    /// (`#model_version:…,score_date:2026-12-12T…`) and a header row (`cve,epss,percentile`).
    static func parse(_ text: String, ids: Set<String>) -> [String: ExploitLikelihood] {
        var date = ""
        var result: [String: ExploitLikelihood] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("#") {
                if let r = line.range(of: "score_date:") { date = String(line[r.upperBound...].prefix(10)) }
                continue
            }
            let fields = line.split(separator: ",", omittingEmptySubsequences: false)
            guard fields.count >= 3, ids.contains(String(fields[0])),
                let probability = Double(fields[1]), let percentile = Double(fields[2])
            else { continue }
            result[String(fields[0])] = ExploitLikelihood(probability: probability, percentile: percentile, date: date)
        }
        return result
    }

    /// Decompresses a gzip file with the system's gzip.
    static func gunzip(_ data: Data) -> String? {
        let input = FileManager.default.temporaryDirectory.appendingPathComponent("dpatch-epss-\(UUID().uuidString).gz")
        defer { try? FileManager.default.removeItem(at: input) }
        guard (try? data.write(to: input)) != nil else { return nil }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        p.arguments = ["-dc", input.path]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        let text = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0, !text.isEmpty else { return nil }
        return String(decoding: text, as: UTF8.self)
    }
}
