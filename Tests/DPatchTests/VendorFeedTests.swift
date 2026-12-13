import Foundation
import Testing

@testable import DPatch

@Suite struct VendorFeedTests {
    /// Older feeds put the versions on <enclosure>; Sparkle 2 feeds use elements. Betas are on a
    /// channel, and a release can need a newer macOS.
    private let feed = """
        <?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
          <channel>
            <item>
              <title>1.4.0</title>
              <enclosure url="https://example.com/1.4.0.dmg" sparkle:version="140" sparkle:shortVersionString="1.4.0" length="1"/>
            </item>
            <item>
              <title>1.5.2</title>
              <sparkle:version>152</sparkle:version>
              <sparkle:shortVersionString>1.5.2</sparkle:shortVersionString>
              <sparkle:minimumSystemVersion>14.0</sparkle:minimumSystemVersion>
              <sparkle:fullReleaseNotesLink>https://example.com/notes/1.5.2.html</sparkle:fullReleaseNotesLink>
              <enclosure url="https://example.com/1.5.2.dmg" length="1"/>
            </item>
            <item>
              <title>1.6.0 beta</title>
              <sparkle:channel>beta</sparkle:channel>
              <sparkle:shortVersionString>1.6.0b1</sparkle:shortVersionString>
              <enclosure url="https://example.com/1.6.0b1.dmg" length="1"/>
            </item>
            <item>
              <title>2.0</title>
              <sparkle:shortVersionString>2.0.0</sparkle:shortVersionString>
              <sparkle:minimumSystemVersion>99.0</sparkle:minimumSystemVersion>
              <link>http://example.com/insecure</link>
              <enclosure url="https://example.com/2.0.dmg" length="1"/>
            </item>
          </channel>
        </rss>
        """

    @Test func readsBothStylesOfFeed() {
        let items = VendorFeeds.parse(Data(feed.utf8))
        #expect(items.count == 4)
        #expect(items[0].displayVersion == "1.4.0")
        #expect(items[1].displayVersion == "1.5.2")
        #expect(items[1].minimumSystemVersion == "14.0")
        #expect(items[2].channel == "beta")
        #expect(items[3].link == nil)  // not HTTPS
    }

    @Test func picksTheNewestReleaseThisMacCanRunSkippingBetas() {
        let items = VendorFeeds.parse(Data(feed.utf8))
        #expect(
            VendorFeeds.newest(in: items, macOS: "27.2")
                == VendorFeeds.Release(version: "1.5.2", link: "https://example.com/notes/1.5.2.html"))
        #expect(VendorFeeds.newest(in: items, macOS: "13.6")?.version == "1.4.0")
        #expect(VendorFeeds.newest(in: [], macOS: "27.2") == nil)
    }

    @Test func aDeveloperFixOpensTheApp() {
        let fix = Fix(
            method: .vendor, target: "/Applications/IINA.app", toVersion: "1.5.2", summary: "",
            notesURL: "https://www.iina.io/release-note/1.5.2.html", notesTitle: "IINA 1.5.2 release notes")
        #expect(ScriptGenerator.command(for: fix) == "open '/Applications/IINA.app'")
        #expect(FixKind(fix) == .developer)
        #expect(fix.shortDescription == "1.5.2 from developer")
        #expect(fix.notesLink?.title == "IINA 1.5.2 release notes")
        var insecure = fix
        insecure.notesURL = "http://example.com/notes"
        #expect(insecure.notesLink == nil)
    }
}
