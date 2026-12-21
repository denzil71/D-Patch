import Foundation
import Testing

@testable import DPatch

/// Homebrew disabled postgresql@14 (unsupported) but its list still showed 14.25, so D-Patch offered
/// an update that `brew upgrade` could never apply, and the rescan offered it again.
@Suite struct DisabledFormulaTests {
    private func postgres(disabled: HomebrewDisabled?) -> InventoryItem {
        var item = Fixtures.item(.formula, name: "postgresql@14", version: "14.20", aliases: ["postgresql"])
        item.latestVersion = "14.25"
        item.homebrewDisabled = disabled
        return item
    }

    private let range = Fixtures.range(vendor: "postgresql", product: "postgresql", start: "14.0", end: "14.25")

    @Test func aDisabledFormulaGetsNoFix() async {
        let resolver = FixResolver(online: false)
        #expect(await resolver.fix(for: postgres(disabled: nil), ranges: [range])?.toVersion == "14.25")
        #expect(
            await resolver.fix(for: postgres(disabled: HomebrewDisabled(reason: "unsupported")), ranges: [range]) == nil
        )
    }

    @Test func explainsWhyAndWhatToDo() {
        func explanation(_ disabled: HomebrewDisabled) -> String {
            Finding(
                cve: Fixtures.cve("CVE-2026-18447", ranges: [range]), item: postgres(disabled: disabled),
                fixedIn: "14.25", fix: nil
            ).noFixExplanation
        }
        let none = explanation(HomebrewDisabled(reason: "unsupported"))
        #expect(none.contains("Homebrew has disabled postgresql@14 (unsupported)"))
        #expect(none.contains("brew search postgresql"))
        #expect(explanation(HomebrewDisabled(reason: nil, replacement: "postgresql@18")).contains("`postgresql@18`"))
    }

    /// Homebrew's own `brew info --json=v2` for postgresql@14 (trimmed to the fields D-Patch reads).
    @Test func readsHomebrewsDisabledFlag() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("postgresql14-brew-info.json")
        let info = try JSONDecoder().decode(BrewInfo.self, from: Data(contentsOf: url))
        let formula = try #require(info.formulae.first)
        #expect(formula.disabledInfo == HomebrewDisabled(reason: "unsupported", replacement: nil))
    }
}
