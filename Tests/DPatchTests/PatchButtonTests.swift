import Testing

@testable import DPatch

@Suite struct PatchButtonTests {
    @Test func countsUpTo99ThenSays99Plus() {
        #expect(PatchButton.title(0) == "Update")
        #expect(PatchButton.title(1) == "Update 1 Item…")
        #expect(PatchButton.title(99) == "Update 99 Items…")
        #expect(PatchButton.title(100) == "Update 99+ Items…")
        #expect(PatchButton.title(168) == "Update 99+ Items…")
    }
}
