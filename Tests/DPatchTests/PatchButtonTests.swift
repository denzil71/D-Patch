import Testing

@testable import DPatch

@Suite struct PatchButtonTests {
    @Test func countsUpTo99ThenSays99Plus() {
        #expect(PatchButton.title(0) == "Patch Selected")
        #expect(PatchButton.title(1) == "Patch Selected (1)")
        #expect(PatchButton.title(99) == "Patch Selected (99)")
        #expect(PatchButton.title(100) == "Patch Selected (99+)")
        #expect(PatchButton.title(168) == "Patch Selected (99+)")
    }
}
