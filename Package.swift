// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "DPatch",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(url: "https://github.com/appstefan/HighlightSwift.git", from: "1.1.0"),
        .package(url: "https://github.com/migueldeicaza/SwiftTerm.git", from: "1.99.0"),
    ],
    targets: [
        .executableTarget(name: "DPatch", dependencies: ["HighlightSwift", "SwiftTerm"], path: "Sources/DPatch"),
        .testTarget(name: "DPatchTests", dependencies: ["DPatch"], path: "Tests/DPatchTests"),
    ]
)
