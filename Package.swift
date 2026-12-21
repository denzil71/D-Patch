// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "DPatch",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(url: "https://github.com/appstefan/HighlightSwift.git", from: "1.1.0"),
        .package(url: "https://github.com/migueldeicaza/SwiftTerm.git", from: "1.99.0"),
        .package(url: "https://github.com/sparkle-project/Sparkle.git", from: "2.10.0"),
    ],
    targets: [
        .executableTarget(
            name: "DPatch",
            dependencies: ["HighlightSwift", "SwiftTerm", .product(name: "Sparkle", package: "Sparkle")],
            path: "Sources/DPatch"),
        .testTarget(
            name: "DPatchTests", dependencies: ["DPatch"], path: "Tests/DPatchTests",
            // Read straight from the source folder by DisabledFormulaTests.
            exclude: ["postgresql14-brew-info.json"]),
    ]
)
