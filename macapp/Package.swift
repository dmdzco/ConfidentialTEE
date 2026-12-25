// swift-tools-version:6.0
// Public ThreadlineTEECore Swift Package (Mac attestation, HPKE, Rekor, Keychain, offline graph renderers).
import PackageDescription

let package = Package(
    name: "ThreadlineTEECore",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "ThreadlineTEECore",
            targets: ["ThreadlineTEECore"]
        ),
    ],
    targets: [
        .target(
            name: "ThreadlineTEECore",
            path: "Sources/ThreadlineTEECore",
            swiftSettings: [.swiftLanguageMode(.v5)],
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        ),
        .testTarget(
            name: "ThreadlineTEECoreTests",
            dependencies: ["ThreadlineTEECore"],
            path: "Tests/ThreadlineTEECoreTests",
            resources: [.copy("Fixtures")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
