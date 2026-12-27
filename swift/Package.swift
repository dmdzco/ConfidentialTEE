// swift-tools-version: 6.0
// The Mac side of tee/tcb: a thin Swift layer over the frozen C ABI of crates/tl-ffi.
import PackageDescription

// Built by `cargo build --release -p tl-ffi` and never committed. See README.md.
let coreLibrary = "\(Context.packageDirectory)/../target/release/libtl_ffi.a"

let package = Package(
    name: "ThreadlineTCBClient",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "ThreadlineTCBClient", targets: ["ThreadlineTCBClient"]),
        .executable(name: "tl-tcb-cli", targets: ["tl-tcb-cli"]),
    ],
    targets: [
        .target(
            name: "CThreadlineFFI",
            linkerSettings: [.unsafeFlags(["-Xlinker", coreLibrary])]
        ),
        .target(name: "ThreadlineTCBClient", dependencies: ["CThreadlineFFI"]),
        // For tests on beta machines only: it keeps its keys in files.
        .executableTarget(name: "tl-tcb-cli", dependencies: ["ThreadlineTCBClient"]),
        .testTarget(
            name: "ThreadlineTCBClientTests",
            dependencies: ["ThreadlineTCBClient", "CThreadlineFFI", "tl-tcb-cli"]
        ),
    ]
)
