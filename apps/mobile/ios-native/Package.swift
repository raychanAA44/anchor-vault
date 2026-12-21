// swift-tools-version: 5.9
// Anchor Vault iOS AutoFill native shell (Wave R7-03B).
//
// Zero third-party packages, zero network dependencies. The shared C-ABI v2
// implementation is produced by `crates/anchor-mobile-ffi`; link its static
// library (`libanchor_mobile_ffi.a` or XCFramework slice) through the Xcode
// target build settings. Swift compilation and iOS runtime are UNVERIFIED on a
// Windows host (macOS + Xcode required).

import PackageDescription

let package = Package(
    name: "AnchorVaultIosNative",
    platforms: [.iOS(.v17)],
    products: [
        .library(name: "AnchorMobileCore", targets: ["AnchorMobileCore"]),
        .library(name: "AnchorIosPlugin", targets: ["AnchorIosPlugin"]),
    ],
    targets: [
        // System-library style target: exposes the single-source C header via
        // module.modulemap without copying any C declaration.
        .systemLibrary(
            name: "CAnchorMobileFfi",
            path: "Sources/CAnchorMobileFfi"
        ),
        .target(
            name: "AnchorMobileCore",
            dependencies: ["CAnchorMobileFfi"],
            path: "Sources/AnchorMobileCore",
            linkerSettings: [.linkedLibrary("anchor_mobile_ffi")]
        ),
        .target(
            name: "AnchorIosPlugin",
            dependencies: ["AnchorMobileCore"],
            path: "Sources/AnchorIosPlugin"
        ),
        .target(
            name: "AnchorAutoFillExtension",
            dependencies: ["AnchorMobileCore"],
            path: "Sources/AnchorAutoFillExtension",
            exclude: ["Info.plist", "AnchorAutoFillExtension.entitlements"]
        ),
    ]
)
