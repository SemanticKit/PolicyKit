// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "PolicyKit",
    platforms: [
        .macOS(.v26),
        .iOS(.v26),
        .visionOS(.v26)
    ],
    products: [
        .library(
            name: "PolicyKit",
            targets: ["PolicyKit"]
        )
    ],
    targets: [
        .target(
            name: "PolicyKit"
        ),
        .testTarget(
            name: "PolicyKitTests",
            dependencies: ["PolicyKit"]
        )
    ]
)
