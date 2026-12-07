// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PrivateGuardCore",
    platforms: [.iOS(.v17)],
    products: [.library(name: "PrivateGuardCore", targets: ["PrivateGuardCore"])],
    targets: [
        .target(name: "PrivateGuardCore"),
        .testTarget(name: "PrivateGuardCoreTests", dependencies: ["PrivateGuardCore"])
    ]
)
