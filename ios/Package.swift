// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PrivateGuardCore",
    platforms: [.iOS(.v17), .macOS(.v13)],
    products: [.library(name: "PrivateGuardCore", targets: ["PrivateGuardCore"])],
    dependencies: [
        .package(url: "https://github.com/supabase/supabase-swift", from: "2.0.0"),
        .package(url: "https://github.com/jedisct1/swift-sodium.git", from: "0.11.0")
    ],
    targets: [
        .target(
            name: "PrivateGuardCore",
            dependencies: [
                .product(name: "Supabase", package: "supabase-swift"),
                .product(name: "Clibsodium", package: "swift-sodium")
            ]
        ),
        .testTarget(name: "PrivateGuardCoreTests", dependencies: ["PrivateGuardCore"])
    ]
)
