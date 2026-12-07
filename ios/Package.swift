// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PrivateGuardCore",
    platforms: [.iOS(.v17)],
    products: [.library(name: "PrivateGuardCore", targets: ["PrivateGuardCore"])],
    dependencies: [
        .package(url: "https://github.com/supabase/supabase-swift", from: "2.0.0")
    ],
    targets: [
        .target(
            name: "PrivateGuardCore",
            dependencies: [.product(name: "Supabase", package: "supabase-swift")]
        ),
        .testTarget(name: "PrivateGuardCoreTests", dependencies: ["PrivateGuardCore"])
    ]
)
