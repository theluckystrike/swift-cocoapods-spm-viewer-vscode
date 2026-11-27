// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AcmeKit",
    platforms: [
        .iOS(.v15),
        .macOS(.v13)
    ],
    products: [
        .library(name: "AcmeKit", targets: ["AcmeKit"])
    ],
    dependencies: [
        .package(url: "https://github.com/Alamofire/Alamofire.git", from: "5.9.1"),
        .package(url: "https://github.com/apple/swift-log.git", exact: "1.5.4"),
        .package(url: "http://git.internal.local/acme/legacy-sdk.git", branch: "main")
    ],
    targets: [
        .target(
            name: "AcmeKit",
            dependencies: ["Alamofire"]
        ),
        .testTarget(
            name: "AcmeKitTests",
            dependencies: ["AcmeKit"]
        ),
        .binaryTarget(
            name: "AnalyticsXC",
            url: "https://cdn.example.com/AnalyticsXC-2.1.0.xcframework.zip",
            checksum: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
    ]
)
