// swift-tools-version:5.9
// SPDX-License-Identifier: MIT OR Apache-2.0
import PackageDescription

let package = Package(
    name: "TrustedView",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "TrustedView", targets: ["TrustedView"])],
    dependencies: [.package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0")],
    targets: [
        .target(
            name: "TrustedView",
            dependencies: [.product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))]
        ),
        .testTarget(name: "TrustedViewTests", dependencies: ["TrustedView"]),
    ]
)
