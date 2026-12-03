// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Flit",
    platforms: [.iOS(.v13), .macOS(.v12)],
    products: [
        .library(name: "Flit", targets: ["Flit"]),
    ],
    targets: [
        .target(name: "Flit", path: "Sources/Flit"),
        .testTarget(name: "FlitTests", dependencies: ["Flit"], path: "Tests/FlitTests"),
    ]
)
