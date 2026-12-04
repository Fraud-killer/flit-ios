// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Flit",
    platforms: [.iOS(.v13), .macOS(.v12)],
    products: [
        .library(name: "Flit", targets: ["Flit"]),
        // The front camera for the built-in liveness check. Separate, so an
        // app that only collects signals never links the camera.
        .library(name: "FlitLiveness", targets: ["FlitLiveness"]),
    ],
    targets: [
        .target(name: "Flit", path: "Sources/Flit"),
        .target(name: "FlitLiveness", dependencies: ["Flit"], path: "Sources/FlitLiveness"),
        .testTarget(name: "FlitTests", dependencies: ["Flit"], path: "Tests/FlitTests"),
    ]
)
