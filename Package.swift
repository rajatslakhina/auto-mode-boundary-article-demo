// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentBoundary",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "AgentBoundary", targets: ["AgentBoundary"])
    ],
    targets: [
        .target(name: "AgentBoundary"),
        .testTarget(name: "AgentBoundaryTests", dependencies: ["AgentBoundary"])
    ]
)
