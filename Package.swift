// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "Waypoint", platforms: [.macOS(.v15)],
    products: [
        .executable(name: "Waypoint", targets: ["Waypoint"]),
        .executable(name: "waypoint-check", targets: ["WaypointCheck"]),
    ],
    targets: [
        .target(name: "WaypointCore"),
        .executableTarget(name: "Waypoint", dependencies: ["WaypointCore"]),
        .executableTarget(name: "WaypointCheck", dependencies: ["WaypointCore"]),
    ]
)
