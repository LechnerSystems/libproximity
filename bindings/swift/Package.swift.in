// swift-tools-version:5.5
// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// The release workflow commits this file as Package.swift in the repository root of the release tag, next to
// the .xcframework and the generated Sources/LibProximity/LibProximity.swift. The binary lies in the tag
// commit and not on the GitHub release, so the package also resolves from a private repository.
import PackageDescription

let package = Package(
    name: "LibProximity",
    // Mac Catalyst 14: the oldest version the Rust target for Apple silicon supports.
    platforms: [.iOS(.v13), .macCatalyst(.v14), .macOS(.v11)],
    products: [
        .library(name: "LibProximity", targets: ["LibProximity"])
    ],
    targets: [
        .binaryTarget(name: "LibProximityFFI", path: "bindings/swift/LibProximityFFI.xcframework"),
        .target(
            name: "LibProximity",
            dependencies: ["LibProximityFFI"],
            path: "bindings/swift/Sources/LibProximity"
        ),
    ]
)
