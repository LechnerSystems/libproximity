// swift-tools-version:5.5
// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Depends on the Swift package that CI assembles from the XCFramework of the job "apple", with the layout the
// release puts into the tag. CI copies this folder next to the folder "package".
import PackageDescription

let package = Package(
    name: "Consumer",
    platforms: [.iOS(.v13), .macOS(.v11)],
    dependencies: [
        .package(path: "../package")
    ],
    targets: [
        .testTarget(
            name: "ConsumerTests",
            dependencies: [.product(name: "LibProximity", package: "package")]
        )
    ]
)
