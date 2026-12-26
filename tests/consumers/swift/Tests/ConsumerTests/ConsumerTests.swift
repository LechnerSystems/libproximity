// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import LibProximity
import XCTest

final class ConsumerTests: XCTestCase {
    func testLayers() throws {
        // Layer 1 and layer 3 through the XCFramework.
        XCTAssertEqual(try gridSnap(lat: 48.2082, lng: 16.3738, precisionM: 10000), "33UXP04")
        XCTAssertEqual(try cellCenter(cellRef: "33UXP04").lat, 48.249511414, accuracy: 1e-8)
        let pair = try identityGenerate()
        XCTAssertEqual(try identityOwnDigits(own: pair.publicKey).count, 30)
    }
}
