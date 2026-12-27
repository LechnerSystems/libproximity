// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import Foundation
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

    // Positions next to a boundary, from test-vectors/v2/boundaries.json (1 km squares, side length 1326 m), where the
    // last digit of the sin, cos and atan2 of the platform could decide.

    func testSquaresNextToBoundaries() throws {
        let squares: [(Double, Double, String)] = [
            (69.89978071231181, 17.986340543465374, "33WXT1457"),
            (69.90873583617467, 17.987616718050944, "33WXT1358"),
            (48.2, 11.999999999999998, "32UQU2142"),
            (48.2, 12.0, "33UTP7842"),
            (55.99999999999999, 4.1, "31UEC6805"),
            (56.0, 4.1, "32VJH9417"),
            (48.2, 15.0, "33UWP0038"),
        ]
        for (lat, lng, reference) in squares {
            XCTAssertEqual(try gridSnap(lat: lat, lng: lng, precisionM: 1000), reference)
        }
    }

    func testCellsNextToBoundaries() throws {
        let cells: [(Double, Double, UInt32)] = [
            (48.017867491001134, 0.24909118319534418, 2_315_485_191),
            (48.017867491001134, 0.2490911832224582, 2_315_485_192),
            (48.002382332133486, 0.24909118319534418, 2_315_485_191),
            (48.002382332133486, 0.2490911832224582, 2_315_485_192),
            (48.002382332133486, 0.0, 2_315_485_183),
            (47.99999999999999, 16.4, 2_302_247_422),
            (48.0, 16.4, 2_315_485_710),
            (48.002382332133486, 179.96837986841754, 2_315_490_963),
            (48.002382332133486, 179.96837986844466, 2_315_490_964),
            (48.002382332133486, -180.0, 2_315_479_403),
        ]
        let key = try serverKey()
        for (lat, lng, cell) in cells {
            let chain = try chains(drewKey: true).respond
            try chain.advance(toCtr: 1)
            _ = try chain.responderBatch(serverKey: key, position: Position(lat: lat, lng: lng), nowUnixS: now)
            // The export of the chain holds the cell in bytes 57 to 60.
            let export = [UInt8](try chain.export())
            let found = export[57..<61].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            XCTAssertEqual(found, cell, "\(lat) \(lng)")
        }
    }

    // B stands in a merged cell at the edge of a strip, 1 micrometre from the next one. The first position of A
    // reaches that cell by 0.1 mm, the second one misses it by 3 mm.
    func testCandidatesNextToBoundaries() throws {
        let key = try serverKey()
        for (lng, close) in [(0.26400390318108985, true), (0.26400394520785, false)] {
            let responding = try chains(drewKey: true).respond
            try responding.advance(toCtr: 1)
            let fromB = try responding.responderBatch(
                serverKey: key, position: Position(lat: 48.002382332133486, lng: 0.24909118319534418), nowUnixS: now)
            let state = try petServerStore(bKey: key, state: Data(), responderBatch: fromB, atUnixS: now)
            let asking = try chains(drewKey: false).ask
            try asking.advance(toCtr: 1)
            let question = try asking.initiatorBatch(
                serverKey: key, position: Position(lat: 48.002382332133486, lng: lng), nowUnixS: now)
            let answer = try petServerEval(
                aKey: key, state: state, initiatorBatch: question, atUnixS: now, maxAgeS: 600)
            XCTAssertEqual(try asking.finish(serverBatch: answer.batch), close, "\(lng)")
        }
    }

    private let now: UInt64 = 1_700_000_000

    private func serverKey() throws -> Secret {
        let exchangeKey = Data([4, 0x19, 2, 0, 1]) + Data(repeating: 1, count: 80)
        return try petServerKeyNew(
            kC: Secret.fromBytes(kind: .serverExchangeKey, bytes: exchangeKey), day0: UInt32(now / 86_400))
    }

    private func chains(drewKey: Bool) throws -> Chains {
        let config = PetConfig(
            sideM: 1326, radiusM: 1000, marginM: 100, slotS: 600, canaries: 7, notAfterUnixS: now + 86_400,
            minIntervalS: 600, allowUnverified: true)
        return try petChains(
            pairKey: Secret.fromChannel(bytes: Data(repeating: 5, count: 32), drewKey: drewKey),
            pairId: Data(count: 16), config: config, nowUnixS: now, previous: nil)
    }
}
