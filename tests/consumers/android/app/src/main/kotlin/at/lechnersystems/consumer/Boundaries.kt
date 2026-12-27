// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package at.lechnersystems.consumer

import at.lechnersystems.libproximity.PetConfig
import at.lechnersystems.libproximity.Position
import at.lechnersystems.libproximity.Secret
import at.lechnersystems.libproximity.SecretKind
import at.lechnersystems.libproximity.gridSnap
import at.lechnersystems.libproximity.petChains
import at.lechnersystems.libproximity.petServerEval
import at.lechnersystems.libproximity.petServerKeyNew
import at.lechnersystems.libproximity.petServerStore

private const val NOW = 1_700_000_000UL

private val SQUARES = listOf(
    Triple(69.89978071231181, 17.986340543465374, "33WXT1457"),
    Triple(69.90873583617467, 17.987616718050944, "33WXT1358"),
    Triple(48.2, 11.999999999999998, "32UQU2142"),
    Triple(48.2, 12.0, "33UTP7842"),
    Triple(55.99999999999999, 4.1, "31UEC6805"),
    Triple(56.0, 4.1, "32VJH9417"),
    Triple(48.2, 15.0, "33UWP0038"),
)

private val CELLS = listOf(
    Triple(48.017867491001134, 0.24909118319534418, 2315485191L),
    Triple(48.017867491001134, 0.2490911832224582, 2315485192L),
    Triple(48.002382332133486, 0.24909118319534418, 2315485191L),
    Triple(48.002382332133486, 0.2490911832224582, 2315485192L),
    Triple(48.002382332133486, 0.0, 2315485183L),
    Triple(47.99999999999999, 16.4, 2302247422L),
    Triple(48.0, 16.4, 2315485710L),
    Triple(48.002382332133486, 179.96837986841754, 2315490963L),
    Triple(48.002382332133486, 179.96837986844466, 2315490964L),
    Triple(48.002382332133486, -180.0, 2315479403L),
)

private val SETTINGS = PetConfig(
    sideM = 1326u, radiusM = 1000u, marginM = 100u, slotS = 600u, canaries = 7u.toUByte(),
    notAfterUnixS = NOW + 86_400UL, minIntervalS = 600u, allowUnverified = true,
)

private fun chains(drewKey: Boolean) =
    petChains(Secret.fromChannel(ByteArray(32) { 5 }, drewKey), ByteArray(16), SETTINGS, NOW, null)

/**
 * Positions next to a boundary, from test-vectors/v2/boundaries.json (1 km squares, side length 1326 m), where the
 * last digit of the sin, cos and atan2 of Android could decide. A test on the build machine cannot show that.
 */
fun checkBoundaries() {
    for ((lat, lng, reference) in SQUARES) {
        check(gridSnap(lat, lng, 1000u) == reference) { "square at $lat $lng" }
    }
    val exchangeKey = byteArrayOf(4, 0x19, 2, 0, 1) + ByteArray(80) { 1 }
    val serverKey = petServerKeyNew(Secret.fromBytes(SecretKind.SERVER_EXCHANGE_KEY, exchangeKey), (NOW / 86_400UL).toUInt())
    for ((lat, lng, cell) in CELLS) {
        val chain = chains(true).respond
        chain.advance(1UL)
        chain.responderBatch(serverKey, Position(lat, lng), NOW)
        // The export of the chain holds the cell in bytes 57 to 60.
        val found = chain.export().slice(57..60).fold(0L) { all, byte -> all shl 8 or (byte.toLong() and 0xFF) }
        check(found == cell) { "cell at $lat $lng" }
    }
    // B stands in a merged cell at the edge of a strip, 1 micrometre from the next one. The first position of A
    // reaches that cell by 0.1 mm, the second one misses it by 3 mm.
    for ((lng, close) in listOf(0.26400390318108985 to true, 0.26400394520785 to false)) {
        val responding = chains(true).respond
        responding.advance(1UL)
        val state = petServerStore(
            serverKey, ByteArray(0),
            responding.responderBatch(serverKey, Position(48.002382332133486, 0.24909118319534418), NOW), NOW,
        )
        val asking = chains(false).ask
        asking.advance(1UL)
        val question = asking.initiatorBatch(serverKey, Position(48.002382332133486, lng), NOW)
        val answer = petServerEval(serverKey, state, question, NOW, 600u)
        check(asking.finish(answer.batch) == close) { "candidates at $lng" }
    }
}
