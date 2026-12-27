// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package at.lechnersystems.consumer

import android.app.Activity
import android.os.Bundle
import android.util.Log
import at.lechnersystems.libproximity.cellCenter
import at.lechnersystems.libproximity.gridSnap
import at.lechnersystems.libproximity.identityGenerate
import at.lechnersystems.libproximity.identityOwnDigits

/** Calls one function of layer 1 and one of layer 3, checks cells next to boundaries, and logs the result for check.sh. */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try {
            check(gridSnap(48.2082, 16.3738) == "33UXP04") { "layer 1" }
            check(cellCenter("33UXP04").lat in 48.2495..48.2496) { "cell centre" }
            val pair = identityGenerate()
            check(identityOwnDigits(pair.publicKey).length == 30) { "layer 3" }
            checkBoundaries()
            Log.i(TAG, "LP_OK")
        } catch (e: Throwable) {
            Log.e(TAG, "LP_FAIL", e)
        }
        finish()
    }

    private companion object {
        const val TAG = "LPConsumer"
    }
}
