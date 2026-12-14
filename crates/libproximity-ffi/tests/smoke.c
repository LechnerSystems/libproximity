/* Copyright (c) 2026 Julian Lechner
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/* Checks that the header matches the library: cc smoke.c -I../include -L<target dir> -lproximity */
#include <stdio.h>
#include <string.h>

#include "libproximity.h"

int main(void) {
    lp_buffer a = {0}, b = {0};
    if (lp_grid_snap(10000, 48.2082, 16.3738, &a) != 0 || lp_grid_snap(10000, 47.0707, 15.4395, &b) != 0) return 1;
    if (strcmp((const char *)a.ptr, "33UXP04") != 0) return 2;

    const uint32_t limits[] = {10000, 25000, 50000, 100000};
    uint8_t band = 0;
    if (lp_bands_between(limits, 4, (const char *)a.ptr, (const char *)b.ptr, &band) != 0 || band != 4) return 3;
    if (lp_grid_snap(10000, 91.0, 0.0, &a) != 1) return 4;

    lp_buffer pub = {0}, exported = {0};
    lp_secret *sec = NULL, *again = NULL;
    if (lp_kem_keypair(&pub, &sec) != 0 || pub.len != 1668) return 5;
    /* A secret leaves the library only through an export, and the export can be loaded again. */
    if (lp_secret_export(sec, &exported) != 0) return 6;
    if (lp_secret_import(LP_SECRET_KEM, exported.ptr, exported.len, &again) != 0) return 7;
    if (lp_secret_import(LP_SECRET_IDENTITY, exported.ptr, exported.len, &again) == 0) return 8;

    lp_buffer_free(a);
    lp_buffer_free(b);
    lp_buffer_free(pub);
    lp_buffer_free(exported);
    lp_secret_free(sec);
    lp_secret_free(again);
    puts("ok");
    return 0;
}
