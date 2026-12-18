// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Uses the packed NuGet package as an app does: restored from a folder, native library from runtimes/<rid>/native.
using LibProximity;

var cell = Grid.Default().Snap(48.2082, 16.3738);
if (cell.Reference != "33UXP04")
{
    throw new InvalidOperationException($"layer 1 gave {cell.Reference}");
}

// Layer 3 sits in the same native library.
var pair = Identity.Generate();
using var secret = pair.SecretKey;
if (Identity.OwnDigits(pair.PublicKey).Length != 30)
{
    throw new InvalidOperationException("layer 3 gave unexpected digits");
}

Console.WriteLine($"ok {cell.Reference}");