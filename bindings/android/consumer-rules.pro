# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# JNA reads the fields and methods of the generated structs and callbacks by reflection.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class at.lechnersystems.libproximity.** { *; }
-dontwarn java.awt.**
