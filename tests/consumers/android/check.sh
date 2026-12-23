#!/bin/sh
# Copyright (c) 2026 Julian Lechner
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Installs the release APK on the running emulator, starts it and waits for the result the app logs.
#   sh tests/consumers/android/check.sh <apk>
set -eu

adb install -r "$1"
adb logcat -c
# Without -W: it waits until the activity is drawn, and this one finishes in onCreate.
adb shell am start -n at.lechnersystems.consumer/.MainActivity
for _ in $(seq 1 30); do
  if adb logcat -d -s LPConsumer:E | grep -q LP_FAIL; then
    adb logcat -d -s LPConsumer:E
    exit 1
  fi
  if adb logcat -d -s LPConsumer:I | grep -q LP_OK; then
    echo "The app called the library."
    exit 0
  fi
  sleep 1
done
# No result: the app crashed before it logged, for example on a class that R8 removed.
adb logcat -d | tail -n 80
exit 1
