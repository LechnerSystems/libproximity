// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// An app that uses the AAR the way a user does: a release build shrunk by R8, running on API 24. CI puts the AAR
// into libs/ first. The AAR carries the R8 rules (consumer-rules.pro); this app adds none of its own.
plugins {
    id("com.android.application") version "9.5.3"
}

android {
    namespace = "at.lechnersystems.consumer"
    compileSdk = 36

    defaultConfig {
        applicationId = "at.lechnersystems.consumer"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "1"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            // The emulator only installs a signed APK. The debug key is enough for a test.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}

dependencies {
    implementation(files("libs/libproximity-release.aar"))
    // The POM of the AAR names it, a plain file dependency does not.
    implementation("net.java.dev.jna:jna:5.19.1@aar")
}
