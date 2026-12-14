// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Android library (AAR) of libproximity.
//
// The build does not compile Rust. CI puts the inputs in place first:
//   src/main/jniLibs/<abi>/libproximity_uniffi.so   from cargo-ndk
//   src/main/kotlin/                                from uniffi-bindgen
// Then: gradle assembleRelease -PlibVersion=<version>, or publish to publish to GitHub Packages.

plugins {
    id("com.android.library") version "9.5.3"
    `maven-publish`
}

android {
    namespace = "at.lechnersystems.libproximity"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

dependencies {
    // The generated Kotlin code calls the native library through JNA.
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    // The generated code marks the parts that need a newer Android version with @RequiresApi.
    implementation("androidx.annotation:annotation:1.11.0")
}

publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = "at.lechner-systems"
            artifactId = "libproximity"
            version = providers.gradleProperty("libVersion").get()
            afterEvaluate {
                from(components["release"])
            }
        }
    }
    repositories {
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/lechnersystems/libproximity")
            credentials {
                username = System.getenv("GITHUB_ACTOR")
                password = System.getenv("GITHUB_TOKEN")
            }
        }
    }
}
