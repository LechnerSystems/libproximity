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
// With -PprebuiltAar=<file>, publish uploads that AAR instead of building one: the release publishes the
// file whose checksum it signed.

plugins {
    id("com.android.library") version "9.5.3"
    `maven-publish`
}

android {
    namespace = "at.lechnersystems.libproximity"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        // Keep rules for the apps that shrink with R8: JNA and the generated binding load by reflection.
        consumerProguardFiles("consumer-rules.pro")
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

// Runtime dependencies, used by the build and by the POM of a prebuilt AAR.
val runtimeDependencies = listOf(
    // The generated Kotlin code calls the native library through JNA.
    "net.java.dev.jna:jna:5.19.1@aar",
)

dependencies {
    runtimeDependencies.forEach { implementation(it) }
}

val prebuiltAar = providers.gradleProperty("prebuiltAar").orNull

val prebuiltSourcesJar = tasks.register<Jar>("prebuiltSourcesJar") {
    archiveClassifier.set("sources")
    from("src/main/kotlin")
}

// Maven Central requires a Javadoc JAR and accepts a placeholder with a README. The Kotlin code is generated
// and documented there.
val prebuiltJavadocJar = tasks.register<Jar>("prebuiltJavadocJar") {
    archiveClassifier.set("javadoc")
    from("../../README.md")
}

publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = "at.lechner-systems"
            artifactId = "libproximity"
            version = providers.gradleProperty("libVersion").get()
            // Maven Central rejects a POM without these.
            pom {
                name.set("libproximity")
                description.set(
                    "Location and proximity features that resist tracking: fixed grid, distance bands, limits, " +
                        "private proximity test",
                )
                url.set("https://github.com/LechnerSystems/libproximity")
                licenses {
                    license {
                        name.set("Mozilla Public License, version 2.0")
                        url.set("https://mozilla.org/MPL/2.0/")
                    }
                }
                developers {
                    developer {
                        name.set("Julian Lechner")
                        url.set("https://github.com/FrauJulian")
                    }
                }
                scm {
                    connection.set("scm:git:https://github.com/LechnerSystems/libproximity.git")
                    developerConnection.set("scm:git:https://github.com/LechnerSystems/libproximity.git")
                    url.set("https://github.com/LechnerSystems/libproximity")
                }
            }
            if (prebuiltAar == null) {
                afterEvaluate {
                    from(components["release"])
                }
            } else {
                artifact(file(prebuiltAar)) {
                    extension = "aar"
                }
                artifact(prebuiltSourcesJar)
                artifact(prebuiltJavadocJar)
                pom {
                    packaging = "aar"
                    withXml {
                        val list = asNode().appendNode("dependencies")
                        runtimeDependencies.forEach { coordinates ->
                            val (group, name, versionAndType) = coordinates.split(":")
                            val dependency = list.appendNode("dependency")
                            dependency.appendNode("groupId", group)
                            dependency.appendNode("artifactId", name)
                            dependency.appendNode("version", versionAndType.substringBefore("@"))
                            if ("@" in versionAndType) {
                                dependency.appendNode("type", versionAndType.substringAfter("@"))
                            }
                            dependency.appendNode("scope", "runtime")
                        }
                    }
                }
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
