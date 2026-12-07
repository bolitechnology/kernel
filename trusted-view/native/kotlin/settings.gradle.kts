// SPDX-License-Identifier: MIT OR Apache-2.0
pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}
dependencyResolutionManagement {
    repositories { google(); mavenCentral() }
}
rootProject.name = "trusted-view"
include(":core")
// The Android module needs the Android SDK; it is included only when ANDROID_HOME is set or -PwithAndroid is given.
if (System.getenv("ANDROID_HOME") != null || providers.gradleProperty("withAndroid").isPresent) include(":android")
