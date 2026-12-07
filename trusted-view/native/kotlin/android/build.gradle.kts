// SPDX-License-Identifier: MIT OR Apache-2.0
plugins {
    id("com.android.library")
}

android {
    namespace = "trustedview.android"
    compileSdk = 37
    defaultConfig {
        minSdk = 28
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // The instrumented tests read the cases shared with the Swift package and the service.
    sourceSets["androidTest"].assets.srcDir(rootProject.projectDir.resolve("../vectors"))
}

dependencies {
    api(project(":core"))
    implementation("com.google.android.play:integrity:1.6.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
