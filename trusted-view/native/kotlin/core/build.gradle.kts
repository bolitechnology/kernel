// SPDX-License-Identifier: MIT OR Apache-2.0
plugins {
    kotlin("jvm")
}


dependencies {
    testImplementation(kotlin("test"))
}

kotlin { jvmToolchain(17) }

tasks.test {
    useJUnitPlatform()
    // The vectors file is shared with the Swift package and made by the service's TypeScript.
    systemProperty("trustedview.vectors", rootProject.projectDir.resolve("../vectors/view-vectors.json").canonicalPath)
}
