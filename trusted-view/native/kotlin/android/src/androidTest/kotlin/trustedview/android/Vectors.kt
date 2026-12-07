// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview.android

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import trustedview.DecisionSigner
import trustedview.JsonParser
import trustedview.JsonValue
import trustedview.PublicKeyRecord
import trustedview.ViewRequest
import trustedview.ViewSession
import java.io.File

/** The shared cases (native/vectors/view-vectors.json), packaged as a test asset. */
internal object Vectors {
    val root: JsonValue by lazy {
        JsonParser.parse(InstrumentationRegistry.getInstrumentation().context.assets.open("view-vectors.json").use { it.readBytes().toString(Charsets.UTF_8) })
    }
    val keys: List<PublicKeyRecord> get() = (root["keys"] as JsonValue.Arr).v.mapNotNull(PublicKeyRecord::from)
    val cases: List<JsonValue> get() = (root["cases"] as JsonValue.Arr).v

    fun session(name: String, signer: DecisionSigner, nonce: String = "n-123"): ViewSession {
        val c = cases.first { it["name"]?.string == name }
        return ViewSession(ViewRequest(nonce, c["descriptor"] ?: root["descriptor"]!!, c["receipt"]!!, c["transaction"]!!), keys, signer)
    }
}

/** Files the test run leaves for the host: Gradle copies this directory off the device after a connected test. */
internal object Recorded {
    fun write(name: String, text: String) {
        val dir = InstrumentationRegistry.getArguments().getString("additionalTestOutputDir") ?: return
        File(dir).mkdirs()
        File(dir, name).writeText(text)
    }

    fun device(): String =
        "{\"api_level\":${Build.VERSION.SDK_INT},\"release\":${q(Build.VERSION.RELEASE)},\"fingerprint\":${q(Build.FINGERPRINT)},\"model\":${q(Build.MODEL)},\"hardware\":${q(Build.HARDWARE)}}"

    fun q(s: String): String = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
}
