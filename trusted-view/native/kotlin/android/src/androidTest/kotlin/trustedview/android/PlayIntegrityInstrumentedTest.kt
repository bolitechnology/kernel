// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.android.gms.tasks.Tasks
import com.google.android.play.core.integrity.StandardIntegrityException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

/**
 * The call path only. There is no Google Cloud project linked to this test app, so no verdict can come back; the
 * test records what the library returns and requires it to be a documented error, not a crash or a hang.
 */
@RunWith(AndroidJUnit4::class)
class PlayIntegrityInstrumentedTest {
    @Test fun requestHashIsTheSha256OfTheRequestBytes() {
        val pi = PlayIntegrity(InstrumentationRegistry.getInstrumentation().context, 1L)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", pi.requestHash("abc".toByteArray()))
    }

    @Test fun prepareWithoutALinkedProjectEndsInADocumentedError() {
        // 1 is not a project of ours; nothing is created or linked.
        val pi = PlayIntegrity(InstrumentationRegistry.getInstrumentation().context, 1L)
        val outcome = try {
            val provider = Tasks.await(pi.prepare(), 90, TimeUnit.SECONDS)
            val token = Tasks.await(pi.requestToken(provider, "request".toByteArray()), 90, TimeUnit.SECONDS)
            "token length ${token.token().length}"
        } catch (e: ExecutionException) {
            val c = e.cause
            if (c is StandardIntegrityException) "StandardIntegrityException errorCode=${c.errorCode} message=${c.message}" else "other ${c?.javaClass?.name}: ${c?.message}"
        }
        Recorded.write("play-integrity.txt", outcome + "\n")
        assertTrue(outcome, outcome.startsWith("StandardIntegrityException errorCode=-") || outcome.startsWith("token length"))
    }
}
