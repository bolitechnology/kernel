// SPDX-License-Identifier: MIT OR Apache-2.0
package trustedview.android

import android.content.Context
import trustedview.Canonical
import com.google.android.gms.tasks.Task
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager

/**
 * Requests a Play Integrity token bound to the bytes of a request. The token goes to the relying service, which
 * checks the decoded verdict (attest/src/play-integrity.ts). Play Integrity is a signal, not a proof. Compiles against
 * the Play Integrity library; never run on a device in this project's tests.
 */
class PlayIntegrity(context: Context, private val cloudProjectNumber: Long) {
    private val manager = IntegrityManagerFactory.createStandard(context)

    /** Warms up a provider; call once, early. */
    fun prepare(): Task<StandardIntegrityManager.StandardIntegrityTokenProvider> =
        manager.prepareIntegrityToken(StandardIntegrityManager.PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(cloudProjectNumber).build())

    /** The request hash the server must expect: lower-case hex SHA-256 of the request bytes. */
    fun requestHash(requestBytes: ByteArray): String = Canonical.sha256Hex(requestBytes)

    fun requestToken(provider: StandardIntegrityManager.StandardIntegrityTokenProvider, requestBytes: ByteArray): Task<StandardIntegrityManager.StandardIntegrityToken> =
        provider.request(StandardIntegrityManager.StandardIntegrityTokenRequest.builder().setRequestHash(requestHash(requestBytes)).build())
}
