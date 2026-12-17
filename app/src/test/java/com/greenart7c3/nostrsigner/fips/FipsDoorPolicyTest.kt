package com.greenart7c3.nostrsigner.fips

import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FipsDoorPolicyTest {
    private val signerKey = KeyPair()
    private val client = KeyPair()
    private val stranger = KeyPair()
    private val signer = signerKey.pubKey.toHexKey()
    private val policy = FipsDoorPolicy(
        signerKeys = { setOf(signer) },
        pairedSenders = { setOf(client.pubKey.toHexKey()) },
    )

    private fun event(from: KeyPair, kind: Int, to: String): Event = NostrSignerInternal(from).signerSync.sign(TimeUtils.now(), kind, arrayOf(arrayOf("p", to)), "x")

    private fun eventCommand(event: Event) = "[\"EVENT\",${event.toJson()}]"

    @Test
    fun aPairedClientRequestPassesAndProvesTheConnection() {
        val verdict = policy.judgeMeshCommand(eventCommand(event(client, 24133, signer)))
        assertEquals(FipsDoorVerdict.Pass(client.pubKey.toHexKey()), verdict)
    }

    @Test
    fun aStrangerRequestToTheSignerPassesWithoutProof() {
        val verdict = policy.judgeMeshCommand(eventCommand(event(stranger, 24133, signer)))
        assertEquals(FipsDoorVerdict.Pass(null), verdict)
    }

    @Test
    fun otherKindsAndOtherRecipientsAreRefused() {
        assertTrue(policy.judgeMeshCommand(eventCommand(event(client, 1, signer))) is FipsDoorVerdict.Refuse)
        assertTrue(policy.judgeMeshCommand(eventCommand(event(client, 24133, stranger.pubKey.toHexKey()))) is FipsDoorVerdict.Refuse)
    }

    @Test
    fun aMeshClientMaySubscribeOnlyToRepliesForItsOwnKey() {
        val own = client.pubKey.toHexKey()
        assertEquals(FipsDoorVerdict.Pass(null), policy.judgeMeshCommand("[\"REQ\",\"s\",{\"kinds\":[24133],\"#p\":[\"$own\"],\"since\":1}]"))
        assertTrue(policy.judgeMeshCommand("[\"REQ\",\"s\",{\"kinds\":[24133],\"#p\":[\"$signer\"]}]") is FipsDoorVerdict.Refuse)
        assertTrue(policy.judgeMeshCommand("[\"REQ\",\"s\",{\"kinds\":[24133]}]") is FipsDoorVerdict.Refuse)
        assertTrue(policy.judgeMeshCommand("[\"REQ\",\"s\",{\"kinds\":[1,24133],\"#p\":[\"$own\"]}]") is FipsDoorVerdict.Refuse)
        assertTrue(policy.judgeMeshCommand("[\"REQ\",\"s\",{}]") is FipsDoorVerdict.Refuse)
    }

    @Test
    fun otherCommandsAndHugeMessagesAreRefused() {
        assertTrue(policy.judgeMeshCommand("[\"AUTH\",{}]") is FipsDoorVerdict.Refuse)
        val huge = policy.judgeMeshCommand("[\"EVENT\",\"" + "a".repeat(FipsDoorPolicy.MAX_MESH_MESSAGE_CHARS) + "\"]")
        assertEquals(true, (huge as FipsDoorVerdict.Refuse).closeConnection)
    }

    @Test
    fun malformedInputIsLeftToTheRelayHandler() {
        assertEquals(FipsDoorVerdict.Pass(null), policy.judgeMeshCommand("not json"))
        assertNull((policy.judgeMeshCommand("[\"CLOSE\",\"s\"]") as FipsDoorVerdict.Pass).provenSender)
    }
}
