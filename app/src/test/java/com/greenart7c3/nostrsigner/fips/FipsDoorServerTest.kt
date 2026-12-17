package com.greenart7c3.nostrsigner.fips

import com.greenart7c3.nostrsigner.common.relays.LocalRelayServer
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.RelayUrlNormalizer
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class FipsDoorServerTest {
    private object SilentLogger : LocalRelayServer.Logger {
        override fun d(message: String) = Unit

        override fun i(message: String) = Unit

        override fun e(
            message: String,
            throwable: Throwable?,
        ) = Unit
    }

    private val signerKey = KeyPair()
    private val client = KeyPair()
    private val signer = signerKey.pubKey.toHexKey()
    private val paired = mutableSetOf(client.pubKey.toHexKey())
    private val door = FipsDoorServer(
        logger = SilentLogger,
        policy = FipsDoorPolicy(signerKeys = { setOf(signer) }, doorPairedSenders = { paired.toSet() }),
        approvedSenders = { setOf(client.pubKey.toHexKey()) },
        innerPath = INNER_PATH,
        pairedSenders = { paired.toSet() },
    )
    private val sockets = mutableListOf<Socket>()

    @Before
    fun start() {
        assertTrue(door.start(0))
    }

    @After
    fun stop() {
        sockets.forEach { runCatching { it.close() } }
        door.stop()
    }

    private fun meshClient(): Socket = upgraded(door.meshPort, "/")

    private fun open(port: Int): Socket = Socket(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port).also {
        it.soTimeout = 3_000
        sockets += it
    }

    private fun Socket.upgradeResponse(path: String): String {
        val head = "GET $path HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        getOutputStream().write(head.toByteArray())
        val bytes = ByteArrayOutputStream()
        while (!bytes.toString(Charsets.UTF_8).endsWith("\r\n\r\n")) {
            val read = getInputStream().read()
            if (read < 0) break
            bytes.write(read)
        }
        return bytes.toString(Charsets.UTF_8)
    }

    private fun upgraded(port: Int, path: String): Socket = open(port).also {
        assertTrue(it.upgradeResponse(path).startsWith("HTTP/1.1 101"))
    }

    private fun Socket.sendText(text: String) {
        val payload = text.toByteArray(Charsets.UTF_8)
        val mask = byteArrayOf(1, 2, 3, 4)
        val out = ByteArrayOutputStream()
        out.write(0x81)
        if (payload.size < 126) {
            out.write(0x80 or payload.size)
        } else {
            out.write(0x80 or 126)
            out.write(payload.size shr 8)
            out.write(payload.size and 0xFF)
        }
        out.write(mask)
        payload.forEachIndexed { i, b -> out.write(b.toInt() xor mask[i % 4].toInt()) }
        getOutputStream().write(out.toByteArray())
        getOutputStream().flush()
    }

    private fun Socket.nextText(): String? {
        val input = DataInputStream(getInputStream())
        val first = input.read()
        if (first < 0) return null
        val length = when (val short = input.readUnsignedByte() and 0x7F) {
            126 -> input.readUnsignedShort()
            127 -> input.readLong().toInt()
            else -> short
        }
        val payload = ByteArray(length)
        input.readFully(payload)
        return if (first and 0x0F == 1) payload.toString(Charsets.UTF_8) else nextText()
    }

    private fun Socket.isCut(): Boolean = try {
        sendText("[\"REQ\",\"probe\",{\"kinds\":[24133],\"#p\":[\"${client.pubKey.toHexKey()}\"]}]")
        generateSequence<String> { nextText() }.none { it.contains("EOSE") }
    } catch (_: SocketTimeoutException) {
        false
    } catch (_: IOException) {
        true
    }

    private fun freshRequest(from: KeyPair = client): String {
        val event: Event = NostrSignerInternal(from).signerSync.sign(TimeUtils.now(), 24133, arrayOf(arrayOf("p", signer)), java.util.UUID.randomUUID().toString())
        return "[\"EVENT\",${event.toJson()}]"
    }

    private fun Socket.proveWithAFreshRequest(from: KeyPair = client) {
        sendText(freshRequest(from))
        assertTrue(generateSequence<String> { nextText() }.first().startsWith("[\"OK\""))
    }

    @Test
    fun oneSenderKeepsOnlyItsTwoNewestProvenConnections() {
        val first = meshClient().apply { proveWithAFreshRequest() }
        val second = meshClient().apply { proveWithAFreshRequest() }
        val third = meshClient().apply { proveWithAFreshRequest() }
        assertTrue(first.isCut())
        assertFalse(second.isCut())
        assertFalse(third.isCut())
    }

    @Test
    fun aReplayedRequestLeavesTheConnectionUnprovenAndEvictable() {
        val request = freshRequest()
        val original = meshClient().apply {
            sendText(request)
            nextText()
        }
        val replays = List(FipsDoorServer.MAX_UNPROVEN + 1) {
            meshClient().apply {
                sendText(request)
                nextText()
            }
        }
        assertFalse(original.isCut())
        assertTrue(replays.first().isCut())
    }

    @Test
    fun theInnerSideTurnsAwayAnyoneWithoutTheDoorToken() {
        assertTrue(open(door.innerPort).upgradeResponse("/").startsWith("HTTP/1.1 404"))
        assertTrue(open(door.innerPort).upgradeResponse("/wrong").startsWith("HTTP/1.1 404"))
        assertFalse(upgraded(door.innerPort, INNER_PATH).isCut())
    }

    @Test
    fun localAppsHoldingInnerConnectionsCannotCutOffAmbersOwnLink() {
        val amber = upgraded(door.innerPort, INNER_PATH)
        repeat(3 * FipsDoorServer.MAX_INNER_WAITING) { open(door.innerPort) }
        repeat(FipsDoorServer.MAX_INNER) { open(door.innerPort).upgradeResponse("/") }
        assertFalse(amber.isCut())
        assertFalse(upgraded(door.innerPort, INNER_PATH).isCut())
    }

    @Test
    fun theDoorUrlKeepsItsTokenPathWhenNormalized() {
        val url = RelayUrlNormalizer.normalizeOrNull("ws://127.0.0.1:7788$INNER_PATH")
        assertEquals(INNER_PATH, java.net.URI(url!!.url).rawPath)
    }

    private fun Socket.subscribeToRepliesFor(key: String) {
        sendText("[\"REQ\",\"replies\",{\"kinds\":[24133],\"#p\":[\"$key\"]}]")
        assertTrue(generateSequence<String> { nextText() }.first().contains("EOSE"))
    }

    private fun Socket.receivesAReplyWithin(): Boolean = try {
        generateSequence<String> { nextText() }.any { it.startsWith("[\"EVENT\",\"replies\"") }
    } catch (_: SocketTimeoutException) {
        false
    }

    private fun publishReplyTo(key: String) {
        val reply: Event = NostrSignerInternal(signerKey).signerSync.sign(TimeUtils.now(), 24133, arrayOf(arrayOf("p", key)), java.util.UUID.randomUUID().toString())
        upgraded(door.innerPort, INNER_PATH).apply {
            sendText("[\"EVENT\",${reply.toJson()}]")
            assertTrue(generateSequence<String> { nextText() }.first().startsWith("[\"OK\""))
        }
    }

    @Test
    fun aMeshStrangerSubscribedToAClientsRepliesGetsNoneOfThem() {
        val clientKey = client.pubKey.toHexKey()
        val stranger = meshClient().apply { subscribeToRepliesFor(clientKey) }
        val owner = meshClient().apply {
            proveWithAFreshRequest()
            subscribeToRepliesFor(clientKey)
        }
        publishReplyTo(clientKey)
        assertTrue(owner.receivesAReplyWithin())
        assertFalse(stranger.receivesAReplyWithin())
        assertFalse(meshClient().apply { subscribeToRepliesFor(clientKey) }.receivesAReplyWithin())
    }

    @Test
    fun aClientThatPassedTheConnectSecretIsNotEvictedWhilePairing() {
        paired.clear()
        val pairing = meshClient().apply { proveWithAFreshRequest() }
        door.vouchFor(client.pubKey.toHexKey())
        repeat(2 * FipsDoorServer.MAX_UNPROVEN) { meshClient().apply { proveWithAFreshRequest(KeyPair()) } }
        assertFalse(pairing.isCut())
    }

    @Test
    fun strangersThatSentNothingAreEvictedBeforeAClientThatSignedARequest() {
        paired.clear()
        val signedIn = meshClient().apply { proveWithAFreshRequest() }
        repeat(2 * FipsDoorServer.MAX_UNPROVEN) { meshClient() }
        assertFalse(signedIn.isCut())
    }

    private companion object {
        const val INNER_PATH = "/0123456789abcdef0123456789abcdef"
    }
}
