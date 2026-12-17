package com.greenart7c3.nostrsigner.fips

import com.greenart7c3.nostrsigner.common.relays.LocalRelayServer
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import org.junit.After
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
    private val door = FipsDoorServer(
        logger = SilentLogger,
        policy = FipsDoorPolicy(signerKeys = { setOf(signer) }, doorPairedSenders = { setOf(client.pubKey.toHexKey()) }),
        approvedSenders = { setOf(client.pubKey.toHexKey()) },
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

    private fun meshClient(): Socket {
        val socket = Socket(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), door.meshPort)
        socket.soTimeout = 3_000
        sockets += socket
        val head = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        socket.getOutputStream().write(head.toByteArray())
        val bytes = ByteArrayOutputStream()
        while (!bytes.toString(Charsets.UTF_8).endsWith("\r\n\r\n")) bytes.write(socket.getInputStream().read())
        assertTrue(bytes.toString(Charsets.UTF_8).startsWith("HTTP/1.1 101"))
        return socket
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

    private fun freshRequest(): String {
        val event: Event = NostrSignerInternal(client).signerSync.sign(TimeUtils.now(), 24133, arrayOf(arrayOf("p", signer)), java.util.UUID.randomUUID().toString())
        return "[\"EVENT\",${event.toJson()}]"
    }

    private fun Socket.proveWithAFreshRequest() {
        sendText(freshRequest())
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
}
