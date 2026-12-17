package com.greenart7c3.nostrsigner.fips

import com.greenart7c3.nostrsigner.common.AmberJson
import com.greenart7c3.nostrsigner.common.asJsonArrayOrNull
import com.greenart7c3.nostrsigner.common.asJsonObjectOrNull
import com.greenart7c3.nostrsigner.common.relays.LocalRelayCommandHandler
import com.greenart7c3.nostrsigner.common.relays.LocalRelayEventStore
import com.greenart7c3.nostrsigner.common.relays.LocalRelayHandshakeResult
import com.greenart7c3.nostrsigner.common.relays.LocalRelayLimiters
import com.greenart7c3.nostrsigner.common.relays.LocalRelayProtocolError
import com.greenart7c3.nostrsigner.common.relays.LocalRelayServer
import com.greenart7c3.nostrsigner.common.relays.LocalRelayStoredEvent
import com.greenart7c3.nostrsigner.common.relays.LocalRelayWire
import com.greenart7c3.nostrsigner.common.stringValueOrNull
import java.io.BufferedOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

enum class FipsDoorSide { INNER, MESH }

class FipsDoorServer(
    private val logger: LocalRelayServer.Logger,
    private val policy: FipsDoorPolicy,
    private val approvedSenders: () -> Set<String>,
    private val innerPath: String,
    private val pairedSenders: () -> Set<String> = { emptySet() },
    private val nowMs: () -> Long = System::currentTimeMillis,
    private val tagThread: () -> Unit = {},
) {
    @Volatile
    var innerPort: Int = 0
        private set

    @Volatile
    var meshPort: Int = 0
        private set

    private var inner: ServerSocket? = null
    private var mesh: ServerSocket? = null
    private val connections = ConcurrentHashMap<Long, DoorConnection>()
    private val connectionSeq = AtomicLong()
    private val store = LocalRelayEventStore()
    private val limiters = LocalRelayLimiters()
    private val admitLock = Any()
    private val vouchedClients = ConcurrentHashMap<String, Long>()

    @Volatile
    private var running = false

    @Synchronized
    fun start(innerRequestedPort: Int): Boolean {
        if (running) return true
        return try {
            tagThread()
            val innerSocket = ServerSocket(innerRequestedPort, BACKLOG, LOOPBACK)
            val meshSocket = try {
                ServerSocket(0, BACKLOG, LOOPBACK)
            } catch (e: IOException) {
                runCatching { innerSocket.close() }
                throw e
            }
            inner = innerSocket
            mesh = meshSocket
            innerPort = innerSocket.localPort
            meshPort = meshSocket.localPort
            running = true
            acceptOn(innerSocket, FipsDoorSide.INNER)
            acceptOn(meshSocket, FipsDoorSide.MESH)
            startSweeper()
            logger.i("FIPS door: Amber on 127.0.0.1:$innerPort, mesh side on 127.0.0.1:$meshPort")
            true
        } catch (e: IOException) {
            logger.e("FIPS door could not listen on port $innerRequestedPort", e)
            false
        }
    }

    @Synchronized
    fun stop() {
        running = false
        listOfNotNull(inner, mesh).forEach { runCatching { it.close() } }
        inner = null
        mesh = null
        innerPort = 0
        meshPort = 0
        connections.values.forEach { it.close() }
        connections.clear()
        synchronized(store) { store.clear() }
    }

    private fun acceptOn(socket: ServerSocket, side: FipsDoorSide) {
        Thread({
            tagThread()
            acceptLoop(socket, side)
        }, "FipsDoor-accept-$side").apply { isDaemon = true }.start()
    }

    private fun acceptLoop(socket: ServerSocket, side: FipsDoorSide) {
        while (!socket.isClosed) {
            val client = try {
                socket.accept()
            } catch (_: IOException) {
                return
            }
            val connection = DoorConnection(connectionSeq.incrementAndGet(), client, side, nowMs())
            if (!admit(connection)) {
                runCatching { client.close() }
                continue
            }
            Thread({
                tagThread()
                try {
                    connection.serve()
                } finally {
                    connections.remove(connection.id)
                }
            }, "FipsDoor-$side-${connection.id}").apply { isDaemon = true }.start()
        }
    }

    private fun admit(connection: DoorConnection): Boolean = synchronized(admitLock) {
        if (!running) return false
        val sameSide = connections.values.filter { it.side == connection.side }
        val admitted = when (connection.side) {
            FipsDoorSide.INNER -> makeRoomForInnerConnectionAwaitingItsHandshake(sameSide)
            FipsDoorSide.MESH -> makeRoomForUnprovenMeshConnection(sameSide)
        }
        if (admitted) connections[connection.id] = connection else logger.d("FIPS door full on the ${connection.side} side; refused one")
        admitted
    }

    private fun makeRoomForInnerConnectionAwaitingItsHandshake(inner: List<DoorConnection>): Boolean {
        val waiting = inner.filter { !it.holdsDoorToken }.sortedBy { it.openedAtMs }
        waiting.take(maxOf(0, waiting.size - (MAX_INNER_WAITING - 1))).forEach(::drop)
        return true
    }

    private fun seatInnerConnectionHoldingTheDoorToken(connection: DoorConnection) = synchronized(admitLock) {
        val seated = connections.values.filter { it.side == FipsDoorSide.INNER && it.holdsDoorToken }.sortedBy { it.openedAtMs }
        seated.take(maxOf(0, seated.size - (MAX_INNER - 1))).forEach(::drop)
        connection.holdsDoorToken = true
    }

    private fun drop(connection: DoorConnection) {
        connection.close()
        connections.remove(connection.id)
    }

    private fun makeRoomForUnprovenMeshConnection(mesh: List<DoorConnection>): Boolean {
        val unproven = mesh.filter { !it.proven }.sortedWith(compareBy<DoorConnection> { it.holdsAClientKey }.thenBy { it.openedAtMs })
        if (unproven.size >= MAX_UNPROVEN) {
            drop(unproven.first())
            return true
        }
        return mesh.size < MAX_MESH
    }

    fun vouchFor(clientKey: String) {
        val now = nowMs()
        vouchedClients.entries.removeIf { it.value < now - VOUCH_LIFETIME_MS }
        if (vouchedClients.size >= MAX_VOUCHED) return
        vouchedClients[clientKey] = now
        connections.values.filter { it.side == FipsDoorSide.MESH && clientKey in it.clientKeys }.forEach { proveAs(it, clientKey) }
    }

    private fun isVouched(clientKey: String): Boolean = vouchedClients[clientKey]?.let { it >= nowMs() - VOUCH_LIFETIME_MS } == true

    private fun demoteConnectionsNoLongerPaired() {
        val paired = pairedSenders()
        connections.values.filter { it.side == FipsDoorSide.MESH }.forEach { connection ->
            val sender = connection.provenSender ?: return@forEach
            if (sender !in paired && !isVouched(sender)) connection.provenSender = null
        }
    }

    private fun proveAs(connection: DoorConnection, sender: String) = synchronized(admitLock) {
        if (connection.provenSender == sender) return@synchronized
        val sameSender = connections.values
            .filter { it.side == FipsDoorSide.MESH && it.provenSender == sender && it.id != connection.id }
            .sortedBy { it.provenAtMs }
        sameSender.take(maxOf(0, sameSender.size - (MAX_PROVEN_PER_SENDER - 1))).forEach(::drop)
        connection.provenAtMs = nowMs()
        connection.provenSender = sender
    }

    private fun startSweeper() {
        Thread({
            while (running) {
                runCatching { Thread.sleep(SWEEP_INTERVAL_MS) }
                demoteConnectionsNoLongerPaired()
                closeUnprovenMeshConnectionsPastTheirTime()
            }
        }, "FipsDoor-sweeper").apply { isDaemon = true }.start()
    }

    private fun closeUnprovenMeshConnectionsPastTheirTime() {
        val cutoff = nowMs() - UNPROVEN_LIFETIME_MS
        connections.values.filter { it.side == FipsDoorSide.MESH && !it.proven && it.lastProvenOrOpenedAtMs < cutoff }.forEach(::drop)
    }

    private fun deliverToAll(event: LocalRelayStoredEvent) {
        connections.values.forEach { it.maybeDeliver(event) }
    }

    private inner class DoorConnection(
        val id: Long,
        private val socket: Socket,
        val side: FipsDoorSide,
        val openedAtMs: Long,
    ) {
        private val writeLock = Any()
        private var output: BufferedOutputStream? = null

        @Volatile
        var provenSender: String? = null

        @Volatile
        var holdsDoorToken: Boolean = false

        val clientKeys: MutableSet<String> = ConcurrentHashMap.newKeySet()

        val holdsAClientKey: Boolean get() = clientKeys.isNotEmpty()

        val lastProvenOrOpenedAtMs: Long get() = maxOf(openedAtMs, provenAtMs)

        val proven: Boolean get() = provenSender != null

        @Volatile
        var provenAtMs: Long = 0

        @Volatile
        private var closed = false

        private val commands = LocalRelayCommandHandler(
            connectionId = id,
            store = store,
            limiters = limiters,
            approvedSenders = approvedSenders,
            send = ::send,
            close = ::close,
            onNewEvent = ::deliverToAll,
        )

        fun serve() {
            try {
                runCatching { socket.tcpNoDelay = true }
                socket.soTimeout = HANDSHAKE_TIMEOUT_MS
                val input = socket.getInputStream().buffered()
                output = BufferedOutputStream(socket.getOutputStream(), OUTPUT_BUFFER_BYTES)
                if (!handshake(input)) return
                socket.soTimeout = 0
                while (!closed) {
                    val text = LocalRelayWire.nextTextMessageUntilClose(
                        input = input,
                        onPing = { payload -> sendFrame(LocalRelayWire.OP_PONG, payload) },
                        onClose = { sendFrame(LocalRelayWire.OP_CLOSE, ByteArray(0)) },
                    ) ?: return
                    handle(text)
                }
            } catch (e: LocalRelayProtocolError) {
                logger.d("FIPS door #$id protocol error: ${e.message}")
            } catch (_: EOFException) {
            } catch (e: IOException) {
                if (!closed) logger.d("FIPS door #$id closed: ${e.message}")
            } finally {
                close()
            }
        }

        private fun handle(text: String) {
            if (side == FipsDoorSide.INNER) {
                commands.handleCommand(text)
                return
            }
            when (val verdict = policy.judgeMeshCommand(text)) {
                is FipsDoorVerdict.Refuse -> {
                    send(verdict.reply)
                    if (verdict.closeConnection) close()
                }

                is FipsDoorVerdict.Pass -> {
                    verdict.keyHolder?.let(clientKeys::add)
                    val sender = verdict.provenSender ?: verdict.keyHolder?.takeIf(::isVouched)
                    sender?.let { proveAs(this, it) }
                    commands.handleCommand(text)
                }
            }
        }

        fun maybeDeliver(event: LocalRelayStoredEvent) {
            if (!closed) commands.maybeDeliver(event)
        }

        fun close() {
            if (closed) return
            closed = true
            synchronized(writeLock) {
                runCatching { output?.flush() }
                output = null
            }
            runCatching { socket.close() }
        }

        private fun handshake(input: java.io.InputStream): Boolean = when (val result = LocalRelayWire.processHandshake(input)) {
            is LocalRelayHandshakeResult.Accepted -> acceptHandshake(result)

            is LocalRelayHandshakeResult.RespondAndClose -> {
                sendRaw(result.response)
                false
            }

            LocalRelayHandshakeResult.Closed -> false
        }

        private fun acceptHandshake(result: LocalRelayHandshakeResult.Accepted): Boolean {
            if (side == FipsDoorSide.INNER) {
                if (!MessageDigest.isEqual(result.path.toByteArray(), innerPath.toByteArray())) {
                    sendRaw(NOT_FOUND)
                    return false
                }
                seatInnerConnectionHoldingTheDoorToken(this)
            }
            sendRaw(result.response)
            return true
        }

        private fun sendRaw(text: String) = synchronized(writeLock) {
            output?.write(text.toByteArray(Charsets.UTF_8))
            output?.flush()
        }

        private fun send(message: String) {
            if (side == FipsDoorSide.MESH && !replyIsForAKeyThisConnectionHolds(message)) return
            sendFrame(LocalRelayWire.OP_TEXT, message.toByteArray(Charsets.UTF_8))
        }

        private fun replyIsForAKeyThisConnectionHolds(message: String): Boolean {
            if (!message.startsWith("[\"EVENT\"")) return true
            val event = runCatching { AmberJson.parse(message).asJsonArrayOrNull()?.getOrNull(2).asJsonObjectOrNull() }.getOrNull() ?: return false
            val tags = event["tags"].asJsonArrayOrNull() ?: return false
            return tags.any { tag ->
                val parts = tag.asJsonArrayOrNull() ?: return@any false
                parts.size > 1 && parts[0].stringValueOrNull() == "p" && parts[1].stringValueOrNull() in clientKeys
            }
        }

        private fun sendFrame(opcode: Int, payload: ByteArray) {
            synchronized(writeLock) {
                val out = output ?: return
                runCatching { LocalRelayWire.writeFrame(out, opcode, payload) }.onFailure { close() }
            }
        }
    }

    companion object {
        const val MAX_INNER = 8
        const val MAX_INNER_WAITING = 16
        const val HANDSHAKE_TIMEOUT_MS = 5_000
        private const val NOT_FOUND = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        const val MAX_MESH = 32
        const val MAX_UNPROVEN = 8
        const val MAX_PROVEN_PER_SENDER = 2
        const val VOUCH_LIFETIME_MS = 10 * 60_000L
        private const val MAX_VOUCHED = 64
        const val UNPROVEN_LIFETIME_MS = 120_000L
        private const val SWEEP_INTERVAL_MS = 5_000L
        private const val BACKLOG = 16
        private const val OUTPUT_BUFFER_BYTES = 16 * 1024
        private val LOOPBACK: InetAddress = InetAddress.getByAddress("localhost", byteArrayOf(127, 0, 0, 1))
    }
}
