package com.greenart7c3.nostrsigner.fips

import android.content.Context
import android.net.TrafficStats
import com.greenart7c3.nostrsigner.AmberLog
import com.greenart7c3.nostrsigner.BuildConfig
import com.greenart7c3.nostrsigner.BuildFlavorChecker
import com.greenart7c3.nostrsigner.SavedAccounts
import com.greenart7c3.nostrsigner.common.relays.LocalRelayServer
import com.greenart7c3.nostrsigner.data.AccountRepository
import com.greenart7c3.nostrsigner.data.RelayClient
import com.greenart7c3.nostrsigner.service.LocalKeyAccountIndex
import com.greenart7c3.nostrsigner.service.approvedRelaySenders
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.NormalizedRelayUrl
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.RelayUrlNormalizer
import com.vitorpamplona.quartz.nip19Bech32.bech32.bechToBytes
import com.vitorpamplona.quartz.utils.TimeUtils
import java.io.File
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class FipsBunkerProblem { UNAVAILABLE, DOOR_PORT_IN_USE, NODE_FAILED, NODE_KEY_CLASH }

data class FipsBunkerState(
    val enabled: Boolean = false,
    val running: Boolean = false,
    val nodeNpub: String? = null,
    val problem: FipsBunkerProblem? = null,
    val meet: FipsMeetStatus? = null,
)

class FipsBunker(
    private val appContext: Context,
    private val accountRepository: AccountRepository,
    private val relayClient: RelayClient,
) {
    private val keys = FipsNodeKeyStore(appContext)
    private val mutableState = MutableStateFlow(FipsBunkerState(enabled = keys.enabled))
    val state: StateFlow<FipsBunkerState> = mutableState.asStateFlow()

    val isAvailable: Boolean get() = !BuildFlavorChecker.isOfflineFlavor() && FipsNative.isAvailable

    private val logger = object : LocalRelayServer.Logger {
        override fun d(message: String) = AmberLog.d(TAG, message)

        override fun i(message: String) = AmberLog.i(TAG, message)

        override fun e(message: String, throwable: Throwable?) = AmberLog.e(TAG, message, throwable)
    }

    private val pairedSenders = CachedSet(REFRESH_MS) { approvedRelaySenders(appContext, accountRepository) }
    private val doorPairedSenders = CachedSet(REFRESH_MS, ::appsPairedThroughTheDoor)

    private val door by lazy {
        FipsDoorServer(
            logger = logger,
            policy = FipsDoorPolicy(::signerKeys, doorPairedSenders::get),
            approvedSenders = pairedSenders::get,
            pairedSenders = doorPairedSenders::get,
            innerPath = doorRelayUrl()?.let { java.net.URI(it.url).rawPath } ?: "/${keys.doorToken}",
            tagThread = { if (TrafficStats.getThreadStatsTag() == -1) TrafficStats.setThreadStatsTag(DOOR_SOCKET_STATS_TAG) },
        )
    }

    fun doorRelayUrl(): NormalizedRelayUrl? = RelayUrlNormalizer.normalizeOrNull("ws://127.0.0.1:$innerPort/${keys.doorToken}")

    fun isFipsConnection(relays: List<NormalizedRelayUrl>): Boolean {
        val door = doorRelayUrl() ?: return false
        return relays.isNotEmpty() && relays.all { it == door }
    }

    private fun appsPairedThroughTheDoor(): Set<String> = buildSet {
        val now = TimeUtils.now()
        SavedAccounts.all(appContext).forEach { account ->
            accountRepository.getDatabase(account.npub).applicationListDao().getUnexpiredApplicationListItems(now)
                .filter { isFipsConnection(it.relays) }
                .forEach { add(it.key) }
        }
    }

    @Synchronized
    fun startIfEnabled() {
        if (keys.enabled) start()
    }

    suspend fun setEnabled(enabled: Boolean) {
        synchronized(this) {
            keys.enabled = enabled
            if (enabled) start() else stop()
        }
        relayClient.resetRelayConnections("FIPS bunker turned ${if (enabled) "on" else "off"}")
    }

    suspend fun turnOffAndForgetNodeKey() {
        synchronized(this) {
            stop()
            keys.forget()
            mutableState.value = FipsBunkerState()
        }
        relayClient.resetRelayConnections("FIPS bunker node key forgotten")
    }

    fun vouchForClientThatPassedTheConnectSecret(clientKey: String) {
        if (mutableState.value.running) door.vouchFor(clientKey)
    }

    fun bunkerUri(signerPubKey: String, secret: String): String? {
        val current = state.value
        val npub = current.nodeNpub?.takeIf { current.running } ?: return null
        if (nodeKeyIsAnAccountKey(npub)) return null
        return fipsBunkerUri(signerPubKey, npub, secret, testAddress())
    }

    private fun start() {
        if (mutableState.value.running) return
        if (!isAvailable) return fail(FipsBunkerProblem.UNAVAILABLE)
        if (!door.start(innerPort)) return fail(FipsBunkerProblem.DOOR_PORT_IN_USE)
        val nodeKey = keys.loadOrCreate(FipsNative::generateNodeKey) ?: return failAndStop(FipsBunkerProblem.NODE_FAILED)
        if (refuseNodeKeyThatIsAnAccountKey(nodeKey)) return failAndStop(FipsBunkerProblem.NODE_KEY_CLASH)
        val started = FipsNative.start(nodeKey, fipsNodeOptionsJson(testAddress()))
        val shared = if (started == 0) FipsNative.share(door.meshPort) else started
        val status = parseFipsNodeStatus(FipsNative.statusJson())
        if (shared != 0 || !status.running || status.npub == null) {
            logger.e("FIPS node did not start (start=$started share=$shared)")
            return failAndStop(FipsBunkerProblem.NODE_FAILED)
        }
        logger.i("FIPS bunker on: node ${status.npub.take(NPUB_LOG_CHARS)}…, meeting nodes from meet/1")
        mutableState.value = FipsBunkerState(enabled = true, running = true, nodeNpub = status.npub, meet = status.meet)
        watchNode()
    }

    private fun watchNode() {
        val generation = ++watchGeneration
        Thread({
            while (generation == watchGeneration) {
                runCatching { Thread.sleep(WATCH_INTERVAL_MS) }
                synchronized(this) { if (generation == watchGeneration) checkNode() }
            }
        }, "FipsBunker-watch").apply { isDaemon = true }.start()
    }

    private fun checkNode() {
        val status = parseFipsNodeStatus(FipsNative.statusJson())
        if (status.running) mutableState.value = mutableState.value.copy(meet = status.meet)
        when {
            !status.running -> {
                logger.e("FIPS node stopped on its own")
                failAndStop(FipsBunkerProblem.NODE_FAILED)
            }

            status.capReached || !status.sharing -> {
                logger.i("FIPS sharing was off (cap reached: ${status.capReached}); sharing the door again")
                if (FipsNative.share(door.meshPort) != 0) failAndStop(FipsBunkerProblem.NODE_FAILED)
            }
        }
    }

    private fun stop() {
        watchGeneration++
        FipsNative.unshare()
        FipsNative.stop()
        door.stop()
        mutableState.value = FipsBunkerState(enabled = keys.enabled)
    }

    private fun fail(problem: FipsBunkerProblem) {
        mutableState.value = FipsBunkerState(enabled = keys.enabled, problem = problem)
    }

    private fun failAndStop(problem: FipsBunkerProblem) {
        stop()
        fail(problem)
    }

    private fun refuseNodeKeyThatIsAnAccountKey(nodeKey: String): Boolean {
        val nodePubKey = runCatching { KeyPair(privKey = nodeKey.bechToBytes()).pubKey.toHexKey() }.getOrNull() ?: return true
        return nodePubKey in signerKeys()
    }

    private fun nodeKeyIsAnAccountKey(npub: String): Boolean = runCatching { npub.bechToBytes().toHexKey() }.getOrNull()?.let { it in signerKeys() } ?: true

    private fun signerKeys(): Set<String> = buildSet {
        SavedAccounts.all(appContext).forEach { account -> runCatching { add(account.npub.bechToBytes().toHexKey()) } }
        addAll(LocalKeyAccountIndex.localPubKeys())
    }

    private fun testAddress(): FipsTestAddress? {
        if (!BuildConfig.DEBUG) return null
        val file = File(appContext.filesDir, TEST_ADDRESS_FILE)
        return runCatching { file.takeIf(File::isFile)?.readText()?.let(FipsTestAddress::parseOrNull) }.getOrNull()
    }

    @Volatile
    private var watchGeneration = 0L

    private val innerPort: Int
        get() = when {
            BuildFlavorChecker.isBenchmarkFlavor() -> BENCHMARK_DOOR_PORT
            BuildConfig.DEBUG -> DEBUG_DOOR_PORT
            else -> DOOR_PORT
        }

    private class CachedSet(private val maxAgeMs: Long, private val source: () -> Set<String>) {
        @Volatile
        private var cached: Set<String> = emptySet()

        @Volatile
        private var refreshedAtMs = 0L

        fun get(): Set<String> {
            val now = System.currentTimeMillis()
            if (now - refreshedAtMs > maxAgeMs) {
                refreshedAtMs = now
                runCatching(source).onSuccess { cached = it }
            }
            return cached
        }
    }

    companion object {
        fun isDoorRelay(relay: NormalizedRelayUrl): Boolean = listOf(DOOR_PORT, DEBUG_DOOR_PORT, BENCHMARK_DOOR_PORT).any { port ->
            relay.url.startsWith("ws://127.0.0.1:$port/")
        }

        const val TAG = "FipsBunker"
        const val DOOR_PORT = 7787
        const val DEBUG_DOOR_PORT = 7788
        const val BENCHMARK_DOOR_PORT = 7789
        const val TEST_ADDRESS_FILE = "fips_test_udp"
        private const val REFRESH_MS = 3_000L
        private const val WATCH_INTERVAL_MS = 5_000L
        private const val NPUB_LOG_CHARS = 12
        private const val DOOR_SOCKET_STATS_TAG = 0x0002
    }
}
