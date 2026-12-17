package com.greenart7c3.nostrsigner.fips

import com.greenart7c3.nostrsigner.common.AmberJson
import com.greenart7c3.nostrsigner.common.asJsonArrayOrNull
import com.greenart7c3.nostrsigner.common.asJsonObjectOrNull
import com.greenart7c3.nostrsigner.common.relays.LocalRelayFilter
import com.greenart7c3.nostrsigner.common.stringValueOrNull
import com.greenart7c3.nostrsigner.common.textOf
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.crypto.verify
import kotlin.math.abs
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive

sealed interface FipsDoorVerdict {
    data class Pass(val provenSender: String?) : FipsDoorVerdict

    data class Refuse(val reply: String, val closeConnection: Boolean = false) : FipsDoorVerdict
}

class FipsDoorPolicy(
    private val signerKeys: () -> Set<String>,
    private val doorPairedSenders: () -> Set<String>,
    private val nowSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    private val provingIds = LinkedHashMap<String, Long>()

    fun judgeMeshCommand(text: String): FipsDoorVerdict {
        if (text.length > MAX_MESH_MESSAGE_CHARS) return FipsDoorVerdict.Refuse(notice("blocked: message too large"), closeConnection = true)
        val command = runCatching { AmberJson.parse(text).asJsonArrayOrNull() }.getOrNull()
        if (command.isNullOrEmpty()) return FipsDoorVerdict.Pass(null)
        return when (command[0].textOf()) {
            "EVENT" -> judgeEvent(command)
            "REQ" -> judgeReq(command)
            "CLOSE" -> FipsDoorVerdict.Pass(null)
            else -> FipsDoorVerdict.Refuse(notice("blocked: only EVENT, REQ and CLOSE"))
        }
    }

    private fun judgeEvent(command: JsonArray): FipsDoorVerdict {
        val node = command.getOrNull(1).asJsonObjectOrNull() ?: return FipsDoorVerdict.Pass(null)
        val event = Event.fromJsonOrNull(node.toString()) ?: return FipsDoorVerdict.Pass(null)
        if (event.kind != NIP46_KIND || !addressedOnlyToSigners(event)) return FipsDoorVerdict.Refuse(ok(event.id, "blocked"))
        return FipsDoorVerdict.Pass(provenSenderOf(event))
    }

    private fun addressedOnlyToSigners(event: Event): Boolean {
        val pTags = event.tags.filter { it.isNotEmpty() && it[0] == "p" }
        if (pTags.isEmpty()) return false
        val signers = signerKeys()
        return pTags.all { it.size > 1 && it[1] in signers }
    }

    private fun provenSenderOf(event: Event): String? {
        if (event.pubKey !in doorPairedSenders()) return null
        val now = nowSeconds()
        if (abs(now - event.createdAt) > PROOF_WINDOW_SECONDS) return null
        if (!event.verify()) return null
        return event.pubKey.takeIf { firstSightingOf(event.id, now) }
    }

    @Synchronized
    private fun firstSightingOf(id: String, now: Long): Boolean {
        val oldest = provingIds.entries.iterator()
        while (oldest.hasNext()) {
            val entry = oldest.next()
            val stillInWindow = entry.value >= now - 2 * PROOF_WINDOW_SECONDS
            if (stillInWindow && provingIds.size < MAX_REMEMBERED_IDS) break
            oldest.remove()
        }
        if (id in provingIds) return false
        provingIds[id] = now
        return true
    }

    private fun judgeReq(command: JsonArray): FipsDoorVerdict {
        val subId = command.getOrNull(1).stringValueOrNull() ?: return FipsDoorVerdict.Pass(null)
        val filters = command.drop(2).mapNotNull { it.asJsonObjectOrNull()?.let(LocalRelayFilter::of) }
        if (filters.isEmpty()) return FipsDoorVerdict.Pass(null)
        val signers = signerKeys()
        val onlyRepliesToClients = filters.all { filter ->
            val pTags = filter.tagValues["p"].orEmpty()
            filter.kinds == setOf(NIP46_KIND) && pTags.isNotEmpty() && pTags.none { it in signers }
        }
        return if (onlyRepliesToClients) FipsDoorVerdict.Pass(null) else FipsDoorVerdict.Refuse(closed(subId, "blocked"))
    }

    private fun notice(message: String): String = JsonArray(listOf(JsonPrimitive("NOTICE"), JsonPrimitive(message))).toString()

    private fun ok(eventId: String, message: String): String = JsonArray(listOf(JsonPrimitive("OK"), JsonPrimitive(eventId), JsonPrimitive(false), JsonPrimitive(message))).toString()

    private fun closed(subId: String, message: String): String = JsonArray(listOf(JsonPrimitive("CLOSED"), JsonPrimitive(subId), JsonPrimitive(message))).toString()

    companion object {
        const val NIP46_KIND = 24133
        const val MAX_MESH_MESSAGE_CHARS = 64 * 1024
        const val PROOF_WINDOW_SECONDS = 60L
        const val MAX_REMEMBERED_IDS = 4096
    }
}
