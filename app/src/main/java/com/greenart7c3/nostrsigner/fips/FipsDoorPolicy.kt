package com.greenart7c3.nostrsigner.fips

import com.greenart7c3.nostrsigner.common.AmberJson
import com.greenart7c3.nostrsigner.common.asJsonArrayOrNull
import com.greenart7c3.nostrsigner.common.asJsonObjectOrNull
import com.greenart7c3.nostrsigner.common.relays.LocalRelayFilter
import com.greenart7c3.nostrsigner.common.stringValueOrNull
import com.greenart7c3.nostrsigner.common.textOf
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.crypto.verify
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive

sealed interface FipsDoorVerdict {
    data class Pass(val provenSender: String?) : FipsDoorVerdict

    data class Refuse(val reply: String, val closeConnection: Boolean = false) : FipsDoorVerdict
}

class FipsDoorPolicy(
    private val signerKeys: () -> Set<String>,
    private val pairedSenders: () -> Set<String>,
) {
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
        val addressed = event.tags.any { it.size > 1 && it[0] == "p" && it[1] in signerKeys() }
        if (event.kind != NIP46_KIND || !addressed) return FipsDoorVerdict.Refuse(ok(event.id, "blocked"))
        val proven = event.pubKey.takeIf { it in pairedSenders() && event.verify() }
        return FipsDoorVerdict.Pass(proven)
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
        const val MAX_MESH_MESSAGE_CHARS = 128 * 1024
    }
}
