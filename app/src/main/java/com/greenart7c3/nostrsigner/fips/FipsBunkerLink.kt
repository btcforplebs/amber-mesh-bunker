package com.greenart7c3.nostrsigner.fips

import com.greenart7c3.nostrsigner.common.AmberJson
import com.greenart7c3.nostrsigner.common.asJsonObjectOrNull
import com.greenart7c3.nostrsigner.common.stringValueOrNull
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

const val FIPS_DOOR_MESH_PORT = 80

data class FipsNodeStatus(
    val running: Boolean,
    val npub: String?,
    val sharing: Boolean = false,
    val capReached: Boolean = false,
)

data class FipsTestAddress(val host: String, val port: Int) {
    override fun toString(): String = "$host:$port"

    companion object {
        fun parseOrNull(text: String): FipsTestAddress? {
            val host = text.substringBeforeLast(':', "").trim()
            val port = text.substringAfterLast(':', "").trim().toIntOrNull() ?: return null
            if (host != "127.0.0.1" || port !in 1024..65535) return null
            return FipsTestAddress(host, port)
        }
    }
}

fun parseFipsNodeStatus(raw: String): FipsNodeStatus {
    val node = runCatching { AmberJson.parse(raw).asJsonObjectOrNull() }.getOrNull() ?: return FipsNodeStatus(false, null)
    val running = (node["running"] as? JsonPrimitive)?.content == "true"
    val npub = node["npub"].stringValueOrNull()?.takeIf(::isNpub)
    val sharing = (node["exported"] as? JsonArray)?.isNotEmpty() == true
    val capReached = (node["cap_reached"] as? JsonPrimitive)?.content == "true"
    return FipsNodeStatus(running, npub, sharing, capReached)
}

fun fipsNodeOptionsJson(testAddress: FipsTestAddress?): String = buildJsonObject {
    if (testAddress == null) {
        put("public_seeds", true)
    } else {
        put("public_seeds", false)
        put("udp_bind", testAddress.host)
        put("udp_port", testAddress.port)
    }
}.toString()

fun fipsBunkerUri(
    signerPubKey: String,
    nodeNpub: String,
    secret: String,
    testAddress: FipsTestAddress?,
): String {
    require(signerPubKey.length == 64 && signerPubKey.all { it in '0'..'9' || it in 'a'..'f' })
    require(isNpub(nodeNpub))
    val address = testAddress?.let { "&fips_addr=$it" }.orEmpty()
    return "bunker://$signerPubKey?fips=$nodeNpub&fips_port=$FIPS_DOOR_MESH_PORT$address&secret=$secret"
}

private val FIPS_DOOR_TOKEN_IN_URL = Regex("(ws://127\\.0\\.0\\.1:\\d{1,5})/[0-9a-f]{32}")

const val REDACTED_DOOR_TOKEN = "<door-token>"

fun redactFipsDoorToken(text: String): String = if ("ws://127.0.0.1:" in text) FIPS_DOOR_TOKEN_IN_URL.replace(text, "$1/$REDACTED_DOOR_TOKEN") else text

private const val NPUB_LENGTH = 63
private const val BECH32_CHARS = "023456789acdefghjklmnpqrstuvwxyz"

private fun isNpub(text: String): Boolean = text.length == NPUB_LENGTH && text.startsWith("npub1") && text.drop(5).all { it in BECH32_CHARS }
