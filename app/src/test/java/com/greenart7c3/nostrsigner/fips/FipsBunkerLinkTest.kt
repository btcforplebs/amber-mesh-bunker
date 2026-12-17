package com.greenart7c3.nostrsigner.fips

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FipsBunkerLinkTest {
    private val signer = "a".repeat(64)
    private val npub = "npub1" + "q".repeat(58)

    @Test
    fun theLinkCarriesTheNodeNpubAndNoRelay() {
        val uri = fipsBunkerUri(signer, npub, "s3cret", null)
        assertEquals("bunker://$signer?fips=$npub&fips_port=80&secret=s3cret", uri)
        assertFalse(uri.contains("relay="))
    }

    @Test
    fun aLoopbackTestAddressIsAddedAsFipsAddr() {
        val uri = fipsBunkerUri(signer, npub, "s", FipsTestAddress("127.0.0.1", 47100))
        assertTrue(uri.contains("&fips_addr=127.0.0.1:47100&"))
    }

    @Test
    fun onlyLoopbackTestAddressesParse() {
        assertEquals(FipsTestAddress("127.0.0.1", 47100), FipsTestAddress.parseOrNull("127.0.0.1:47100\n"))
        assertNull(FipsTestAddress.parseOrNull("10.0.0.2:47100"))
        assertNull(FipsTestAddress.parseOrNull("127.0.0.1:80"))
        assertNull(FipsTestAddress.parseOrNull("nonsense"))
    }

    @Test
    fun nodeOptionsNeverNameRelays() {
        assertEquals("{\"public_seeds\":true}", fipsNodeOptionsJson(null))
        assertEquals("{\"public_seeds\":false,\"udp_bind\":\"127.0.0.1\",\"udp_port\":47100}", fipsNodeOptionsJson(FipsTestAddress("127.0.0.1", 47100)))
    }

    @Test
    fun statusIsReadDefensively() {
        assertEquals(FipsNodeStatus(true, npub), parseFipsNodeStatus("{\"running\":true,\"npub\":\"$npub\"}"))
        assertEquals(FipsNodeStatus(true, null), parseFipsNodeStatus("{\"running\":true,\"npub\":\"nope\"}"))
        assertEquals(FipsNodeStatus(false, null), parseFipsNodeStatus("garbage"))
    }

    @Test
    fun statusShowsWhenTheServeCapTurnedSharingOff() {
        val sharing = parseFipsNodeStatus("{\"running\":true,\"npub\":\"$npub\",\"exported\":[4321],\"cap_reached\":false}")
        assertEquals(FipsNodeStatus(true, npub, sharing = true, capReached = false), sharing)
        val capped = parseFipsNodeStatus("{\"running\":true,\"npub\":\"$npub\",\"exported\":[],\"cap_reached\":true}")
        assertEquals(FipsNodeStatus(true, npub, sharing = false, capReached = true), capped)
    }

    @Test
    fun statusCarriesTheMeetingNodeLinks() {
        val other = "npub1" + "p".repeat(58)
        val raw = "{\"running\":true,\"npub\":\"$npub\",\"meet\":{\"state\":\"linked\",\"candidates\":33,\"links\":[" +
            "{\"npub\":\"$npub\",\"rank\":2,\"up\":true,\"srtt_ms\":87.6}," +
            "{\"npub\":\"$other\",\"rank\":4,\"up\":false}," +
            "{\"npub\":\"nope\",\"rank\":5,\"up\":true}," +
            "{\"npub\":\"$other\",\"rank\":0,\"up\":true}]}}"
        val meet = parseFipsNodeStatus(raw).meet
        assertEquals(
            FipsMeetStatus(FipsMeetState.LINKED, listOf(FipsMeetLink(npub, 2, true, 88), FipsMeetLink(other, 4, false, null))),
            meet,
        )
    }

    @Test
    fun anUnknownMeetStateIsIgnored() {
        assertNull(parseFipsNodeStatus("{\"running\":true,\"meet\":{\"state\":\"weird\",\"links\":[]}}").meet)
        assertNull(parseFipsNodeStatus("{\"running\":true}").meet)
        assertEquals(FipsMeetState.NO_MEETING_NODE, parseFipsNodeStatus("{\"running\":true,\"meet\":{\"state\":\"no_meeting_node\",\"links\":[]}}").meet?.state)
    }
}
