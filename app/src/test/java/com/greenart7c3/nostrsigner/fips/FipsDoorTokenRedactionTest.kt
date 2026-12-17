package com.greenart7c3.nostrsigner.fips

import com.greenart7c3.nostrsigner.database.LogDao
import com.greenart7c3.nostrsigner.database.LogEntity
import com.greenart7c3.nostrsigner.ui.LogEntry
import com.greenart7c3.nostrsigner.ui.sharedLogLine
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FipsDoorTokenRedactionTest {
    private val token = "0123456789abcdef0123456789abcdef"
    private val doorUrl = "ws://127.0.0.1:7788/$token"

    private class RecordingLogDao : LogDao(mockk(relaxed = true)) {
        val rows = mutableListOf<LogEntity>()

        override fun insertAll(items: List<LogEntity>) {
            rows += items
        }

        override suspend fun insertLog(logEntity: LogEntity) {
            rows += logEntity
        }

        override suspend fun findRecentDuplicate(url: String, type: String, message: String, since: Long): Int? = null

        override suspend fun incrementRepeat(id: Int, time: Long) = Unit
    }

    @Test
    fun theTokenPathOfADoorUrlIsRedactedAndTheRestKept() {
        val line = "onConnected: $doorUrl ping: 1ms, NormalizedRelayUrl(url=$doorUrl)"
        val redacted = redactFipsDoorToken(line)
        assertFalse(redacted.contains(token))
        assertEquals("onConnected: ws://127.0.0.1:7788/<door-token> ping: 1ms, NormalizedRelayUrl(url=ws://127.0.0.1:7788/<door-token>)", redacted)
    }

    @Test
    fun otherUrlsAreLeftAlone() {
        val text = "wss://relay.example/$token ws://127.0.0.1:4869/ ws://127.0.0.1:7788/short"
        assertEquals(text, redactFipsDoorToken(text))
    }

    @Test
    fun storedLogsNeverHoldTheToken() = runBlocking {
        val dao = RecordingLogDao()
        dao.insertOrCollapse(LogEntity(0, doorUrl, "onConnected", "Decrypted request via $doorUrl", 1_000))
        val row = dao.rows.single()
        assertFalse(row.url.contains(token))
        assertFalse(row.message.contains(token))
        assertTrue(row.url.endsWith("/<door-token>"))
    }

    @Test
    fun sharedLogsNeverHoldTheTokenEvenFromOlderRows() {
        val line = sharedLogLine("12:00:00", LogEntry(1_000, doorUrl, "onConnected", "sent to $doorUrl", 2))
        assertFalse(line.contains(token))
        assertEquals("12:00:00 | ws://127.0.0.1:7788/<door-token> | onConnected | sent to ws://127.0.0.1:7788/<door-token> (x2)", line)
    }
}
