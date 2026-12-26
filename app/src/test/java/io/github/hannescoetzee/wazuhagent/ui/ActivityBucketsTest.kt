package io.github.hannescoetzee.wazuhagent.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

class ActivityBucketsTest {
    private val utc = ZoneId.of("UTC")
    private val now = Instant.parse("2026-12-26T10:30:00Z")

    private fun millis(text: String) = Instant.parse(text).toEpochMilli()

    @Test
    fun countsTodayByHourAndMarksHoursToCome() {
        val times = listOf(millis("2026-12-26T00:00:00Z"), millis("2026-12-26T10:00:00Z"), millis("2026-12-26T10:29:00Z"), millis("2026-12-25T23:59:59Z"))
        val buckets = activityBuckets(times, ActivityRange.TODAY, now, utc)
        assertEquals(24, buckets.size)
        assertEquals(1, buckets[0].count)
        assertEquals(2, buckets[10].count)
        assertEquals(3, buckets.sumOf { it.count })
        assertFalse(buckets[10].upcoming)
        assertTrue(buckets[11].upcoming)
    }

    @Test
    fun countsAWeekByLocalDay() {
        // 23:30 UTC on the 25th is already the 26th in Johannesburg.
        val buckets = activityBuckets(listOf(millis("2026-12-25T23:30:00Z")), ActivityRange.WEEK, now, ZoneId.of("Africa/Johannesburg"))
        assertEquals(7, buckets.size)
        assertEquals(1, buckets.last().count)
    }

    @Test
    fun aDayThatSkipsAnHourHas23() {
        val buckets = activityBuckets(emptyList(), ActivityRange.TODAY, Instant.parse("2026-03-29T10:00:00Z"), ZoneId.of("Europe/Berlin"))
        assertEquals(23, buckets.size)
    }
}
