package io.github.hannescoetzee.wazuhagent.collectors

import org.junit.Assert.assertEquals
import org.junit.Test

class SecurityLogOrderTest {
    private fun unreported(lastReported: Long, vararg times: Long) = unreported(times.toList(), lastReported) { it }

    @Test
    fun aNewBatchIsReportedInFull() {
        assertEquals(listOf(101L, 102L), unreported(100, 101, 102))
        assertEquals(listOf(1L, 2L), unreported(0, 1, 2))
    }

    @Test
    fun entriesLoggedAfterTheClockMovedBackAreReported() {
        assertEquals(listOf(10L, 11L), unreported(9_000, 10, 11))
    }

    @Test
    fun aRepeatedLogIsReportedOnlyAfterTheLastReportedEntry() {
        assertEquals(listOf(4L), unreported(3, 1, 2, 3, 4))
        assertEquals(emptyList<Long>(), unreported(3, 1, 2, 3))
    }

    @Test
    fun aPreRebootLogWithTheClockMovedBackKeepsLaterEntries() {
        assertEquals(listOf(10L, 11L), unreported(9_000, 8_999, 9_000, 10, 11))
    }

    @Test
    fun aNewerEntryLoggedSlightlyOutOfOrderIsReported() {
        assertEquals(listOf(5L, 6L), unreported(4, 3, 5, 4, 6))
    }
}
