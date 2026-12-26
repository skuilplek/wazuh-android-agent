package io.github.hannescoetzee.wazuhagent.collectors

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HeartbeatTest {
    private val minute = 60_000L

    @Test
    fun tellsAPhoneThatWasOffFromAnAgentThatWasNotRunning() {
        val now = 1_000_000 * minute
        assertNull(gap(now - 29 * minute, 0, now))
        assertEquals(Gap(120, 120), gap(now - 120 * minute, now - 500 * minute, now))
        assertEquals(Gap(120, 5), gap(now - 120 * minute, now - 5 * minute, now))
    }
}
