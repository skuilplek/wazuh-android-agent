package io.github.hannescoetzee.wazuhagent.collectors

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ShortOutputTest {
    @Test
    fun readsWhatTheCommandPrints() = assertEquals("green", shortOutput(listOf("echo", "green"), 5_000))

    @Test
    fun givesUpOnACommandThatHangs() {
        val start = System.nanoTime()
        assertEquals("", shortOutput(listOf("sleep", "30"), 100))
        assertTrue(System.nanoTime() - start < 10_000_000_000)
    }

    @Test
    fun aMissingCommandGivesNothing() = assertEquals("", shortOutput(listOf("no-such-command-here"), 100))
}
