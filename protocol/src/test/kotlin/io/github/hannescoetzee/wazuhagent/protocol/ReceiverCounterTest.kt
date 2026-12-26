package io.github.hannescoetzee.wazuhagent.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReceiverCounterTest {
    @Test
    fun acceptsEachMessageOnce() {
        val counter = ReceiverCounter(InMemoryCounterStore())
        assertTrue(counter.accept(CounterValue(0, 1)))
        assertFalse(counter.accept(CounterValue(0, 1)))
        assertTrue(counter.accept(CounterValue(0, 2)))
        assertTrue(counter.accept(CounterValue(1, 1)))
        assertFalse(counter.accept(CounterValue(0, 2)))
    }

    @Test
    fun acceptsSlightlyReorderedMessagesOnce() {
        val counter = ReceiverCounter(InMemoryCounterStore())
        assertTrue(counter.accept(CounterValue(5, 100)))
        assertTrue(counter.accept(CounterValue(5, 98)))
        assertFalse(counter.accept(CounterValue(5, 98)))
        assertTrue(counter.accept(CounterValue(5, 1000)))
        assertFalse(counter.accept(CounterValue(5, 99)))
    }

    @Test
    fun afterRestartNothingUpToTheSavedCounterIsAccepted() {
        val store = InMemoryCounterStore()
        ReceiverCounter(store).apply {
            accept(CounterValue(5, 100))
            accept(CounterValue(5, 98))
        }
        assertEquals(CounterValue(5, 100), store.load())
        val restarted = ReceiverCounter(store)
        assertFalse(restarted.accept(CounterValue(5, 99)))
        assertFalse(restarted.accept(CounterValue(5, 100)))
        assertTrue(restarted.accept(CounterValue(5, 101)))
    }
}
