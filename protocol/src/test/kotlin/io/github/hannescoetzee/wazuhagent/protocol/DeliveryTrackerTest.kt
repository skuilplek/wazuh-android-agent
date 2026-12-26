package io.github.hannescoetzee.wazuhagent.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeliveryTrackerTest {
    @Test
    fun ackConfirmsOnlyEventsWrittenBeforeItsKeepalive() {
        val tracker = DeliveryTracker()
        tracker.sent(1)
        tracker.sent(2)
        tracker.keepaliveSending()
        tracker.sent(3)
        assertEquals(3, tracker.unconfirmed())
        assertEquals(listOf(1L, 2L), tracker.acked())
        assertEquals(1, tracker.unconfirmed())
        assertTrue(tracker.needsKeepalive())
        tracker.keepaliveSending()
        assertFalse(tracker.needsKeepalive())
        assertEquals(listOf(3L), tracker.acked())
    }

    @Test
    fun ackWithoutAKeepaliveConfirmsNothing() {
        val tracker = DeliveryTracker()
        tracker.sent(1)
        assertEquals(emptyList<Long>(), tracker.acked())
        assertEquals(1, tracker.unconfirmed())
    }

    @Test
    fun aSkippedAckDelaysConfirmationInsteadOfConfirmingEarly() {
        val tracker = DeliveryTracker()
        tracker.keepaliveSending()
        tracker.sent(1)
        tracker.keepaliveSending()
        // Only the second keepalive was acked; it is taken for the first.
        assertEquals(emptyList<Long>(), tracker.acked())
        tracker.keepaliveSending()
        assertEquals(listOf(1L), tracker.acked())
    }
}
