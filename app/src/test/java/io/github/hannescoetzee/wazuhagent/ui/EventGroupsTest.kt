package io.github.hannescoetzee.wazuhagent.ui

import io.github.hannescoetzee.wazuhagent.queue.Delivery
import io.github.hannescoetzee.wazuhagent.queue.HistoryEvent
import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

class EventGroupsTest {
    private val utc = ZoneId.of("UTC")

    private fun event(id: Long, title: String, at: String, sent: Boolean = true, queued: Boolean = false, app: String? = null) =
        HistoryEvent(id, "network_log", app, title, "", "{}", Instant.parse(at).toEpochMilli(), sent, queued)

    @Test
    fun foldsNeighboursButNotAcrossMidnight() {
        val days = groupEvents(
            listOf(
                event(5, "a", "2026-12-26T00:02:00Z"),
                event(4, "a", "2026-12-26T00:01:00Z"),
                event(3, "a", "2026-12-25T23:59:00Z"),
                event(2, "b", "2026-12-25T23:58:00Z"),
                event(1, "a", "2026-12-25T23:57:00Z"),
            ),
            utc,
        )
        assertEquals(listOf(listOf(5L, 4L)), days[0].groups.map { g -> g.events.map { it.id } })
        assertEquals(listOf(listOf(3L), listOf(2L), listOf(1L)), days[1].groups.map { g -> g.events.map { it.id } })
    }

    @Test
    fun keepsAppsApartAndShowsTheLeastDelivered() {
        val groups = groupEvents(
            listOf(
                event(3, "a", "2026-12-26T00:03:00Z", sent = false, queued = true, app = "x"),
                event(2, "a", "2026-12-26T00:02:00Z", app = "x"),
                event(1, "a", "2026-12-26T00:01:00Z", app = "y"),
            ),
            utc,
        ).single().groups
        assertEquals(2, groups.size)
        assertEquals(Delivery.QUEUED, groups[0].delivery)
        assertEquals(2L, groups[0].key)
    }
}
