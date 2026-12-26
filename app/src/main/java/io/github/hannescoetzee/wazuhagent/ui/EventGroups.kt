package io.github.hannescoetzee.wazuhagent.ui

import io.github.hannescoetzee.wazuhagent.queue.Delivery
import io.github.hannescoetzee.wazuhagent.queue.HistoryEvent
import io.github.hannescoetzee.wazuhagent.ui.components.localDate
import java.time.LocalDate
import java.time.ZoneId

/** The same thing happening several times in a row, newest first. Never empty. */
data class EventGroup(val events: List<HistoryEvent>) {
    val newest: HistoryEvent get() = events.first()

    /** The oldest event stays when newer repeats join the group, so it identifies the group. */
    val key: Long get() = events.last().id

    /** The least delivered state in the group, so a problem is not hidden behind a sent event. */
    val delivery: Delivery get() = events.maxOf { it.delivery }
}

data class EventDay(val day: LocalDate, val groups: List<EventGroup>)

/** Splits [events], newest first, by local day and folds neighbours with the same type, app and title. */
fun groupEvents(events: List<HistoryEvent>, zone: ZoneId = ZoneId.systemDefault()): List<EventDay> {
    val days = mutableListOf<Pair<LocalDate, MutableList<MutableList<HistoryEvent>>>>()
    for (event in events) {
        val day = localDate(event.createdAt, zone)
        if (days.lastOrNull()?.first != day) days += day to mutableListOf()
        val groups = days.last().second
        val previous = groups.lastOrNull()?.last()
        val repeats = previous != null && previous.type == event.type &&
            previous.packageName == event.packageName && previous.title == event.title
        if (repeats) groups.last() += event else groups += mutableListOf(event)
    }
    return days.map { (day, groups) -> EventDay(day, groups.map { EventGroup(it) }) }
}
