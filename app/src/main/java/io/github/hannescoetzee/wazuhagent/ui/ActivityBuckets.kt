package io.github.hannescoetzee.wazuhagent.ui

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.temporal.ChronoUnit

enum class ActivityRange(val label: String, val days: Long) {
    TODAY("Today", 1),
    WEEK("7 days", 7),
    MONTH("30 days", 30);

    fun startMillis(today: LocalDate, zone: ZoneId): Long =
        today.minusDays(days - 1).atStartOfDay(zone).toInstant().toEpochMilli()
}

/** Events in one hour or day. [upcoming] is time that has not started, which is not the same as no events. */
data class ActivityBucket(val start: Instant, val count: Int, val upcoming: Boolean)

/** Hours for [ActivityRange.TODAY], days otherwise. Follows the local clock, so a day may have 23 or 25 hours. */
fun activityBuckets(times: List<Long>, range: ActivityRange, now: Instant, zone: ZoneId): List<ActivityBucket> {
    val today = now.atZone(zone).toLocalDate()
    val end = today.plusDays(1).atStartOfDay(zone).toInstant()
    val starts = if (range == ActivityRange.TODAY) {
        generateSequence(today.atStartOfDay(zone).toInstant()) { it.plus(1, ChronoUnit.HOURS) }.takeWhile { it < end }.toList()
    } else {
        (range.days - 1 downTo 0).map { today.minusDays(it).atStartOfDay(zone).toInstant() }
    }
    val counts = IntArray(starts.size)
    for (time in times) {
        val at = Instant.ofEpochMilli(time)
        if (at >= end) continue
        val index = starts.binarySearch(at).let { if (it >= 0) it else -it - 2 }
        if (index >= 0) counts[index]++
    }
    return starts.mapIndexed { i, start -> ActivityBucket(start, counts[i], upcoming = start > now) }
}
