package io.github.hannescoetzee.wazuhagent.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.RoundRect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.hannescoetzee.wazuhagent.ui.ActivityBucket
import io.github.hannescoetzee.wazuhagent.ui.ActivityRange
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

/** Events per hour or day. Tap or slide over the bars to read one. */
@Composable
fun ActivityCard(buckets: List<ActivityBucket>, range: ActivityRange, onRange: (ActivityRange) -> Unit) {
    var picked by remember(range) { mutableStateOf<Int?>(null) }
    val total = buckets.sumOf { it.count }
    val shown = picked?.let { buckets.getOrNull(it) }
    SectionCard("Activity") {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ActivityRange.entries.forEach { item ->
                FilterChip(selected = item == range, onClick = { onRange(item) }, label = { Text(item.label) })
            }
        }
        Text(
            when {
                shown == null -> "${formatCount(total)} ${if (total == 1) "event" else "events"}"
                shown.upcoming -> "${bucketLabel(shown.start, range)}: still to come"
                shown.count == 0 -> "${bucketLabel(shown.start, range)}: no records"
                else -> "${bucketLabel(shown.start, range)}: ${formatCount(shown.count)}"
            },
            style = MaterialTheme.typography.titleSmall,
        )
        Bars(buckets, picked, onPick = { picked = it }, description = "$total events, ${range.label}")
        if (buckets.isNotEmpty()) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                listOf(buckets.first(), buckets[buckets.size / 2], buckets.last()).forEach {
                    Text(
                        bucketLabel(it.start, range),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        if (buckets.any { it.count == 0 && !it.upcoming }) {
            Text(
                "Short grey marks are times with no records. The agent may not have been running.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun Bars(buckets: List<ActivityBucket>, picked: Int?, onPick: (Int) -> Unit, description: String) {
    val bar = MaterialTheme.colorScheme.primary
    val gap = MaterialTheme.colorScheme.outline
    val line = MaterialTheme.colorScheme.outlineVariant
    val peak = buckets.maxOfOrNull { it.count }?.coerceAtLeast(1) ?: 1
    val size = rememberUpdatedState(buckets.size)
    val pick = rememberUpdatedState(onPick)
    fun indexAt(x: Float, width: Int): Int? =
        if (size.value == 0 || width == 0) null else (x / width * size.value).toInt().coerceIn(0, size.value - 1)
    Canvas(
        Modifier
            .fillMaxWidth()
            .height(96.dp)
            .semantics { contentDescription = description }
            .pointerInput(Unit) { detectTapGestures { at -> indexAt(at.x, this.size.width)?.let { pick.value(it) } } }
            .pointerInput(Unit) {
                detectHorizontalDragGestures { change, _ -> indexAt(change.position.x, this.size.width)?.let { pick.value(it) } }
            },
    ) {
        if (buckets.isEmpty()) return@Canvas
        val slot = this.size.width / buckets.size
        val width = (slot - 2.dp.toPx()).coerceIn(1f, 24.dp.toPx())
        val base = this.size.height - 1.dp.toPx()
        drawLine(line, Offset(0f, base), Offset(this.size.width, base), 1.dp.toPx())
        buckets.forEachIndexed { index, bucket ->
            val left = slot * index + (slot - width) / 2
            val alpha = if (picked == null || picked == index) 1f else 0.4f
            if (bucket.count > 0) {
                val height = (base * bucket.count / peak).coerceAtLeast(3.dp.toPx())
                val radius = CornerRadius(minOf(4.dp.toPx(), width / 2, height))
                val path = Path().apply {
                    addRoundRect(
                        RoundRect(Rect(Offset(left, base - height), Size(width, height)), topLeft = radius, topRight = radius),
                    )
                }
                drawPath(path, bar, alpha)
            } else if (!bucket.upcoming) {
                drawRect(gap, Offset(left, base - 2.dp.toPx()), Size(width, 2.dp.toPx()), alpha)
            }
        }
    }
}

private fun bucketLabel(start: Instant, range: ActivityRange): String {
    val at = start.atZone(ZoneId.systemDefault())
    return if (range == ActivityRange.TODAY) {
        at.format(DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT))
    } else {
        at.format(DateTimeFormatter.ofPattern("d MMM"))
    }
}
