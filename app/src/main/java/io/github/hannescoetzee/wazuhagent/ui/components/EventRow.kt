package io.github.hannescoetzee.wazuhagent.ui.components

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.hannescoetzee.wazuhagent.queue.HistoryEvent
import io.github.hannescoetzee.wazuhagent.ui.EventGroup
import io.github.hannescoetzee.wazuhagent.ui.theme.AppIcons
import io.github.hannescoetzee.wazuhagent.ui.theme.WazuhBlue

enum class EventKind(val color: Color) {
    POSTURE(WazuhBlue),
    PACKAGE(Color(0xFF26A69A)),
    NETWORK(Color(0xFF7986CB)),
    SECURITY(Color(0xFFE57373)),
    DEVICE(Color(0xFFFFB300)),
    AGENT(Color(0xFF90A4AE)),
    PROCESS(Color(0xFF8D6E63)),
    OTHER(Color(0xFF90A4AE));

    val icon: ImageVector
        get() = when (this) {
            POSTURE -> AppIcons.VerifiedUser
            PACKAGE -> AppIcons.Apps
            NETWORK -> AppIcons.Public
            SECURITY -> AppIcons.Shield
            DEVICE -> Icons.Filled.Lock
            PROCESS -> AppIcons.Memory
            AGENT, OTHER -> Icons.Filled.Info
        }

    companion object {
        fun of(type: String): EventKind = when {
            type.startsWith("posture") -> POSTURE
            type.startsWith("package") || type == "permission_change" -> PACKAGE
            type.startsWith("network") || type == "background_upload" || type == "open_port" -> NETWORK
            type == "security_log" || type == "app_risk" || type == "sensitive_access" || type == "suspicious_process" -> SECURITY
            type == "unlock" || type == "agent_admin" || type == "response" || type == "location" -> DEVICE
            type == "threat_intel" -> SECURITY
            type == "agent_log" || type == "monitoring_gap" -> AGENT
            type == "process_snapshot" -> PROCESS
            else -> OTHER
        }
    }
}

@Composable
fun EventTypeIcon(type: String, modifier: Modifier = Modifier, size: Dp = 36.dp) {
    val kind = EventKind.of(type)
    Box(
        modifier = modifier.size(size).background(kind.color.copy(alpha = 0.16f), CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Icon(kind.icon, contentDescription = null, tint = kind.color, modifier = Modifier.size(size / 2))
    }
}

/** Row for previews: icon, what happened, when, and delivery state. */
@Composable
fun CompactEventRow(event: HistoryEvent, onClick: () -> Unit, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        EventTypeIcon(event.type)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(event.title, style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(
                "${formatDay(localDate(event.createdAt))}, ${formatTime(event.createdAt)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(8.dp))
        DeliveryBadge(event.delivery)
    }
}

/** Expandable card for one group of repeats. Expanded, it lists each one and shows the JSON of the one picked. */
@Composable
fun EventCard(group: EventGroup, onOpenApp: ((String) -> Unit)?, modifier: Modifier = Modifier) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    var pickedId by rememberSaveable { mutableStateOf<Long?>(null) }
    val newest = group.newest
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = CardShape,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        border = cardBorder(),
        onClick = { expanded = !expanded },
    ) {
        Column(
            Modifier.padding(12.dp).animateContentSize(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row {
                EventTypeIcon(newest.type, size = 36.dp)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(newest.title, style = MaterialTheme.typography.titleSmall)
                    if (newest.detail.isNotEmpty()) {
                        Text(
                            newest.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = if (expanded) Int.MAX_VALUE else 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                Spacer(Modifier.width(8.dp))
                Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        formatTime(newest.createdAt),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    DeliveryBadge(group.delivery)
                    if (group.events.size > 1) {
                        Text("${group.events.size} events", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
            if (expanded) {
                val picked = group.events.firstOrNull { it.id == pickedId } ?: newest
                if (group.events.size > 1) Occurrences(group.events, picked.id) { pickedId = it }
                ExpandedJson(picked, onOpenApp)
            }
        }
    }
}

@Composable
private fun Occurrences(events: List<HistoryEvent>, pickedId: Long, onPick: (Long) -> Unit) {
    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        items(events, key = { it.id }) { event ->
            FilterChip(
                selected = event.id == pickedId,
                onClick = { onPick(event.id) },
                label = { Text(formatTime(event.createdAt)) },
            )
        }
    }
}

@Composable
private fun ExpandedJson(event: HistoryEvent, onOpenApp: ((String) -> Unit)?) {
    val pretty = remember(event.id) { prettyJson(event.message) }
    val clipboard = LocalClipboardManager.current
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainer,
            shape = RoundedCornerShape(10.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            SelectionContainer {
                Text(
                    pretty,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }
        Row {
            TextButton(onClick = { clipboard.setText(AnnotatedString(pretty)) }) {
                Icon(AppIcons.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Copy JSON")
            }
            val packageName = event.packageName
            if (onOpenApp != null && packageName != null) {
                TextButton(onClick = { onOpenApp(packageName) }) {
                    Icon(AppIcons.Apps, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("View app")
                }
            }
        }
    }
}
