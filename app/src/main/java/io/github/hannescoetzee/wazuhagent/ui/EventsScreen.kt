package io.github.hannescoetzee.wazuhagent.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.hannescoetzee.wazuhagent.queue.HistoryEvent
import io.github.hannescoetzee.wazuhagent.queue.TypeCount
import io.github.hannescoetzee.wazuhagent.queue.eventTypeLabel
import io.github.hannescoetzee.wazuhagent.ui.components.EventCard
import io.github.hannescoetzee.wazuhagent.ui.components.EventTypeIcon
import io.github.hannescoetzee.wazuhagent.ui.components.ScreenHeader
import io.github.hannescoetzee.wazuhagent.ui.components.SearchField
import io.github.hannescoetzee.wazuhagent.ui.components.StatusPill
import io.github.hannescoetzee.wazuhagent.ui.components.formatCount
import io.github.hannescoetzee.wazuhagent.ui.components.formatDay
import io.github.hannescoetzee.wazuhagent.ui.theme.AppIcons
import io.github.hannescoetzee.wazuhagent.ui.theme.WazuhThemeColors

@Composable
fun EventsScreen(
    events: List<HistoryEvent>?,
    types: List<TypeCount>,
    filter: EventFilter,
    onFilter: ((EventFilter) -> EventFilter) -> Unit,
    onLoadMore: () -> Unit,
    onClear: () -> Unit,
    onOpenApp: (String) -> Unit,
) {
    var frozen by remember { mutableStateOf<List<HistoryEvent>?>(null) }
    var confirmingClear by rememberSaveable { mutableStateOf(false) }
    // A paused list belongs to the filter it was paused with.
    LaunchedEffect(filter.type, filter.packageName, filter.search) { frozen = null }
    val shown = frozen ?: events
    val days = remember(shown) { groupEvents(shown.orEmpty()) }
    val saved = types.sumOf { it.count }

    if (confirmingClear) {
        AlertDialog(
            onDismissRequest = { confirmingClear = false },
            title = { Text("Clear event history?") },
            text = { Text("This removes the saved events from this phone. It cannot be undone. Events still waiting are sent as usual, and the manager keeps what it already has.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmingClear = false
                    frozen = null
                    onClear()
                }) { Text("Clear", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmingClear = false }) { Text("Cancel") } },
        )
    }

    Column(Modifier.fillMaxSize()) {
        ScreenHeader("Events") {
            IconButton(onClick = { frozen = if (frozen == null) events else null }) {
                if (frozen == null) {
                    Icon(AppIcons.Pause, contentDescription = "Pause")
                } else {
                    Icon(Icons.Filled.PlayArrow, contentDescription = "Resume")
                }
            }
            IconButton(onClick = { confirmingClear = true }, enabled = saved > 0) {
                Icon(Icons.Filled.Delete, contentDescription = "Clear history")
            }
        }

        SearchField(
            value = filter.search,
            onChange = { text -> onFilter { it.copy(search = text) } },
            placeholder = "Search events",
            modifier = Modifier.padding(horizontal = 16.dp),
        )

        if (types.isNotEmpty()) {
            LazyRow(
                contentPadding = PaddingValues(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(top = 8.dp),
            ) {
                filter.packageName?.let { packageName ->
                    item(key = "app") {
                        InputChip(
                            selected = true,
                            onClick = { onFilter { it.copy(packageName = null) } },
                            label = { Text(packageName) },
                            trailingIcon = {
                                Icon(Icons.Filled.Close, contentDescription = "Show all apps", modifier = Modifier.size(18.dp))
                            },
                        )
                    }
                }
                item(key = "all") {
                    FilterChip(selected = filter.type == null, onClick = { onFilter { it.copy(type = null) } }, label = { Text("All") })
                }
                items(types, key = { "type:${it.type}" }) { (type) ->
                    FilterChip(
                        selected = filter.type == type,
                        onClick = { onFilter { it.copy(type = if (it.type == type) null else type) } },
                        label = { Text(eventTypeLabel(type)) },
                        leadingIcon = { EventTypeIcon(type, size = 18.dp) },
                    )
                }
            }
        }

        Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)) {
            Text(
                "${formatCount(saved)} saved, kept for 30 days",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.align(Alignment.CenterStart),
            )
            if (frozen != null) {
                val status = WazuhThemeColors.status
                StatusPill(
                    "Paused",
                    status.warning,
                    status.warningContainer,
                    compact = true,
                    modifier = Modifier.align(Alignment.CenterEnd),
                )
            }
        }

        when {
            shown == null -> Unit
            shown.isEmpty() -> EmptyEvents(if (filter.active) "No events match the filter" else "No events yet")
            else -> LazyColumn(
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                days.forEach { (day, groups) ->
                    item(key = "day:$day") {
                        Text(
                            formatDay(day),
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 8.dp),
                        )
                    }
                    items(groups, key = { it.key }) { EventCard(it, onOpenApp) }
                }
                // Fewer rows than asked for means the end of the history.
                if (frozen == null && shown.size >= filter.limit) {
                    item(key = "more") { LaunchedEffect(filter.limit) { onLoadMore() } }
                }
            }
        }
    }
}

@Composable
private fun EmptyEvents(message: String) {
    Column(
        Modifier.fillMaxWidth().padding(top = 48.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            AppIcons.VerifiedUser,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.outlineVariant,
            modifier = Modifier.size(56.dp),
        )
        Text(message, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
    }
}
