package io.github.hannescoetzee.wazuhagent.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.hannescoetzee.wazuhagent.collectors.AppSource
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApp
import io.github.hannescoetzee.wazuhagent.ui.components.AppIcon
import io.github.hannescoetzee.wazuhagent.ui.components.ScreenHeader
import io.github.hannescoetzee.wazuhagent.ui.components.SearchField
import io.github.hannescoetzee.wazuhagent.ui.components.StatusPill
import io.github.hannescoetzee.wazuhagent.ui.theme.WazuhThemeColors

@Composable
fun AppsScreen(viewModel: AppsViewModel, onOpen: (String) -> Unit) {
    val apps by viewModel.apps.collectAsStateWithLifecycle()
    var search by rememberSaveable { mutableStateOf("") }
    var source by rememberSaveable { mutableStateOf<AppSource?>(null) }
    // Also after returning from Android's settings, where an app may have been removed.
    LifecycleResumeEffect(viewModel) {
        viewModel.refresh()
        onPauseOrDispose { }
    }

    Column(Modifier.fillMaxSize()) {
        ScreenHeader("Apps")
        SearchField(search, { search = it }, "Search by name or package", Modifier.padding(horizontal = 16.dp))
        when (val state = apps) {
            Loadable.Loading -> Loading()
            Loadable.Missing -> Message("Could not read the installed apps")
            is Loadable.Ready -> {
                val counts = remember(state.value) { state.value.groupingBy { it.source }.eachCount() }
                LazyRow(
                    contentPadding = PaddingValues(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.padding(top = 8.dp),
                ) {
                    item { FilterChip(source == null, onClick = { source = null }, label = { Text("All ${state.value.size}") }) }
                    items(AppSource.entries) { item ->
                        FilterChip(
                            selected = source == item,
                            onClick = { source = if (source == item) null else item },
                            label = { Text("${item.label} ${counts[item] ?: 0}") },
                        )
                    }
                }
                AppList(remember(state.value, search, source) { filterApps(state.value, search, source) }, onOpen)
            }
        }
    }
}

/** Matching apps by source, sideloaded first. Sources without a match are left out. */
internal fun filterApps(apps: List<InstalledApp>, search: String, source: AppSource?): Map<AppSource, List<InstalledApp>> {
    val needle = search.trim()
    return apps
        .filter { source == null || it.source == source }
        .filter { needle.isEmpty() || it.label.contains(needle, ignoreCase = true) || it.packageName.contains(needle, ignoreCase = true) }
        .groupBy { it.source }
        .toSortedMap()
}

@Composable
private fun AppList(sections: Map<AppSource, List<InstalledApp>>, onOpen: (String) -> Unit) {
    if (sections.isEmpty()) {
        Message("No apps match")
        return
    }
    LazyColumn(contentPadding = PaddingValues(bottom = 16.dp)) {
        sections.forEach { (source, apps) ->
            item(key = source.name) {
                Text(
                    "${source.label} · ${apps.size}",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 4.dp),
                )
            }
            items(apps, key = { it.packageName }) { app ->
                AppRow(app, onClick = { onOpen(app.packageName) })
                HorizontalDivider(Modifier.padding(start = 68.dp, end = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            }
        }
    }
}

@Composable
private fun AppRow(app: InstalledApp, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppIcon(app.packageName)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(app.label, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                app.packageName,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            AppBadges(app, showSource = false)
        }
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = MaterialTheme.colorScheme.outline)
    }
}

/** What stands out about an app. The list leaves out the source, which is its section title. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AppBadges(app: InstalledApp, showSource: Boolean) {
    val status = WazuhThemeColors.status
    val warnings = app.access.sorted().map { it.label } + listOfNotNull("Debuggable".takeIf { app.debuggable })
    if (!showSource && warnings.isEmpty() && app.enabled) return
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
        modifier = Modifier.padding(top = 2.dp),
    ) {
        if (showSource) {
            if (app.source == AppSource.SIDELOADED) {
                StatusPill(app.source.label, status.warning, status.warningContainer, compact = true)
            } else {
                StatusPill(app.source.label, status.neutral, status.neutralContainer, compact = true)
            }
        }
        warnings.forEach { StatusPill(it, status.warning, status.warningContainer, compact = true) }
        if (!app.enabled) StatusPill("Disabled", status.neutral, status.neutralContainer, compact = true)
    }
}

@Composable
internal fun Loading() {
    Box(Modifier.fillMaxWidth().padding(top = 48.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
}

@Composable
internal fun Message(text: String) {
    Box(Modifier.fillMaxWidth().padding(top = 48.dp, start = 16.dp, end = 16.dp), contentAlignment = Alignment.Center) {
        Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
