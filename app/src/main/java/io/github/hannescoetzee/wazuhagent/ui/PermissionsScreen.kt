package io.github.hannescoetzee.wazuhagent.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.hannescoetzee.wazuhagent.collectors.AppSource
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApp
import io.github.hannescoetzee.wazuhagent.collectors.PermissionGroup
import io.github.hannescoetzee.wazuhagent.ui.components.ScreenHeader

/** Which apps hold which access. Reads only; Android's own settings change a permission. */
@Composable
fun PermissionsScreen(viewModel: AppsViewModel, onOpenApp: (String) -> Unit) {
    val state by viewModel.apps.collectAsStateWithLifecycle()
    var openGroup by rememberSaveable { mutableStateOf<PermissionGroup?>(null) }
    var showSystem by rememberSaveable { mutableStateOf(false) }

    Column(Modifier.fillMaxSize()) {
        val group = openGroup
        ScreenHeader(group?.label ?: "Permissions", onBack = if (group == null) null else ({ openGroup = null }))
        when (val apps = state) {
            Loadable.Loading -> Loading()
            Loadable.Missing -> Message("Could not read the installed apps")
            is Loadable.Ready -> {
                val holders = remember(apps.value, showSystem) { permissionHolders(apps.value, showSystem) }
                SystemAppsSwitch(showSystem) { showSystem = it }
                if (group == null) {
                    Groups(holders) { openGroup = it }
                } else {
                    BackHandler { openGroup = null }
                    Holders(group, holders.getValue(group), onOpenApp)
                }
            }
        }
    }
}

/** Apps holding each group, by name. */
internal fun permissionHolders(apps: List<InstalledApp>, includeSystem: Boolean): Map<PermissionGroup, List<InstalledApp>> {
    val shown = apps.filter { includeSystem || it.source != AppSource.SYSTEM }
    return PermissionGroup.entries.associateWith { group -> shown.filter(group::heldBy) }
}

@Composable
private fun SystemAppsSwitch(checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
        Text("Show system apps", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Switch(checked, onChange, Modifier.semantics { contentDescription = "Show system apps" })
    }
}

@Composable
private fun Groups(holders: Map<PermissionGroup, List<InstalledApp>>, onOpen: (PermissionGroup) -> Unit) {
    LazyColumn(contentPadding = PaddingValues(bottom = 16.dp)) {
        items(PermissionGroup.entries, key = { it.name }) { group ->
            val count = holders.getValue(group).size
            Row(
                Modifier.fillMaxWidth().clickable { onOpen(group) }.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(group.label, style = MaterialTheme.typography.bodyLarge)
                    Text(group.explanation, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Spacer(Modifier.width(12.dp))
                Text(
                    if (count == 1) "1 app" else "$count apps",
                    style = MaterialTheme.typography.labelLarge,
                    color = if (count > 0) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = MaterialTheme.colorScheme.outline)
            }
            HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
        }
    }
}

@Composable
private fun Holders(group: PermissionGroup, apps: List<InstalledApp>, onOpenApp: (String) -> Unit) {
    Text(
        group.explanation,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
    )
    if (apps.isEmpty()) {
        Message("No app has this access")
        return
    }
    LazyColumn(contentPadding = PaddingValues(bottom = 16.dp)) {
        items(apps, key = { it.packageName }) { app ->
            AppRow(app, onClick = { onOpenApp(app.packageName) })
            HorizontalDivider(Modifier.padding(start = 68.dp, end = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
        }
    }
}
