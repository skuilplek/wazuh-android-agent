package io.github.hannescoetzee.wazuhagent.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.hannescoetzee.wazuhagent.admin.AppRestriction
import io.github.hannescoetzee.wazuhagent.collectors.AppDetails
import io.github.hannescoetzee.wazuhagent.collectors.AppRisk
import io.github.hannescoetzee.wazuhagent.collectors.AppSource
import io.github.hannescoetzee.wazuhagent.queue.HistoryEvent
import io.github.hannescoetzee.wazuhagent.ui.components.AppIcon
import io.github.hannescoetzee.wazuhagent.ui.components.CompactEventRow
import io.github.hannescoetzee.wazuhagent.ui.components.ScreenHeader
import io.github.hannescoetzee.wazuhagent.ui.components.SectionCard
import io.github.hannescoetzee.wazuhagent.ui.components.formatDate
import kotlinx.coroutines.launch

@Composable
fun AppDetailScreen(
    packageName: String,
    viewModel: AppsViewModel,
    networkViewModel: NetworkViewModel,
    onBack: () -> Unit,
    deviceOwner: Boolean,
    restriction: AppRestriction?,
    appChanges: Int,
    onAppCommand: (List<String>, String) -> Unit,
    onOpenProfile: () -> Unit,
    onOpenEvents: () -> Unit,
) {
    var details by remember(packageName) { mutableStateOf<Loadable<AppDetails>>(Loadable.Loading) }
    val eventFlow = remember(packageName) { viewModel.events(packageName) }
    val events by eventFlow.collectAsStateWithLifecycle(emptyList())
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    // Permissions may have been changed in Android's settings meanwhile.
    LifecycleResumeEffect(packageName, restriction, appChanges) {
        val job = scope.launch { details = viewModel.details(packageName) }
        onPauseOrDispose { job.cancel() }
    }

    Column(Modifier.fillMaxSize()) {
        ScreenHeader("App", onBack = onBack)
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            when (val state = details) {
                Loadable.Loading -> Loading()
                // Android treats a hidden app as not installed.
                Loadable.Missing -> if (restriction != null) {
                    AppControlCard(packageName, restriction.label, restriction, removable = true, onAppCommand)
                } else {
                    SectionCard(packageName) {
                        Text("This app is not installed any more.", style = MaterialTheme.typography.bodyMedium)
                    }
                }
                is Loadable.Ready -> {
                    Installed(state.value, onOpenProfile)
                    val app = state.value.app
                    if (deviceOwner && packageName != context.packageName) {
                        AppControlCard(packageName, app.label, restriction, removable = app.source != AppSource.SYSTEM, onAppCommand)
                    }
                }
            }
            AppNetworkCard(packageName, networkViewModel)
            AppEvents(events, onOpenEvents)
        }
    }
}

@Composable
private fun Installed(details: AppDetails, onOpenProfile: () -> Unit) {
    val context = LocalContext.current
    val app = details.app
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(vertical = 4.dp)) {
        AppIcon(app.packageName, size = 56.dp)
        Spacer(Modifier.width(16.dp))
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(app.label, style = MaterialTheme.typography.headlineSmall)
            Text(app.packageName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            AppBadges(app, showSource = true)
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Button(onClick = onOpenProfile, modifier = Modifier.weight(1f)) { Text("App profile") }
        OutlinedButton(
            onClick = {
                val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", app.packageName, null))
                runCatching { context.startActivity(intent) }
            },
            modifier = Modifier.weight(1f),
        ) { Text("Android settings") }
    }
    if (app.risks.isNotEmpty()) RiskCard(app.risks)
    SectionCard("Installation") {
        FactRow("Version", details.version.ifEmpty { "Unknown" })
        FactRow("Installed from", details.installedFrom)
        FactRow("Installed", formatDate(details.installedAt))
        FactRow("Updated", formatDate(details.updatedAt))
    }
    SectionCard("Sensitive permissions") {
        app.special.sorted().forEach { name ->
            Column {
                Text(specialAccessLabel(name), style = MaterialTheme.typography.bodyMedium)
                Text(name.substringAfterLast('.'), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (details.permissions.isEmpty() && app.special.isEmpty()) {
            Text("None granted", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        details.permissions.forEach { permission ->
            Column {
                Text(permission.label, style = MaterialTheme.typography.bodyMedium)
                Text(permission.name, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (details.asksToInstallApps && app.special.isEmpty()) {
            Text(
                "This app can also ask to install other apps. Android does not show whether that is allowed.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun RiskCard(risks: List<AppRisk>) {
    SectionCard("Why this app is risky", icon = Icons.Filled.Warning, iconTint = MaterialTheme.colorScheme.error) {
        risks.forEach { risk ->
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(risk.title, style = MaterialTheme.typography.titleSmall)
                Text(risk.explanation, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Text(
            "Some apps need this access to do their job. If you did not install this one yourself, or do not know what it is for, remove it.",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
private fun AppEvents(events: List<HistoryEvent>, onOpenEvents: () -> Unit) {
    SectionCard(
        "Events",
        action = if (events.isEmpty()) null else ({ TextButton(onClick = onOpenEvents) { Text("See all") } }),
    ) {
        if (events.isEmpty()) {
            Text(
                "No saved events about this app",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            Column {
                events.forEachIndexed { index, event ->
                    if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    CompactEventRow(event, onClick = onOpenEvents)
                }
            }
        }
    }
}

private fun specialAccessLabel(permission: String): String = when (permission.substringAfterLast('.')) {
    "SYSTEM_ALERT_WINDOW" -> "Draw over other apps"
    "REQUEST_INSTALL_PACKAGES" -> "Install other apps"
    "MANAGE_EXTERNAL_STORAGE" -> "All files on the phone"
    "WRITE_SETTINGS" -> "Change system settings"
    "PACKAGE_USAGE_STATS" -> "See which apps are used"
    else -> permission
}

/** A name on the left and its value on the right. */
@Composable
internal fun FactRow(name: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(name, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(16.dp))
        Text(value, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f, fill = false))
    }
}
