package io.github.hannescoetzee.wazuhagent.ui

import android.app.Activity
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.hannescoetzee.wazuhagent.deep.DeepMonitor
import io.github.hannescoetzee.wazuhagent.dns.DnsRecording
import io.github.hannescoetzee.wazuhagent.traffic.AppTraffic
import io.github.hannescoetzee.wazuhagent.ui.components.AppIcon
import io.github.hannescoetzee.wazuhagent.ui.components.ScreenHeader
import io.github.hannescoetzee.wazuhagent.ui.components.SectionCard
import io.github.hannescoetzee.wazuhagent.ui.components.formatCount
import io.github.hannescoetzee.wazuhagent.ui.components.relativeTime
import io.github.hannescoetzee.wazuhagent.ui.theme.AppIcons

/** What each app sent and received, and the switch for DNS recording. */
@Composable
fun NetworkScreen(viewModel: NetworkViewModel, onUsageAccess: () -> Unit, onBack: () -> Unit, onOpenApp: (String) -> Unit) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val running by DnsRecording.running.collectAsStateWithLifecycle()
    // Usage Access may have been granted, or the VPN turned off, in Android's settings meanwhile.
    LifecycleResumeEffect(viewModel) {
        viewModel.refresh()
        onPauseOrDispose { }
    }
    LaunchedEffect(running) { viewModel.refresh() }

    Column(Modifier.fillMaxSize()) {
        ScreenHeader("Network", onBack = onBack)
        LazyColumn(contentPadding = PaddingValues(bottom = 16.dp)) {
            item("dns") { DnsCard(state, viewModel, Modifier.padding(horizontal = 16.dp)) }
            item("title") { TrafficHeader(state, viewModel::setRange) }
            if (!state.usageAccess) {
                item("access") { UsageAccessNeeded(onUsageAccess) }
                return@LazyColumn
            }
            when (val traffic = state.traffic) {
                Loadable.Loading -> item("loading") { Loading() }
                Loadable.Missing -> item("missing") { Message("Could not read the traffic") }
                is Loadable.Ready -> {
                    if (traffic.value.isEmpty()) item("empty") { Message("No traffic in this period") }
                    items(traffic.value, key = { it.uid }) { app ->
                        TrafficRow(app, state.offScreen[app.uid], onOpenApp)
                        HorizontalDivider(Modifier.padding(start = 68.dp, end = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
                    }
                }
            }
        }
    }
}

@Composable
private fun TrafficHeader(state: NetworkState, onRange: (TrafficRange) -> Unit) {
    Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp)) {
        Text("Data per app", style = MaterialTheme.typography.titleMedium)
        Text(
            "Wi-Fi and mobile data, most sent first",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (state.usageAccess) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TrafficRange.entries.forEach { range ->
                    FilterChip(selected = state.range == range, onClick = { onRange(range) }, label = { Text(range.label) })
                }
            }
        }
    }
}

@Composable
private fun UsageAccessNeeded(onUsageAccess: () -> Unit) {
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Android shows traffic per app only to apps with Usage Access.", style = MaterialTheme.typography.bodyMedium)
        Button(onClick = onUsageAccess) { Text("Allow Usage Access") }
    }
}

@Composable
private fun TrafficRow(app: AppTraffic, offScreen: Long?, onOpenApp: (String) -> Unit) {
    val context = LocalContext.current
    fun size(bytes: Long) = Formatter.formatShortFileSize(context, bytes)
    val name = app.packageName
    Row(
        Modifier
            .fillMaxWidth()
            .then(if (name != null) Modifier.clickable { onOpenApp(name) } else Modifier)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppIcon(name.orEmpty())
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(app.label, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (offScreen != null && name != null) {
                Text(
                    "${size(offScreen)} sent while not on screen",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(horizontalAlignment = Alignment.End) {
            Text("${size(app.traffic.sent)} sent", style = MaterialTheme.typography.labelLarge)
            Text(
                "${size(app.traffic.received)} received",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun DnsCard(state: NetworkState, viewModel: NetworkViewModel, modifier: Modifier) {
    val context = LocalContext.current
    val hosts by viewModel.hosts.collectAsStateWithLifecycle(0)
    val bypassed by DnsRecording.bypassed.collectAsStateWithLifecycle()
    var explaining by rememberSaveable { mutableStateOf(false) }
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) viewModel.setRecording(true)
    }

    SectionCard("Domains", modifier, icon = AppIcons.Dns) {
        when {
            state.deviceOwner -> Explanation("The Device Owner network log records which app looks up which domain, and sends it to the manager.")
            !DnsRecording.supported -> Explanation("Recording which app looks up which domain needs Android 10 or later.")
            else -> {
                SwitchRow("Record domains", "Notes which app looks up which domain. Uses the phone's VPN slot.", state.recording) {
                    if (it) explaining = true else viewModel.setRecording(false)
                }
                if (state.recording) {
                    SwitchRow("Send to the manager", "Off: the domains stay on this phone.", state.sending, viewModel::setSending)
                    if (bypassed) {
                        Text(
                            "Private DNS is set to a provider in Android's settings, so most lookups go straight to it and are not recorded.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
        }
        if (hosts > 0) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "${formatCount(hosts)} ${if (hosts == 1) "domain" else "domains"} recorded in the last 30 days. Open an app to see its own.",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = viewModel::clearLookups) { Text("Clear") }
            }
        }
    }

    if (explaining) {
        AlertDialog(
            onDismissRequest = { explaining = false },
            title = { Text("Record domains?") },
            text = {
                Text(
                    "Android will ask to allow a VPN. It stays on this phone and carries only DNS lookups, " +
                        "which go on to your network's own DNS servers. Other traffic does not pass through it.\n\n" +
                        "Android allows one VPN at a time, so another VPN app will disconnect.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    explaining = false
                    val intent = DnsRecording.consent(context)
                    if (intent == null) viewModel.setRecording(true) else runCatching { consent.launch(intent) }
                }) { Text("Continue") }
            },
            dismissButton = { TextButton(onClick = { explaining = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun Explanation(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun SwitchRow(title: String, detail: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked, onChange, Modifier.semantics { contentDescription = title })
    }
}

/** Traffic and domains of one app, for its detail screen. */
@Composable
fun AppNetworkCard(packageName: String, viewModel: NetworkViewModel) {
    val context = LocalContext.current
    var traffic by remember(packageName) { mutableStateOf<AppUse?>(null) }
    LaunchedEffect(packageName) { traffic = viewModel.use(packageName) }
    val hostFlow = remember(packageName) { viewModel.hosts(packageName) }
    val hosts by hostFlow.collectAsStateWithLifecycle(emptyList())
    var showAll by rememberSaveable(packageName) { mutableStateOf(false) }
    val now = remember(hosts) { System.currentTimeMillis() }

    val allConnections by DeepMonitor.connections.collectAsStateWithLifecycle()
    val connections = remember(packageName, allConnections) { viewModel.uidOf(packageName)?.let(allConnections::get).orEmpty() }

    val used = traffic
    if (used == null && hosts.isEmpty() && connections.isEmpty()) return
    SectionCard("Network") {
        if (used != null) {
            fun size(bytes: Long) = Formatter.formatShortFileSize(context, bytes)
            FactRow("Sent in 24 hours", size(used.day.sent))
            FactRow("While not on screen", size(used.dayOffScreen))
            FactRow("Sent in 7 days", size(used.week.sent))
            FactRow("Received in 7 days", size(used.week.received))
        }
        if (connections.isNotEmpty()) {
            Text("Connected at the last deep check", style = MaterialTheme.typography.titleSmall)
            connections.take(MAX_CONNECTIONS).forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
        }
        if (hosts.isNotEmpty()) {
            Text("Domains looked up", style = MaterialTheme.typography.titleSmall)
            hosts.take(if (showAll) hosts.size else SHORT_LIST).forEach { host ->
                Column {
                    Text(host.host, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "${formatCount(host.count)} ${if (host.count == 1) "lookup" else "lookups"}, last ${relativeTime(now, host.lastSeen)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (hosts.size > SHORT_LIST) {
                TextButton(onClick = { showAll = !showAll }) { Text(if (showAll) "Show fewer" else "Show all ${formatCount(hosts.size)}") }
            }
        }
    }
}

private const val SHORT_LIST = 5
private const val MAX_CONNECTIONS = 20
