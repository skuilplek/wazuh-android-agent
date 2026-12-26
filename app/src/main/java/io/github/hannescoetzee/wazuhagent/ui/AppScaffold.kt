package io.github.hannescoetzee.wazuhagent.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.hannescoetzee.wazuhagent.collectors.Capabilities
import io.github.hannescoetzee.wazuhagent.collectors.Capability
import io.github.hannescoetzee.wazuhagent.dns.DnsRecording
import io.github.hannescoetzee.wazuhagent.ui.theme.AppIcons

enum class Tab(val label: String) {
    STATUS("Status"),
    EVENTS("Events"),
    APPS("Apps"),
    PERMISSIONS("Permissions"),
    SETTINGS("Settings");

    val icon: ImageVector
        get() = when (this) {
            STATUS -> AppIcons.VerifiedUser
            EVENTS -> Icons.AutoMirrored.Filled.List
            APPS -> AppIcons.Apps
            PERMISSIONS -> AppIcons.Key
            SETTINGS -> Icons.Filled.Settings
        }
}

/** Screens opened from the Status tab. */
enum class StatusPage { NETWORK, CHANGES }

@Composable
fun AppScaffold(
    viewModel: MainViewModel,
    appsViewModel: AppsViewModel,
    networkViewModel: NetworkViewModel,
    capabilities: List<Capability>,
    suPresent: Boolean,
    permissions: PermissionActions,
) {
    val ui by viewModel.ui.collectAsStateWithLifecycle()
    val status by viewModel.status.collectAsStateWithLifecycle()
    val queueSize by viewModel.queueSize.collectAsStateWithLifecycle()
    val findings by viewModel.findings.collectAsStateWithLifecycle()
    LifecycleResumeEffect(viewModel) {
        viewModel.refreshFindings()
        onPauseOrDispose { }
    }

    var tab by rememberSaveable { mutableStateOf<Tab?>(null) }
    val apps by appsViewModel.apps.collectAsStateWithLifecycle()
    val riskyApps = remember(apps) { (apps as? Loadable.Ready)?.value.orEmpty().filter { it.risks.isNotEmpty() } }
    LaunchedEffect(ui.loaded) {
        if (ui.loaded && tab == null) tab = if (ui.enrollment == null) Tab.SETTINGS else Tab.STATUS
    }
    BackHandler(tab != null && tab != Tab.STATUS) { tab = Tab.STATUS }

    // The app open on the Apps tab, and the tab it was opened from.
    var openApp by rememberSaveable { mutableStateOf<String?>(null) }
    var openProfile by rememberSaveable { mutableStateOf(false) }
    var openedFrom by rememberSaveable { mutableStateOf(Tab.APPS) }
    val showApp = { packageName: String, from: Tab ->
        openApp = packageName
        openProfile = false
        openedFrom = from
        tab = Tab.APPS
    }

    // A screen that covers the Status tab.
    var statusPage by rememberSaveable { mutableStateOf<StatusPage?>(null) }
    val restrictions by viewModel.restrictions.collectAsStateWithLifecycle()
    val appChanges by viewModel.appChanges.collectAsStateWithLifecycle()
    val recordingDns by DnsRecording.running.collectAsStateWithLifecycle()
    val deviceOwner = capabilities.any { it.name == Capabilities.DEVICE_OWNER && it.available }

    // Also after returning from Android's settings, where an app may have been removed or a permission changed.
    LifecycleResumeEffect(appsViewModel, tab, openApp, appChanges) {
        appsViewModel.refresh()
        viewModel.refreshRestrictions()
        onPauseOrDispose { }
    }

    val snackbar = remember { SnackbarHostState() }
    var snackIsError by remember { mutableStateOf(false) }
    LaunchedEffect(ui.message) {
        val message = ui.message ?: return@LaunchedEffect
        snackIsError = ui.isError
        snackbar.showSnackbar(
            message,
            withDismissAction = true,
            duration = if (ui.isError) SnackbarDuration.Long else SnackbarDuration.Short,
        )
        viewModel.consumeMessage(message)
    }

    val attentionCount = findings.size + riskyApps.size + capabilities.missingGrantable(suPresent).size
    val stateHolder = rememberSaveableStateHolder()

    Scaffold(
        snackbarHost = {
            SnackbarHost(snackbar) { data ->
                val colors = MaterialTheme.colorScheme
                Snackbar(
                    data,
                    containerColor = if (snackIsError) colors.errorContainer else colors.inverseSurface,
                    contentColor = if (snackIsError) colors.onErrorContainer else colors.inverseOnSurface,
                    dismissActionContentColor = if (snackIsError) colors.onErrorContainer else colors.inverseOnSurface,
                )
            }
        },
        bottomBar = {
            NavigationBar {
                Tab.entries.forEach { item ->
                    NavigationBarItem(
                        selected = tab == item,
                        onClick = {
                            // A tab starts at its first page.
                            if (item == Tab.APPS) openApp = null
                            if (item == Tab.STATUS) statusPage = null
                            tab = item
                        },
                        icon = {
                            BadgedBox(badge = { if (item == Tab.STATUS && attentionCount > 0) Badge { Text("$attentionCount") } }) {
                                Icon(item.icon, contentDescription = null)
                            }
                        },
                        label = { Text(item.label) },
                    )
                }
            }
        },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding)) {
            val current = tab ?: return@Box
            stateHolder.SaveableStateProvider(current.name) {
                when (current) {
                    Tab.STATUS -> if (statusPage != null) {
                        val close = { statusPage = null }
                        BackHandler(onBack = close)
                        when (statusPage) {
                            StatusPage.NETWORK -> NetworkScreen(
                                networkViewModel,
                                onUsageAccess = permissions.usageAccess,
                                onBack = close,
                                onOpenApp = { showApp(it, Tab.STATUS) },
                            )
                            StatusPage.CHANGES -> ChangesScreen(
                                restrictions = restrictions,
                                orgPolicy = ui.orgPolicy,
                                recordingDns = recordingDns,
                                onBack = close,
                                onOpenApp = { showApp(it, Tab.STATUS) },
                                onAppCommand = viewModel::controlApp,
                                onOrgPolicyOff = { viewModel.setOrgPolicy(false) },
                                onRecordingOff = { networkViewModel.setRecording(false) },
                            )
                            null -> Unit
                        }
                    } else {
                        val events by viewModel.recentEvents.collectAsStateWithLifecycle()
                        val activity by viewModel.activity.collectAsStateWithLifecycle()
                        val activityRange by viewModel.activityRange.collectAsStateWithLifecycle()
                        StatusScreen(
                            ui = ui,
                            status = status,
                            queueSize = queueSize,
                            capabilities = capabilities,
                            suPresent = suPresent,
                            findings = findings,
                            riskyApps = riskyApps,
                            events = events,
                            activity = activity,
                            activityRange = activityRange,
                            permissions = permissions,
                            onActivityRange = viewModel::setActivityRange,
                            onStart = viewModel::startAgent,
                            onStop = viewModel::stopAgent,
                            onOpenEvents = {
                                viewModel.filterEvents { EventFilter() }
                                tab = Tab.EVENTS
                            },
                            onOpenSettings = { tab = Tab.SETTINGS },
                            onOpenApp = { showApp(it, Tab.STATUS) },
                            changes = restrictions.size + (if (ui.orgPolicy) 1 else 0) + (if (recordingDns) 1 else 0),
                            onOpenPage = { statusPage = it },
                        )
                    }
                    Tab.EVENTS -> {
                        val events by viewModel.events.collectAsStateWithLifecycle()
                        val types by viewModel.eventTypes.collectAsStateWithLifecycle()
                        val filter by viewModel.eventFilter.collectAsStateWithLifecycle()
                        EventsScreen(
                            events = events,
                            types = types,
                            filter = filter,
                            onFilter = viewModel::filterEvents,
                            onLoadMore = viewModel::loadMoreEvents,
                            onClear = viewModel::clearHistory,
                            onOpenApp = { showApp(it, Tab.EVENTS) },
                        )
                    }
                    Tab.APPS -> {
                        val packageName = openApp
                        // Each page keeps its own scroll position while another one covers it.
                        val pages = rememberSaveableStateHolder()
                        val closeApp = {
                            openApp = null
                            tab = openedFrom
                        }
                        when {
                            packageName == null -> pages.SaveableStateProvider("list") {
                                AppsScreen(appsViewModel, onOpen = { showApp(it, Tab.APPS) })
                            }
                            openProfile -> {
                                BackHandler { openProfile = false }
                                AppProfileScreen(packageName, appsViewModel, onBack = { openProfile = false })
                            }
                            else -> pages.SaveableStateProvider(packageName) {
                                BackHandler(onBack = closeApp)
                                AppDetailScreen(
                                    packageName,
                                    appsViewModel,
                                    networkViewModel,
                                    onBack = closeApp,
                                    deviceOwner = deviceOwner,
                                    restriction = restrictions.find { it.packageName == packageName },
                                    appChanges = appChanges,
                                    onAppCommand = viewModel::controlApp,
                                    onOpenProfile = { openProfile = true },
                                    onOpenEvents = {
                                        viewModel.filterEvents { EventFilter(packageName = packageName) }
                                        tab = Tab.EVENTS
                                    },
                                )
                            }
                        }
                    }
                    Tab.PERMISSIONS -> PermissionsScreen(appsViewModel, onOpenApp = { showApp(it, Tab.PERMISSIONS) })
                    Tab.SETTINGS -> SettingsScreen(
                        ui = ui,
                        capabilities = capabilities,
                        permissions = permissions,
                        onFormChange = viewModel::updateForm,
                        onEnroll = viewModel::enroll,
                        onSave = viewModel::saveSettings,
                        onForget = viewModel::forgetEnrollment,
                        onClearPassword = viewModel::clearSavedPassword,
                        onOrgPolicy = viewModel::setOrgPolicy,
                        onExport = viewModel::export,
                    )
                }
            }
        }
    }
}
