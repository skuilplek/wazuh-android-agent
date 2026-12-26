package io.github.hannescoetzee.wazuhagent.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.hannescoetzee.wazuhagent.DeviceInfo
import io.github.hannescoetzee.wazuhagent.collectors.Capabilities
import io.github.hannescoetzee.wazuhagent.collectors.Capability
import io.github.hannescoetzee.wazuhagent.collectors.PostureWorker
import io.github.hannescoetzee.wazuhagent.deep.DeepMethod
import io.github.hannescoetzee.wazuhagent.deep.DeepMonitor
import io.github.hannescoetzee.wazuhagent.deep.ShizukuReader
import io.github.hannescoetzee.wazuhagent.export.LogExport
import io.github.hannescoetzee.wazuhagent.ui.components.ScreenHeader
import io.github.hannescoetzee.wazuhagent.ui.components.SectionCard
import io.github.hannescoetzee.wazuhagent.ui.components.relativeTime
import io.github.hannescoetzee.wazuhagent.ui.components.rememberNow
import io.github.hannescoetzee.wazuhagent.ui.theme.WazuhThemeColors
import kotlinx.coroutines.delay

private val DEVICE_OWNER_CAPABILITIES = listOf(
    Capabilities.DEVICE_OWNER,
    Capabilities.SECURITY_LOGGING,
    Capabilities.NETWORK_LOGGING,
)

@Composable
fun SettingsScreen(
    ui: UiState,
    capabilities: List<Capability>,
    permissions: PermissionActions,
    onFormChange: ((SetupForm) -> SetupForm) -> Unit,
    onEnroll: () -> Unit,
    onSave: () -> Unit,
    onForget: () -> Unit,
    onClearPassword: () -> Unit,
    onOrgPolicy: (Boolean) -> Unit,
    onExport: (Uri) -> Unit,
) {
    val byName = capabilities.associateBy { it.name }
    Column(Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState())) {
        ScreenHeader("Settings")
        Column(
            Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ManagerCard(ui, onFormChange, onEnroll, onSave, onClearPassword)
            ui.enrollment?.let { EnrollmentCard(it, onForget) }

            SectionCard(title = "Permissions") {
                PermissionActions.GRANTABLE.mapNotNull { byName[it] }.forEachIndexed { index, capability ->
                    if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    PermissionRow(capability, permissions.forCapability(capability.name))
                }
            }

            SectionCard(title = "Device Owner features") {
                Text(
                    "Security and network logs need the app provisioned as Device Owner on a factory-reset phone.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                DEVICE_OWNER_CAPABILITIES.mapNotNull { byName[it] }.forEachIndexed { index, capability ->
                    if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    PermissionRow(capability, onRequest = null)
                }
                if (byName[Capabilities.DEVICE_OWNER]?.available == true) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.weight(1f)) {
                            Text("Organization policy", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Block sideloading, install system updates automatically, and require a medium screen lock.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = ui.orgPolicy,
                            onCheckedChange = onOrgPolicy,
                            modifier = Modifier.semantics { contentDescription = "Organization policy" },
                        )
                    }
                }
            }

            DeepCard()

            ExportCard(onExport)

            Text(
                "Wazuh Android Agent ${DeviceInfo.appVersion}",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
            )
        }
    }
}

@Composable
private fun DeepCard() {
    val context = LocalContext.current
    val status by DeepMonitor.status.collectAsStateWithLifecycle()
    var method by remember { mutableStateOf(DeepMonitor.method(context)) }
    val now by rememberNow(5_000)
    val choose = { choice: DeepMethod ->
        DeepMonitor.setMethod(context, choice)
        method = choice
        when (choice) {
            DeepMethod.OFF -> Unit
            DeepMethod.PERMISSION, DeepMethod.ROOT -> PostureWorker.checkDeepNow(context)
            DeepMethod.SHIZUKU -> ShizukuReader.requestAccess { PostureWorker.checkDeepNow(context) }
        }
    }
    SectionCard(title = "Deep monitoring") {
        Text(
            "Reports apps that use the microphone, camera, location, clipboard or screen while they are not open, " +
                "and special access. Root and Shizuku also find open ports and unusual programs. Android hides all this, " +
                "so choose how the agent may read it. Checked about every 15 minutes.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            DeepMethod.entries.forEach { FilterChip(selected = method == it, onClick = { choose(it) }, label = { Text(it.label) }) }
        }
        if (method != DeepMethod.OFF) {
            val problem = status.problem
            val lastCheck = status.lastCheck
            Text(
                problem ?: if (lastCheck == null) "Checking" else "Working. Last check ${relativeTime(now, lastCheck)}",
                style = MaterialTheme.typography.bodyMedium,
                color = if (problem != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            )
            if (method == DeepMethod.PERMISSION && problem != null && !DeepMonitor.permissionGranted(context)) {
                GrantCommand(context.packageName, onGranted = { choose(DeepMethod.PERMISSION) })
            } else if (problem != null) {
                OutlinedButton(onClick = { choose(method) }) { Text("Try again") }
            }
        }
    }
}

/** Shown until the command was run. It is run on a computer, so nothing tells this screen; it looks every few seconds. */
@Composable
private fun GrantCommand(packageName: String, onGranted: () -> Unit) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val command = DeepMonitor.grantCommand(packageName)
    LaunchedEffect(Unit) {
        while (!DeepMonitor.permissionGranted(context)) delay(2_000)
        onGranted()
    }
    Text(
        "Turn on USB debugging, connect the phone to a computer with ADB, and run this command once. " +
            "It lets the agent read Android's system reports and which apps are used. It keeps working after a restart, " +
            "until the agent is uninstalled. Turn USB debugging off again afterwards.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    SelectionContainer {
        Text(command, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
    }
    OutlinedButton(onClick = { clipboard.setText(AnnotatedString(command)) }) { Text("Copy command") }
}

@Composable
private fun ExportCard(onExport: (Uri) -> Unit) {
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { it?.let(onExport) }
    SectionCard(title = "Export logs") {
        Text(
            "Saves the events, apps, recorded domains and traffic as CSV files in one ZIP. " +
                "It is not encrypted and shows a lot about how this phone is used, so choose who gets it.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedButton(
            onClick = { runCatching { picker.launch(LogExport.fileName()) } },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Export") }
    }
}

@Composable
private fun ManagerCard(
    ui: UiState,
    onFormChange: ((SetupForm) -> SetupForm) -> Unit,
    onEnroll: () -> Unit,
    onSave: () -> Unit,
    onClearPassword: () -> Unit,
) {
    val form = ui.form
    // Hidden again once the field is emptied, for example after enrolling.
    var showPassword by rememberSaveable(form.password.isEmpty()) { mutableStateOf(false) }
    val usesSavedPassword = form.password.isEmpty() && ui.hasSavedPassword
    SectionCard(title = "Manager connection") {
        if (ui.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        OutlinedTextField(
            value = form.host, onValueChange = { v -> onFormChange { it.copy(host = v) } },
            label = { Text("Manager address") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            placeholder = { Text("wazuh.example.com") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedTextField(
                value = form.enrollPort, onValueChange = { v -> onFormChange { it.copy(enrollPort = v) } },
                label = { Text("Enroll port") }, singleLine = true, modifier = Modifier.weight(1f),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            )
            OutlinedTextField(
                value = form.port, onValueChange = { v -> onFormChange { it.copy(port = v) } },
                label = { Text("Agent port") }, singleLine = true, modifier = Modifier.weight(1f),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            )
        }
        OutlinedTextField(
            value = form.password, onValueChange = { v -> onFormChange { it.copy(password = v) } },
            label = { Text("Enrollment password (optional)") }, singleLine = true,
            visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                if (form.password.isNotEmpty()) {
                    TextButton(onClick = { showPassword = !showPassword }) { Text(if (showPassword) "Hide" else "Show") }
                } else if (usesSavedPassword) {
                    TextButton(onClick = onClearPassword) { Text("Clear") }
                }
            },
            supportingText = if (usesSavedPassword) {
                { Text("A saved password is used. It is deleted after enrollment.") }
            } else {
                null
            },
            modifier = Modifier.fillMaxWidth(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        )
        OutlinedTextField(
            value = form.certPin, onValueChange = { v -> onFormChange { it.copy(certPin = v) } },
            label = { Text("Manager certificate SHA-256 (optional)") }, singleLine = true,
            supportingText = {
                Text(
                    if (ui.hasSavedPin) {
                        "Leave empty to keep the saved fingerprint for this manager."
                    } else {
                        "Enrollment is refused if the manager's certificate differs. Leave empty to trust the first one seen."
                    },
                )
            },
            modifier = Modifier.fillMaxWidth(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, autoCorrectEnabled = false),
        )
        OutlinedTextField(
            value = form.agentName, onValueChange = { v -> onFormChange { it.copy(agentName = v) } },
            label = { Text("Agent name") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedTextField(
                value = form.groups, onValueChange = { v -> onFormChange { it.copy(groups = v) } },
                label = { Text("Groups") }, singleLine = true, modifier = Modifier.weight(2f),
                supportingText = { Text("Must exist on the manager") },
            )
            OutlinedTextField(
                value = form.keepaliveSeconds, onValueChange = { v -> onFormChange { it.copy(keepaliveSeconds = v) } },
                label = { Text("Keepalive") }, singleLine = true, modifier = Modifier.weight(1f),
                suffix = { Text("s") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(onClick = onEnroll, enabled = !ui.busy, modifier = Modifier.weight(1f).height(48.dp)) {
                Text(if (ui.enrollment == null) "Enroll" else "Re-enroll")
            }
            OutlinedButton(onClick = onSave, enabled = !ui.busy, modifier = Modifier.weight(1f).height(48.dp)) {
                Text("Save")
            }
        }
    }
}

@Composable
private fun EnrollmentCard(info: EnrollmentInfo, onForget: () -> Unit) {
    var confirming by rememberSaveable { mutableStateOf(false) }
    SectionCard(title = "Enrollment", icon = Icons.Filled.Lock) {
        LabeledValue("Agent", "${info.agentId} · ${info.agentName}")
        LabeledValue("Wazuh protocol version", info.agentVersion ?: "default")
        info.certSha256?.let {
            LabeledValue("Pinned manager certificate (SHA-256)", it.chunked(2).joinToString(":"), monospace = true)
        }
        TextButton(
            onClick = { confirming = true },
            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
        ) { Text("Forget enrollment") }
    }
    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text("Forget enrollment?") },
            text = {
                Text(
                    "This deletes the agent key and any queued events from this phone. " +
                        "Also remove agent ${info.agentId} on the manager to free the name ${info.agentName}.",
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirming = false
                        onForget()
                    },
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                ) { Text("Forget") }
            },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun LabeledValue(label: String, value: String, monospace: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            value,
            style = if (monospace) MaterialTheme.typography.bodySmall else MaterialTheme.typography.bodyLarge,
            fontFamily = if (monospace) FontFamily.Monospace else null,
        )
    }
}

/** A capability with its state; [onRequest] adds an Allow button when the user can grant it. */
@Composable
private fun PermissionRow(capability: Capability, onRequest: (() -> Unit)?) {
    val status = WazuhThemeColors.status
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Icon(
            PermissionActions.icon(capability.name),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(capability.label, style = MaterialTheme.typography.bodyMedium)
            if (!capability.available) {
                Text(capability.reason, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.width(8.dp))
        when {
            capability.available -> Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = status.success, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text(
                    if (onRequest != null) "Granted" else "Active",
                    style = MaterialTheme.typography.labelLarge,
                    color = status.success,
                )
            }
            onRequest != null -> FilledTonalButton(onClick = onRequest) { Text("Allow") }
            else -> Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Info, contentDescription = null, tint = status.neutral, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Limited", style = MaterialTheme.typography.labelLarge, color = status.neutral)
            }
        }
    }
}
