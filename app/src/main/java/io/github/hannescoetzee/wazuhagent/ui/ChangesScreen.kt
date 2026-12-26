package io.github.hannescoetzee.wazuhagent.ui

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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.hannescoetzee.wazuhagent.admin.AppRestriction
import io.github.hannescoetzee.wazuhagent.ui.components.AppIcon
import io.github.hannescoetzee.wazuhagent.ui.components.ScreenHeader
import io.github.hannescoetzee.wazuhagent.ui.components.SectionCard
import io.github.hannescoetzee.wazuhagent.ui.components.formatDate

/** What the agent holds back or changed on this phone, each with its undo. */
@Composable
fun ChangesScreen(
    restrictions: List<AppRestriction>,
    orgPolicy: Boolean,
    recordingDns: Boolean,
    onBack: () -> Unit,
    onOpenApp: (String) -> Unit,
    onAppCommand: (List<String>, String) -> Unit,
    onOrgPolicyOff: () -> Unit,
    onRecordingOff: () -> Unit,
) {
    Column(Modifier.fillMaxSize()) {
        ScreenHeader("Changes made", onBack = onBack)
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (restrictions.isEmpty() && !orgPolicy && !recordingDns) Message("The agent has changed nothing on this phone")
            if (restrictions.isNotEmpty()) {
                SectionCard("Apps") {
                    restrictions.forEachIndexed { index, app ->
                        if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        RestrictedApp(app, onOpenApp, onAppCommand)
                    }
                }
            }
            if (orgPolicy) {
                Change(
                    "Organization policy",
                    "Sideloading is blocked, system updates install by themselves, and a medium screen lock is required.",
                    onOrgPolicyOff,
                )
            }
            if (recordingDns) Change("Domain recording", "A VPN on this phone notes which app looks up which domain.", onRecordingOff)
        }
    }
}

@Composable
private fun Change(title: String, detail: String, onOff: () -> Unit) {
    SectionCard(title, action = { TextButton(onClick = onOff) { Text("Turn off") } }) {
        Text(detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun RestrictedApp(app: AppRestriction, onOpenApp: (String) -> Unit, onAppCommand: (List<String>, String) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        AppIcon(app.packageName)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(app.label, style = MaterialTheme.typography.bodyLarge)
            Text(app.describe(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (app.byPhone) {
            TextButton(onClick = {
                // In this order, because Android will not resume an app while it is hidden.
                onAppCommand(
                    listOfNotNull("android-unhide".takeIf { app.hidden }, "android-unsuspend".takeIf { app.suspended }),
                    app.packageName,
                )
            }) { Text("Undo") }
        } else {
            TextButton(onClick = { onOpenApp(app.packageName) }) { Text("View") }
        }
    }
}

private fun AppRestriction.describe(): String {
    val what = if (suspended && hidden) "Suspended and hidden" else if (hidden) "Hidden" else "Suspended"
    val who = if (byPhone) "by someone using this phone" else "by the manager"
    return "$what $who" + since?.let { ", ${formatDate(it)}" }.orEmpty()
}

/** Suspend, hide and uninstall, on a Device Owner phone. [removable] is false for apps that came with the phone. */
@Composable
fun AppControlCard(packageName: String, label: String, restriction: AppRestriction?, removable: Boolean, onAppCommand: (List<String>, String) -> Unit) {
    var confirming by rememberSaveable(packageName) { mutableStateOf(false) }
    SectionCard("Control") {
        when {
            restriction != null && !restriction.byPhone -> Note("${restriction.describe()}. Only the manager can undo it.")
            !removable -> Note("This app came with the phone, so only the manager can suspend or hide it.")
            else -> {
                Note(
                    when {
                        restriction == null -> "A suspended app stays on the phone but cannot be opened. A hidden app looks uninstalled but keeps its data."
                        else -> "${restriction.describe()}."
                    },
                )
                val suspended = restriction?.suspended == true
                val hidden = restriction?.hidden == true
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
                    // Android will not suspend an app while it is hidden.
                    OutlinedButton(
                        onClick = { onAppCommand(listOf(if (suspended) "android-unsuspend" else "android-suspend"), packageName) },
                        enabled = !hidden,
                        modifier = Modifier.weight(1f),
                    ) { Text(if (suspended) "Resume" else "Suspend") }
                    OutlinedButton(
                        onClick = { onAppCommand(listOf(if (hidden) "android-unhide" else "android-hide"), packageName) },
                        modifier = Modifier.weight(1f),
                    ) { Text(if (hidden) "Show again" else "Hide") }
                }
            }
        }
        if (removable && restriction?.hidden != true) {
            OutlinedButton(
                onClick = { confirming = true },
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Uninstall") }
        }
    }
    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text("Uninstall $label?") },
            text = { Text("The app and its data are deleted from this phone. This cannot be undone.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirming = false
                        onAppCommand(listOf("android-uninstall"), packageName)
                    },
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                ) { Text("Uninstall") }
            },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun Note(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}
