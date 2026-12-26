package io.github.hannescoetzee.wazuhagent.ui

import android.text.format.Formatter
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.hannescoetzee.wazuhagent.collectors.AppComponent
import io.github.hannescoetzee.wazuhagent.collectors.AppProfile
import io.github.hannescoetzee.wazuhagent.ui.components.ScreenHeader
import io.github.hannescoetzee.wazuhagent.ui.components.SectionCard
import io.github.hannescoetzee.wazuhagent.ui.components.formatDate
import io.github.hannescoetzee.wazuhagent.ui.theme.AppIcons

internal enum class ComponentFilter(val label: String) {
    ALL("All"), BOOT("Starts at boot"), EXPORTED("Exported"), DISABLED("Disabled");

    fun matches(component: AppComponent): Boolean = when (this) {
        ALL -> true
        BOOT -> component.startsAtBoot
        EXPORTED -> component.exported
        DISABLED -> !component.enabled
    }
}

@Composable
fun AppProfileScreen(packageName: String, viewModel: AppsViewModel, onBack: () -> Unit) {
    val profile by produceState<Loadable<AppProfile>>(Loadable.Loading, packageName) { value = viewModel.profile(packageName) }
    Column(Modifier.fillMaxSize()) {
        ScreenHeader("App profile", onBack = onBack)
        when (val state = profile) {
            Loadable.Loading -> Loading()
            Loadable.Missing -> Message("This app is not installed any more.")
            is Loadable.Ready -> Profile(state.value)
        }
    }
}

@Composable
private fun Profile(profile: AppProfile) {
    val context = LocalContext.current
    var filter by rememberSaveable { mutableStateOf(ComponentFilter.ALL) }
    val components = remember(profile, filter) { profile.components.filter { filter.matches(it) } }
    LazyColumn(
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionCard(profile.label) {
                FactRow("Package", profile.packageName)
                FactRow("Version", "${profile.versionName} (${profile.versionCode})")
                FactRow("Target SDK", "${profile.targetSdk}, minimum ${profile.minSdk}")
                FactRow("APK size", Formatter.formatShortFileSize(context, profile.apkBytes))
                FactRow("Installed", formatDate(profile.installedAt))
                FactRow("Updated", formatDate(profile.updatedAt))
                FactRow("Unencrypted HTTP", if (profile.cleartextTraffic) "Allowed" else "Not allowed by default")
                FactRow("Debuggable", if (profile.debuggable) "Yes" else "No")
            }
        }
        item { Signers(profile) }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Components", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Other apps can reach exported components, unless a permission protects them.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (profile.unreadable.isNotEmpty()) {
                    Text(
                        "Android would not list: ${profile.unreadable.joinToString { it.label.lowercase() }}.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(ComponentFilter.entries) { item ->
                        FilterChip(
                            selected = filter == item,
                            onClick = { filter = item },
                            label = { Text("${item.label} ${profile.components.count { item.matches(it) }}") },
                        )
                    }
                }
            }
        }
        if (components.isEmpty()) item { Text("None", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        items(components, key = { "${it.kind}:${it.name}" }) { ComponentRow(it, profile.packageName) }
    }
}

@Composable
private fun Signers(profile: AppProfile) {
    val clipboard = LocalClipboardManager.current
    SectionCard("Signing certificate (SHA-256)") {
        profile.signers.forEach { digest ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(digest, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                IconButton(onClick = { clipboard.setText(AnnotatedString(digest)) }) {
                    Icon(AppIcons.ContentCopy, contentDescription = "Copy fingerprint", modifier = Modifier.size(18.dp))
                }
            }
        }
        val same = profile.sameSigner
        Text(
            if (same.isEmpty()) "No other installed app has this signer." else "Same signer: ${sampled(same)}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** The platform certificate signs hundreds of system apps, so a long list is cut short. */
internal fun sampled(names: List<String>, max: Int = 10): String =
    names.take(max).joinToString() + if (names.size > max) " and ${names.size - max} more" else ""

@Composable
private fun ComponentRow(component: AppComponent, packageName: String) {
    Column(Modifier.fillMaxWidth()) {
        Text(component.name.removePrefix(packageName), style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        Text(
            listOfNotNull(
                component.kind.label,
                "exported".takeIf { component.exported },
                "starts at boot".takeIf { component.startsAtBoot },
                "disabled".takeIf { !component.enabled },
            ).joinToString(" · "),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
