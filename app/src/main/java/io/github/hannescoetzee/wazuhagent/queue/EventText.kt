package io.github.hannescoetzee.wazuhagent.queue

import io.github.hannescoetzee.wazuhagent.deep.Sensor
import org.json.JSONArray
import org.json.JSONObject

/** What an event says in plain words. The manager never sees this; it gets the JSON. */
data class EventText(val title: String, val detail: String)

/** Name of an event type for filters. An unknown type is shown as it is, without underscores. */
fun eventTypeLabel(type: String): String = when (type) {
    "posture" -> "Posture reports"
    "posture_finding" -> "Security issues"
    "posture_change" -> "Access changes"
    "package" -> "App changes"
    "package_inventory" -> "App inventory"
    "package_summary" -> "App summaries"
    "permission_change" -> "Permission changes"
    "app_risk" -> "Risky apps"
    "background_upload" -> "Background uploads"
    "sensitive_access" -> "Sensitive access"
    "open_port" -> "Open ports"
    "suspicious_process" -> "Suspicious programs"
    "monitoring_gap" -> "Monitoring gaps"
    "network" -> "Network"
    "network_log" -> "App connections"
    "security_log" -> "Security log"
    "process_snapshot" -> "Memory and activity"
    "unlock" -> "Unlocks"
    "agent_admin" -> "Device admin"
    "agent_log" -> "Agent log"
    "response" -> "Commands"
    "location" -> "Location"
    "" -> "Unknown"
    else -> readable(type)
}

private fun formatMinutes(minutes: Long): String = when {
    minutes < 120 -> "$minutes minutes"
    minutes < 48 * 60 -> "${minutes / 60} hours"
    else -> "${minutes / (24 * 60)} days"
}

/** Title of a posture check, shared by the event list and the Status screen. */
fun postureCheckTitle(check: String): String = when (check) {
    "screen_lock" -> "No screen lock"
    "encryption" -> "Storage is not encrypted"
    "root" -> "Phone appears rooted"
    "adb_wifi" -> "Wireless debugging is on"
    "adb" -> "USB debugging is on"
    "developer_options" -> "Developer options are on"
    "security_patch" -> "Security patch is out of date"
    "verified_boot" -> "Bootloader unlocked or system modified"
    "emulator" -> "Running on an emulator"
    else -> readable(check)
}

/** [detail] of a posture check, or nothing when it only repeats [postureCheckTitle]. */
fun postureCheckDetail(check: String, detail: String): String =
    if (check in setOf("adb", "adb_wifi", "developer_options", "emulator")) "" else detail

/** [body] is the object under `android`. [appLabel] names an app the event only gives a package for. */
fun describeEvent(type: String, body: JSONObject, appLabel: (String) -> String? = { null }): EventText {
    fun text(key: String): String = if (body.isNull(key)) "" else body.optString(key)
    val app = text("label").ifEmpty { text("package").let { pkg -> if (pkg.isEmpty()) "An app" else appLabel(pkg) ?: pkg } }

    if (body.optBoolean("truncated")) return EventText(eventTypeLabel(type), "Too large to keep in full")

    return when (type) {
        "posture" -> EventText(
            "Security posture report",
            when {
                body.optBoolean("first_report") -> "First report from this phone"
                body.optJSONArray("changed").strings().isEmpty() -> "Nothing changed since the last report"
                else -> "Changed: " + body.optJSONArray("changed").strings().joinToString { readable(it).lowercase() }
            },
        )
        "posture_finding" -> EventText(postureCheckTitle(text("check")), postureCheckDetail(text("check"), text("detail")))
        "posture_change" -> EventText(
            when (text("field")) {
                "accessibility_services" -> "Accessibility services changed"
                "device_admins" -> "Device admin apps changed"
                "notification_listeners" -> "Notification access changed"
                "sideload_capable_apps" -> "Apps that can install apps changed"
                else -> "${readable(text("field"))} changed"
            },
            joined(
                body.optJSONArray("added").strings().takeIf { it.isNotEmpty() }?.let { "Added: " + it.joinToString() },
                body.optJSONArray("removed").strings().takeIf { it.isNotEmpty() }?.let { "Removed: " + it.joinToString() },
            ),
        )
        "package" -> EventText(
            "$app was ${text("action").ifEmpty { "changed" }}",
            joined(
                text("previous_version").takeIf { it.isNotEmpty() && it != text("version") }
                    ?.let { "Version $it to ${text("version")}" }
                    ?: text("version").takeIf { it.isNotEmpty() }?.let { "Version $it" },
                installSource(body),
            ),
        )
        "package_inventory" -> EventText("$app is installed", joined("Version ${text("version")}", installSource(body)))
        "package_summary" -> EventText(
            "App summary",
            "${body.optInt("total")} apps, ${body.optInt("sideloaded_count")} not from an app store",
        )
        "permission_change" -> {
            val gained = body.optJSONArray("gained").strings().map(::permissionName)
            val lost = body.optJSONArray("lost").strings().map(::permissionName)
            EventText(
                if (gained.isNotEmpty()) "$app gained a permission" else "$app lost a permission",
                joined(
                    gained.takeIf { it.isNotEmpty() }?.let { "Gained: " + it.joinToString() },
                    lost.takeIf { it.isNotEmpty() }?.let { "Lost: " + it.joinToString() },
                ),
            )
        }
        "app_risk" -> EventText("$app is risky", text("detail"))
        "background_upload" -> EventText(
            "$app sent a lot in the background",
            "${body.optLong("uploaded_mb")} MB in 24 hours while not on screen, usually ${body.optLong("average_mb")} MB a day",
        )
        "sensitive_access" -> {
            val sensor = Sensor.entries.find { it.id == text("access") }?.label ?: text("access")
            when {
                text("result") == "refused" -> EventText("$app keeps trying to use $sensor", "Refused at least ${body.optInt("times")} times in a day")
                text("app_state") == "on_screen" -> EventText("$app used $sensor", "While it was open")
                else -> EventText("$app used $sensor in the background", if (text("app_state") == "service") "Through a running service" else "")
            }
        }
        "open_port" -> EventText("$app accepts connections", "Port ${body.optInt("port")} is open to the network")
        "suspicious_process" -> EventText(
            "Unusual program running",
            joined(
                text("command"),
                when (text("reason")) {
                    "system_rights_from_data" -> "With system rights, from user storage"
                    "program_from_data" -> "Not part of an app or of Android"
                    else -> "Started by ${if (text("package").isEmpty()) "an app" else app}"
                },
            ),
        )
        "monitoring_gap" -> EventText(
            "The agent was not running for ${formatMinutes(body.optLong("minutes"))}",
            when (text("reason")) {
                "phone_off" -> "The phone was off"
                "stopped_in_app" -> "Someone pressed Stop in the app"
                "force_stopped" -> "Someone force-stopped the app"
                "low_memory" -> "Android ended it to free memory"
                "crashed" -> "The app crashed"
                "ended_by_android" -> "Android ended it"
                else -> "The reason is not known"
            },
        )
        "network" -> network(body, ::text)
        "network_log" -> EventText(
            if (text("kind") == "dns") "$app looked up ${text("hostname")}" else "$app connected to ${text("ip")}:${text("port")}",
            body.optInt("count").let { if (it > 1) "$it times" else "" },
        )
        "unlock" -> if (text("result") == "failed") {
            EventText("Failed unlock attempt", body.optInt("failed_attempts").let { if (it > 1) "$it in a row" else "" })
        } else {
            val failures = body.optInt("failures_before")
            EventText("Phone unlocked", "After $failures failed ${if (failures == 1) "attempt" else "attempts"}")
        }
        "agent_admin" -> EventText("Agent device admin ${text("action")}", "")
        "security_log" -> securityLog(text("tag"), ::text)
        "agent_log" -> EventText(
            when (text("level")) {
                "crash" -> "Agent crashed"
                "error" -> "Agent error"
                "warning", "warn" -> "Agent warning"
                else -> "Agent message"
            },
            joined(text("message"), text("exception_message")),
        )
        "process_snapshot" -> EventText(
            "Memory and app activity",
            joined(
                "${body.optInt("mem_used_percent")}% of memory used",
                text("foreground_app").takeIf { it.isNotEmpty() }?.let { "${appLabel(it) ?: it} in use" },
            ),
        )
        "response" -> EventText(
            (if (text("origin") == "phone") "Changed on this phone: " else "Manager command: ") +
                "${text("command").removePrefix("android-").ifEmpty { "unknown" }}",
            joined(if (text("result") == "ok") "Done" else "Failed", text("detail")),
        )
        "location" -> EventText("Location sent to the manager", "Accurate to ${body.optInt("accuracy_m")} m")
        else -> EventText(eventTypeLabel(type), firstFields(body))
    }
}

private fun network(body: JSONObject, text: (String) -> String): EventText {
    if (!body.optBoolean("connected")) return EventText("Network disconnected", "")
    val name = when (val transport = text("transport")) {
        "wifi" -> "Wi-Fi"
        "cellular" -> "mobile data"
        "vpn" -> "a VPN"
        "vpn_over_wifi" -> "a VPN over Wi-Fi"
        "vpn_over_cellular" -> "a VPN over mobile data"
        "ethernet" -> "Ethernet"
        "bluetooth" -> "Bluetooth"
        else -> "a network ($transport)"
    }
    return EventText(
        "Connected to $name",
        joined(
            text("wifi_ssid"),
            when (text("wifi_security")) {
                "open" -> "Not encrypted"
                "wep" -> "Weak encryption (WEP)"
                else -> null
            },
            if (body.optBoolean("captive_portal")) "Needs a login page" else null,
        ),
    )
}

private fun securityLog(tag: String, text: (String) -> String): EventText = when (tag) {
    "adb_shell_interactive" -> EventText("ADB shell opened", "")
    "adb_shell_cmd" -> EventText("ADB command run", text("command"))
    "adb_pull" -> EventText("File copied over ADB", text("path"))
    "adb_push" -> EventText("File copied over ADB", text("path"))
    "os_startup" -> EventText("Phone started", "Verified boot: ${text("verified_boot_state")}")
    "os_shutdown" -> EventText("Phone shut down", "")
    "logging_started" -> EventText("Security logging started", "")
    "logging_stopped" -> EventText("Security logging stopped", "")
    "media_mount" -> EventText("Storage mounted", joined(text("volume_label"), text("mount_point")))
    "media_unmount" -> EventText("Storage removed", joined(text("volume_label"), text("mount_point")))
    "cert_authority_installed" -> EventText("CA certificate installed", text("subject"))
    "cert_authority_removed" -> EventText("CA certificate removed", text("subject"))
    "app_apk_hash" -> EventText("New APK hash for ${text("process")}", text("apk_sha256"))
    "password_changed" -> EventText("Screen lock changed", "")
    else -> EventText(readable(tag), joined(text("package"), text("key_alias"), text("address"), text("reason")))
}

private fun installSource(body: JSONObject): String = when (body.optString("installer_type")) {
    "play_store" -> "Google Play"
    "oem_store" -> "Phone maker's store"
    "fdroid" -> "F-Droid"
    "package_installer" -> "Installed from a file"
    "adb" -> "Installed over ADB"
    "system" -> "Part of the system"
    else -> if (body.optBoolean("sideloaded")) "Not from an app store" else ""
}

private fun joined(vararg parts: String?): String = parts.filter { !it.isNullOrEmpty() }.joinToString(" · ")

/** "read sms" for `android.permission.READ_SMS`. */
private fun permissionName(name: String): String = name.substringAfterLast('.').replace('_', ' ').lowercase()

private fun readable(name: String): String = name.replace('_', ' ').replaceFirstChar { it.uppercase() }

private fun JSONArray?.strings(): List<String> = if (this == null) emptyList() else (0 until length()).map { optString(it) }

private val ENVELOPE = setOf("type", "event_time", "app_version")

private fun firstFields(body: JSONObject): String = body.keys().asSequence()
    .filter { it !in ENVELOPE && body.opt(it) !is JSONObject && body.opt(it) !is JSONArray }
    .take(3)
    .joinToString(" · ") { "${readable(it)}: ${body.opt(it)}" }
