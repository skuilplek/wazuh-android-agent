package io.github.hannescoetzee.wazuhagent.admin

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.core.content.edit
import org.json.JSONObject

/** An app that is suspended or hidden on this Device Owner phone. [byPhone] is false for the manager's own, and when it is not known who did it. */
data class AppRestriction(
    val packageName: String,
    val label: String,
    val suspended: Boolean,
    val hidden: Boolean,
    val byPhone: Boolean,
    val since: Long?,
)

/** What an app command may do when a person on the phone asks for it, instead of the manager. */
internal val PHONE_COMMANDS = setOf("android-suspend", "android-unsuspend", "android-hide", "android-unhide", "android-uninstall")

/** Why the phone may not run [command], or null when it may. Whoever holds the phone must not be able to undo what the manager did. */
internal fun phoneRefusal(command: String, systemApp: Boolean, restriction: AppRestriction?): String? = when {
    command !in PHONE_COMMANDS -> "Only the manager can do this"
    systemApp -> "Apps that came with the phone can only be changed by the manager"
    command in setOf("android-unsuspend", "android-unhide") && restriction != null && !restriction.byPhone ->
        "The manager set this, so only the manager can undo it"
    else -> null
}

/** Whether a restriction counts as the phone's after a command. One the manager had a part in stays the manager's. */
internal fun byPhoneAfter(fromPhone: Boolean, before: AppRestriction?): Boolean = fromPhone && before?.byPhone != false

/** Android knows which apps are suspended or hidden. This adds who did it and when. */
class AppRestrictions(private val context: Context) {
    private val prefs = context.getSharedPreferences("app_restrictions", Context.MODE_PRIVATE)
    private val dpm = context.getSystemService(DevicePolicyManager::class.java)
    private val pm = context.packageManager

    fun list(): List<AppRestriction> {
        if (!DeviceOwner.isDeviceOwner(context)) return emptyList()
        // A hidden app is missing from the plain list, though Android still flags it as installed.
        val visible = pm.getInstalledApplications(0).mapTo(HashSet()) { it.packageName }
        return pm.getInstalledApplications(PackageManager.MATCH_UNINSTALLED_PACKAGES)
            .filter { it.flags and ApplicationInfo.FLAG_SUSPENDED != 0 || it.packageName !in visible }
            .mapNotNull(::restriction)
            .sortedBy { it.label.lowercase() }
    }

    fun of(packageName: String): AppRestriction? {
        if (!DeviceOwner.isDeviceOwner(context)) return null
        return info(packageName)?.let(::restriction)
    }

    fun isSystem(packageName: String): Boolean = (info(packageName)?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM != 0

    /** Call after a command changed the app, with the state from before it. */
    fun record(packageName: String, fromPhone: Boolean, before: AppRestriction?) {
        val now = of(packageName)
        prefs.edit(commit = true) {
            if (now == null) {
                remove(packageName)
            } else {
                val record = JSONObject().put("by_phone", byPhoneAfter(fromPhone, before)).put("since", System.currentTimeMillis())
                putString(packageName, record.toString())
            }
        }
    }

    private fun restriction(app: ApplicationInfo): AppRestriction? {
        val admin = AgentDeviceAdminReceiver.active(context)
        val suspended = app.flags and ApplicationInfo.FLAG_SUSPENDED != 0
        val hidden = runCatching { dpm.isApplicationHidden(admin, app.packageName) }.getOrDefault(false)
        if (!suspended && !hidden) return null
        val record = prefs.getString(app.packageName, null)?.let { runCatching { JSONObject(it) }.getOrNull() }
        return AppRestriction(
            packageName = app.packageName,
            label = pm.getApplicationLabel(app).toString(),
            suspended = suspended,
            hidden = hidden,
            byPhone = record?.optBoolean("by_phone") == true,
            since = record?.optLong("since"),
        )
    }

    /** Also finds a hidden app, which Android otherwise treats as not installed. */
    private fun info(packageName: String): ApplicationInfo? =
        runCatching { pm.getApplicationInfo(packageName, PackageManager.MATCH_UNINSTALLED_PACKAGES) }.getOrNull()
}
