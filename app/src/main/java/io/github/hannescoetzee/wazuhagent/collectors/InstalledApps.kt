package io.github.hannescoetzee.wazuhagent.collectors

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.ComponentInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.provider.Settings
import io.github.hannescoetzee.wazuhagent.deep.DeepMonitor
import java.io.File

enum class AppSource(val label: String) {
    SIDELOADED("Sideloaded"),
    STORE("Store"),
    SYSTEM("System"),
}

/** Powerful access an app holds now, as far as Android shows it to another app. */
enum class SpecialAccess(val label: String) {
    ACCESSIBILITY("Accessibility"),
    DEVICE_ADMIN("Device admin"),
    NOTIFICATIONS("Notification access"),
}

data class InstalledApp(
    val packageName: String,
    val label: String,
    val source: AppSource,
    val enabled: Boolean,
    val debuggable: Boolean,
    val access: Set<SpecialAccess>,
    /** Dangerous permissions the app holds now, with their full names. */
    val permissions: Set<String> = emptySet(),
    /** Special access that only deep monitoring can see, with full permission names. */
    val special: Set<String> = emptySet(),
    /** The agent needs its access to work, so it is never listed as a risk to itself. */
    val isAgent: Boolean = false,
) {
    val risks: List<AppRisk> get() = if (isAgent) emptyList() else appRisks(source, access, permissions, special)
}

data class GrantedPermission(val name: String, val label: String)

data class AppDetails(
    val app: InstalledApp,
    val version: String,
    val installedFrom: String,
    val installedAt: Long,
    val updatedAt: Long,
    /** Dangerous permissions the app holds now. */
    val permissions: List<GrantedPermission>,
    /** The app may ask to install other apps. Whether that is allowed is not readable. */
    val asksToInstallApps: Boolean,
)

enum class ComponentKind(val label: String) {
    ACTIVITY("Activity"), SERVICE("Service"), RECEIVER("Receiver"), PROVIDER("Provider")
}

/** [enabled] is the state now, not the manifest's. [startsAtBoot] marks receivers of the boot broadcasts. */
data class AppComponent(
    val kind: ComponentKind,
    val name: String,
    val exported: Boolean,
    val enabled: Boolean,
    val startsAtBoot: Boolean,
)

data class AppProfile(
    val packageName: String,
    val label: String,
    val versionName: String,
    val versionCode: Long,
    val targetSdk: Int,
    val minSdk: Int,
    val installedAt: Long,
    val updatedAt: Long,
    /** The APK and its splits. */
    val apkBytes: Long,
    /** From the manifest. A network security config in the app can still narrow or widen it per domain. */
    val cleartextTraffic: Boolean,
    val debuggable: Boolean,
    val signers: List<String>,
    /** Other installed apps signed with the same current certificate. */
    val sameSigner: List<String>,
    val components: List<AppComponent>,
    /** Kinds Android would not list, usually because the app declares too many. */
    val unreadable: Set<ComponentKind>,
)

/** Reads installed apps for the Apps screens. It reports nothing. Every call reads from Android, so keep it off the main thread. */
class InstalledApps(private val context: Context) {
    private val pm = context.packageManager
    private val reader = PackageReader(context)

    fun list(): List<InstalledApp> {
        val access = specialAccess()
        val special = DeepMonitor.special(context).orEmpty()
        return reader.installedPackages().map { app(it, access, special) }.sortedBy { it.label.lowercase() }
    }

    /** Null when the app is not installed. */
    fun details(packageName: String): AppDetails? {
        val info = reader.packageInfo(packageName) ?: return null
        return AppDetails(
            app = app(info, specialAccess(), DeepMonitor.special(context).orEmpty()),
            version = info.versionName.orEmpty(),
            installedFrom = installedFrom(info),
            installedAt = info.firstInstallTime,
            updatedAt = info.lastUpdateTime,
            permissions = reader.grantedDangerousPermissions(info)
                .map { GrantedPermission(it.removePrefix("android.permission."), permissionLabel(it)) }
                .sortedBy { it.label },
            asksToInstallApps = info.requestedPermissions?.contains(android.Manifest.permission.REQUEST_INSTALL_PACKAGES) == true,
        )
    }

    fun profile(packageName: String): AppProfile? {
        val info = reader.packageInfo(packageName) ?: return null
        val app = info.applicationInfo ?: return null
        val signers = reader.signerDigests(info)
        val current = currentSigner(signers, reader.multipleSigners(info))
        val sameSigner = if (current == null) emptyList() else reader.installedPackages()
            .filter { it.packageName != packageName && currentSigner(reader.signerDigests(it), reader.multipleSigners(it)) == current }
            .map { reader.label(it) }
            .sortedBy { it.lowercase() }
        val unreadable = mutableSetOf<ComponentKind>()
        val boot = bootReceivers(packageName)
        val components = ComponentKind.entries.flatMap { kind ->
            components(packageName, kind, boot) ?: emptyList<AppComponent>().also { unreadable += kind }
        }
        return AppProfile(
            packageName = packageName,
            label = reader.label(info),
            versionName = info.versionName.orEmpty(),
            versionCode = reader.versionCode(info),
            targetSdk = app.targetSdkVersion,
            minSdk = app.minSdkVersion,
            installedAt = info.firstInstallTime,
            updatedAt = info.lastUpdateTime,
            apkBytes = (listOf(app.sourceDir) + app.splitSourceDirs.orEmpty()).filterNotNull().sumOf { File(it).length() },
            cleartextTraffic = app.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC != 0,
            debuggable = app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            signers = signers,
            sameSigner = sameSigner,
            components = components,
            unreadable = unreadable,
        )
    }

    private fun app(info: PackageInfo, access: Map<String, Set<SpecialAccess>>, special: Map<String, Set<String>>) = InstalledApp(
        packageName = info.packageName,
        label = reader.label(info),
        source = appSource(reader.isSystem(info), reader.installerOf(info.packageName)),
        enabled = info.applicationInfo?.enabled != false,
        debuggable = (info.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_DEBUGGABLE != 0,
        access = access[info.packageName].orEmpty(),
        permissions = reader.grantedDangerousPermissions(info).toSet(),
        special = special[info.packageName].orEmpty(),
        isAgent = info.packageName == context.packageName,
    )

    private fun installedFrom(info: PackageInfo): String {
        val installer = reader.installerOf(info.packageName)
        if (installer.isNullOrEmpty()) return if (reader.isSystem(info)) "Came with the phone" else "Unknown"
        return when (InstallerType.of(installer)) {
            InstallerType.PLAY_STORE -> "Google Play"
            InstallerType.PACKAGE_INSTALLER -> "A file on the phone"
            InstallerType.ADB -> "A computer, over ADB"
            else -> reader.packageInfo(installer)?.let { reader.label(it) } ?: installer
        }
    }

    private fun permissionLabel(name: String): String = runCatching {
        pm.getPermissionInfo(name, 0).loadLabel(pm).toString().takeIf { it != name }
    }.getOrNull()?.replaceFirstChar { it.uppercase() } ?: name.substringAfterLast('.')

    private fun specialAccess(): Map<String, Set<SpecialAccess>> {
        val holders = mutableMapOf<String, MutableSet<SpecialAccess>>()
        fun add(packages: List<String>, access: SpecialAccess) = packages.forEach { holders.getOrPut(it) { mutableSetOf() } += access }
        add(componentPackages(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES), SpecialAccess.ACCESSIBILITY)
        add(componentPackages("enabled_notification_listeners"), SpecialAccess.NOTIFICATIONS)
        add(
            context.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().map { it.packageName },
            SpecialAccess.DEVICE_ADMIN,
        )
        return holders
    }

    private fun componentPackages(setting: String): List<String> =
        runCatching { Settings.Secure.getString(context.contentResolver, setting) }.getOrNull().orEmpty()
            .split(':').mapNotNull { ComponentName.unflattenFromString(it.trim())?.packageName }

    /** Null when Android would not return them. */
    private fun components(packageName: String, kind: ComponentKind, boot: Set<String>): List<AppComponent>? {
        val flag = when (kind) {
            ComponentKind.ACTIVITY -> PackageManager.GET_ACTIVITIES
            ComponentKind.SERVICE -> PackageManager.GET_SERVICES
            ComponentKind.RECEIVER -> PackageManager.GET_RECEIVERS
            ComponentKind.PROVIDER -> PackageManager.GET_PROVIDERS
        }
        fun read(flags: Int): Array<out ComponentInfo>? {
            val info = pm.getPackageInfo(packageName, flags)
            return when (kind) {
                ComponentKind.ACTIVITY -> info.activities
                ComponentKind.SERVICE -> info.services
                ComponentKind.RECEIVER -> info.receivers
                ComponentKind.PROVIDER -> info.providers
            }
        }
        return runCatching {
            // Without MATCH_DISABLED_COMPONENTS Android leaves out what is disabled right now.
            val enabled = read(flag).orEmpty().mapTo(HashSet()) { it.name }
            read(flag or PackageManager.MATCH_DISABLED_COMPONENTS).orEmpty().map {
                AppComponent(
                    kind = kind,
                    name = it.name,
                    exported = it.exported,
                    enabled = it.name in enabled,
                    startsAtBoot = kind == ComponentKind.RECEIVER && it.name in boot,
                )
            }.sortedBy { it.name }
        }.getOrNull()
    }

    private fun bootReceivers(packageName: String): Set<String> {
        val allowed = pm.checkPermission(android.Manifest.permission.RECEIVE_BOOT_COMPLETED, packageName) == PackageManager.PERMISSION_GRANTED
        if (!allowed) return emptySet()
        return listOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_LOCKED_BOOT_COMPLETED).flatMapTo(HashSet()) { action ->
            pm.queryBroadcastReceivers(
                Intent(action).setPackage(packageName),
                PackageManager.MATCH_DISABLED_COMPONENTS or PackageManager.MATCH_DIRECT_BOOT_AWARE or PackageManager.MATCH_DIRECT_BOOT_UNAWARE,
            ).map { it.activityInfo.name }
        }
    }
}

/** Matches `sideloaded` and `system_app` in the package events. */
internal fun appSource(system: Boolean, installer: String?): AppSource = when {
    system -> AppSource.SYSTEM
    InstallerType.of(installer).sideloaded -> AppSource.SIDELOADED
    else -> AppSource.STORE
}
