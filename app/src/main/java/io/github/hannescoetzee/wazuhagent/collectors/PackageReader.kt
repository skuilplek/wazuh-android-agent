package io.github.hannescoetzee.wazuhagent.collectors

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build
import java.util.concurrent.ConcurrentHashMap

/** What Android says about installed packages, for the package events and the app screens. */
class PackageReader(context: Context) {
    private val pm = context.packageManager

    fun grantedDangerousPermissions(info: PackageInfo): List<String> {
        val requested = info.requestedPermissions ?: return emptyList()
        val flags = info.requestedPermissionsFlags ?: return emptyList()
        return requested.indices
            .filter { flags[it] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }
            .map { requested[it] }
            .filter { isDangerous(it) }
            .sorted()
    }

    private val dangerousCache = ConcurrentHashMap<String, Boolean>()

    private fun isDangerous(permission: String): Boolean = dangerousCache.getOrPut(permission) {
        runCatching {
            val p = pm.getPermissionInfo(permission, 0)
            val protection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) p.protection
            else @Suppress("DEPRECATION") (p.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE)
            protection == PermissionInfo.PROTECTION_DANGEROUS
        }.getOrDefault(false)
    }

    fun installedPackages(flags: Int = packageFlags()): List<PackageInfo> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
    } else {
        @Suppress("DEPRECATION") pm.getInstalledPackages(flags)
    }

    fun packageInfo(name: String): PackageInfo? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(name, PackageManager.PackageInfoFlags.of(packageFlags().toLong()))
        } else {
            @Suppress("DEPRECATION") pm.getPackageInfo(name, packageFlags())
        }
    }.getOrNull()

    /** Permissions plus the signing certificates. The APK file itself is hashed only for new and changed apps. */
    private fun packageFlags(): Int {
        val signing = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
        }
        return PackageManager.GET_PERMISSIONS or signing
    }

    fun signerDigests(info: PackageInfo): List<String> = certificateBytes(info).map { sha256Hex(it) }

    @Suppress("DEPRECATION")
    private fun certificateBytes(info: PackageInfo): List<ByteArray> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signing = info.signingInfo ?: return emptyList()
            val certificates = if (signing.hasMultipleSigners()) signing.apkContentsSigners else signing.signingCertificateHistory
            return certificates?.map { it.toByteArray() }.orEmpty()
        }
        return info.signatures?.map { it.toByteArray() }.orEmpty()
    }

    fun multipleSigners(info: PackageInfo): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && info.signingInfo?.hasMultipleSigners() == true

    fun installerOf(name: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(name).installingPackageName
        } else {
            @Suppress("DEPRECATION") pm.getInstallerPackageName(name)
        }
    }.getOrNull()

    fun label(info: PackageInfo): String =
        info.applicationInfo?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() } ?: info.packageName

    fun isSystem(info: PackageInfo) = (info.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM != 0

    fun asksToInstallApps(info: PackageInfo): Boolean =
        info.requestedPermissions?.contains(android.Manifest.permission.REQUEST_INSTALL_PACKAGES) == true

    fun versionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else @Suppress("DEPRECATION") info.versionCode.toLong()
}
