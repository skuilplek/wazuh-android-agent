package io.github.hannescoetzee.wazuhagent.admin

import android.Manifest
import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.admin.DeviceAdminInfo
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.os.CancellationSignal
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat
import io.github.hannescoetzee.wazuhagent.app
import io.github.hannescoetzee.wazuhagent.collectors.Events
import io.github.hannescoetzee.wazuhagent.queue.EventQueue
import io.github.hannescoetzee.wazuhagent.service.AgentForegroundService
import org.json.JSONObject
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.resume

/**
 * Device Owner containment. Unknown `#!-execd` commands are ignored, and nothing here
 * starts a shell. A personal-phone device admin cannot call these APIs.
 */
object DeviceCommands {
    private val lock = Mutex()

    /**
     * Undoes the grants of a locate command. Android kills the app when it loses a permission, so
     * this may stop halfway. The record is only removed at the end, and the next service start
     * calls this again to finish.
     */
    fun restoreLocate(context: Context) {
        if (!DeviceOwner.isDeviceOwner(context)) return
        val prefs = locatePrefs(context)
        val record = prefs.getString(KEY_LOCATE, null)?.let { LocateRecord.parse(it) }
        if (record != null) {
            val dpm = context.getSystemService(DevicePolicyManager::class.java)
            val admin = AgentDeviceAdminReceiver.active(context)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !record.locationWasEnabled) {
                runCatching { dpm.setLocationEnabled(admin, false) }
            }
            val revoke = record.permissions.filter { mustRevoke(it, granted(context, it.name)) }
            if (revoke.isNotEmpty()) AgentForegroundService.scheduleRestart(context)
            revoke.forEach {
                runCatching {
                    dpm.setPermissionGrantState(admin, context.packageName, it.name, DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED)
                }
            }
            record.permissions.forEach {
                runCatching { dpm.setPermissionGrantState(admin, context.packageName, it.name, it.grantState) }
            }
        }
        if (prefs.contains(KEY_LOCATE)) prefs.edit().remove(KEY_LOCATE).commit()
    }

    suspend fun handle(context: Context, queue: EventQueue, payload: String) = lock.withLock {
        val request = parseExec(payload) ?: return@withLock
        if (request.command !in DEVICE_COMMANDS) return@withLock
        if (!DeviceOwner.isDeviceOwner(context)) {
            queue.enqueue(response(request.command, "denied", "Not device owner", null))
            return@withLock
        }
        if (request.command == "android-wipe") {
            wipe(context, queue, request)
            return@withLock
        }
        try {
            val outcome = try {
                run(context, queue, request)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                CommandOutcome("error", e.message ?: e.javaClass.simpleName, packageNameFrom(request.extraArgs, request.alert))
            }
            queue.enqueue(response(request.command, outcome.result, outcome.detail, outcome.packageName))
        } finally {
            // After the result is stored, because revoking the permission can kill the app.
            if (request.command == "android-locate") restoreLocate(context)
        }
    }

    /**
     * Runs [command] for a person using the phone. The manager is told, and what it did itself
     * cannot be undone this way. Returns what to show and whether it worked.
     */
    suspend fun fromPhone(context: Context, queue: EventQueue, command: String, packageName: String): Pair<String, Boolean> = lock.withLock {
        val restrictions = AppRestrictions(context)
        val refusal = if (!DeviceOwner.isDeviceOwner(context)) "Not device owner"
        else phoneRefusal(command, restrictions.isSystem(packageName), restrictions.of(packageName))
        val outcome = if (refusal != null) {
            CommandOutcome("denied", refusal, packageName)
        } else {
            try {
                run(context, queue, ExecRequest(command, listOf(packageName), null), fromPhone = true)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error(e.message ?: e.javaClass.simpleName, packageName)
            }
        }
        // Without an enrollment there is nobody to tell.
        if (context.app.store.agentKey != null) {
            queue.enqueue(response(command, outcome.result, outcome.detail, packageName, origin = "phone"))
        }
        outcome.detail to (outcome.result == "ok")
    }

    private suspend fun wipe(context: Context, queue: EventQueue, request: ExecRequest) {
        if (WIPE_CONFIRM !in request.extraArgs) {
            queue.enqueue(response(request.command, "denied", "Wipe requires extra arg $WIPE_CONFIRM", null))
            return
        }
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        if (!dpm.hasGrantedPolicy(AgentDeviceAdminReceiver.active(context), DeviceAdminInfo.USES_POLICY_WIPE_DATA)) {
            queue.enqueue(response(request.command, "error", OLD_COMPONENT, null))
            return
        }
        queue.enqueue(response(request.command, "ok", "Factory reset starting", null))
        delay(WIPE_DELAY_MS)
        try {
            // wipeData() throws on the main user for apps that target Android 14 or newer.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                dpm.wipeDevice(DevicePolicyManager.WIPE_EXTERNAL_STORAGE)
            } else {
                dpm.wipeData(DevicePolicyManager.WIPE_EXTERNAL_STORAGE)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            queue.enqueue(response(request.command, "error", e.message ?: "Wipe failed", null))
        }
    }

    private suspend fun run(context: Context, queue: EventQueue, request: ExecRequest, fromPhone: Boolean = false): CommandOutcome {
        val packageName = packageNameFrom(request.extraArgs, request.alert)
        val restrictions = AppRestrictions(context)
        val before = packageName?.let(restrictions::of)
        val outcome = when (request.command) {
            "android-lock" -> lock(context, request.extraArgs)
            "android-locate" -> locate(context, queue)
            "android-suspend" -> changePackage(context, packageName) { dpm, admin, name ->
                val failed = dpm.setPackagesSuspended(admin, arrayOf(name), true)
                if (failed.isEmpty()) ok("Suspended $name", name) else error("Could not suspend $name", name)
            }
            "android-unsuspend" -> changePackage(context, packageName) { dpm, admin, name ->
                val failed = dpm.setPackagesSuspended(admin, arrayOf(name), false)
                if (failed.isEmpty()) ok("Unsuspended $name", name) else error("Could not unsuspend $name", name)
            }
            "android-hide" -> changePackage(context, packageName) { dpm, admin, name ->
                if (dpm.setApplicationHidden(admin, name, true)) ok("Hid $name", name) else error("Could not hide $name", name)
            }
            "android-unhide" -> changePackage(context, packageName) { dpm, admin, name ->
                if (dpm.setApplicationHidden(admin, name, false)) ok("Unhid $name", name) else error("Could not unhide $name", name)
            }
            "android-clear" -> changePackage(context, packageName) { dpm, admin, name ->
                clearData(context, dpm, admin, name)
            }
            "android-uninstall" -> changePackage(context, packageName) { _, _, name -> uninstall(context, name) }
            else -> CommandOutcome("error", "Unknown command", packageName)
        }
        if (packageName != null && outcome.result == "ok") restrictions.record(packageName, fromPhone, before)
        return outcome
    }

    private fun lock(context: Context, extraArgs: List<String>): CommandOutcome {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val admin = AgentDeviceAdminReceiver.active(context)
        if (!dpm.hasGrantedPolicy(admin, DeviceAdminInfo.USES_POLICY_FORCE_LOCK)) return error(OLD_COMPONENT, null)
        dpm.lockNow()
        dpm.setDeviceOwnerLockScreenInfo(admin, lockMessage(extraArgs))
        return ok("Device locked", null)
    }

    private suspend fun locate(context: Context, queue: EventQueue): CommandOutcome {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val admin = AgentDeviceAdminReceiver.active(context)
        val locations = context.getSystemService(LocationManager::class.java)
        val wasEnabled = LocationManagerCompat.isLocationEnabled(locations)
        if (!wasEnabled && Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return error("Location is off, and turning it on remotely requires Android 11", null)
        }
        val prefs = locatePrefs(context)
        // A record left by an unfinished restore describes the original state. Keep it.
        if (!prefs.contains(KEY_LOCATE)) {
            val before = LOCATE_PERMISSIONS.map {
                LocatePermission(it, dpm.getPermissionGrantState(admin, context.packageName, it), granted(context, it))
            }
            prefs.edit().putString(KEY_LOCATE, LocateRecord(before, wasEnabled).toJson()).commit()
        }
        LOCATE_PERMISSIONS.filter { !granted(context, it) }.forEach {
            dpm.setPermissionGrantState(admin, context.packageName, it, DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
        }
        if (!LOCATE_PERMISSIONS.all { granted(context, it) }) return error("Android refused the location permission", null)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !wasEnabled) dpm.setLocationEnabled(admin, true)
        val fixes = readFixes(context, locations)
        fixes.forEach { queue.enqueue(it) }
        return if (fixes.isEmpty()) error("No location fix", null) else ok("Sent ${fixes.size} location events", null)
    }

    private fun granted(context: Context, permission: String) =
        ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED

    private fun locatePrefs(context: Context) = context.getSharedPreferences(LOCATE_PREFS, Context.MODE_PRIVATE)

    private suspend fun changePackage(
        context: Context,
        packageName: String?,
        block: suspend (DevicePolicyManager, android.content.ComponentName, String) -> CommandOutcome,
    ): CommandOutcome {
        if (packageName == null) return error("Package name missing", null)
        if (packageName == context.packageName) return CommandOutcome("denied", "Refusing to change the agent", packageName)
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        return block(dpm, AgentDeviceAdminReceiver.active(context), packageName)
    }

    private suspend fun clearData(
        context: Context,
        dpm: DevicePolicyManager,
        admin: android.content.ComponentName,
        packageName: String,
    ): CommandOutcome {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return error("Clearing app data requires Android 9", packageName)
        val succeeded = suspendCancellableCoroutine { cont ->
            dpm.clearApplicationUserData(admin, packageName, context.mainExecutor) { _, ok ->
                if (cont.isActive) cont.resume(ok)
            }
        }
        return if (succeeded) ok("Cleared data for $packageName", packageName) else error("Could not clear $packageName", packageName)
    }

    /** A Device Owner may uninstall without holding the delete permissions. */
    @SuppressLint("MissingPermission")
    private suspend fun uninstall(context: Context, packageName: String): CommandOutcome {
        val action = "${context.packageName}.UNINSTALL_RESULT"
        var receiver: BroadcastReceiver? = null
        val status = try {
            withTimeoutOrNull(UNINSTALL_TIMEOUT_MS) {
                suspendCancellableCoroutine { cont ->
                    val waiting = object : BroadcastReceiver() {
                        override fun onReceive(ctx: Context, intent: Intent) {
                            val code = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
                            val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()
                            if (cont.isActive) cont.resume(code to message)
                        }
                    }
                    receiver = waiting
                    ContextCompat.registerReceiver(context, waiting, IntentFilter(action), ContextCompat.RECEIVER_NOT_EXPORTED)
                    cont.invokeOnCancellation { runCatching { context.unregisterReceiver(waiting) } }
                    // The system writes the status into this intent, which an immutable PendingIntent drops.
                    val mutable = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                    val pending = PendingIntent.getBroadcast(
                        context,
                        0,
                        Intent(action).setPackage(context.packageName),
                        PendingIntent.FLAG_UPDATE_CURRENT or mutable,
                    )
                    try {
                        context.packageManager.packageInstaller.uninstall(packageName, pending.intentSender)
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        if (cont.isActive) cont.resume(PackageInstaller.STATUS_FAILURE to (e.message ?: "Uninstall failed"))
                    }
                }
            }
        } finally {
            receiver?.let { runCatching { context.unregisterReceiver(it) } }
        }
        if (status == null) return error("Uninstall timed out", packageName)
        val (code, message) = status
        return when (code) {
            PackageInstaller.STATUS_SUCCESS -> ok("Uninstalled $packageName", packageName)
            PackageInstaller.STATUS_PENDING_USER_ACTION -> error("Uninstall needs a confirmation on the phone", packageName)
            else -> error(message.ifBlank { "Uninstall status $code" }, packageName)
        }
    }

    /** [locate] checks the permission. */
    @SuppressLint("MissingPermission")
    private suspend fun readFixes(context: Context, locations: LocationManager): List<JSONObject> {
        val last = providers(locations).firstNotNullOfOrNull { provider ->
            runCatching { locations.getLastKnownLocation(provider) }.getOrNull()
        }
        val current = currentFix(context, locations)
        return listOfNotNull(last, current)
            .distinctBy { it.time }
            .map { locationEvent(it) }
    }

    @SuppressLint("MissingPermission")
    private suspend fun currentFix(context: Context, locations: LocationManager): Location? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
        val provider = providers(locations).firstOrNull() ?: return null
        return withTimeoutOrNull(CURRENT_FIX_MS) {
            suspendCancellableCoroutine { cont ->
                val signal = CancellationSignal()
                cont.invokeOnCancellation { signal.cancel() }
                try {
                    locations.getCurrentLocation(provider, signal, context.mainExecutor) { location ->
                        if (cont.isActive) cont.resume(location)
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    if (cont.isActive) cont.resume(null)
                }
            }
        }
    }

    private fun providers(locations: LocationManager): List<String> {
        val names = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) names += LocationManager.FUSED_PROVIDER
        names += LocationManager.GPS_PROVIDER
        names += LocationManager.NETWORK_PROVIDER
        return names.filter { runCatching { locations.isProviderEnabled(it) }.getOrDefault(false) }
    }

    private fun locationEvent(location: Location) = Events.build("location") {
        put("latitude", location.latitude)
        put("longitude", location.longitude)
        put("accuracy_m", location.accuracy.toInt())
        put("provider", location.provider ?: "")
        put("command", "android-locate")
    }

    private fun response(command: String, result: String, detail: String, packageName: String?, origin: String = "manager") = Events.build("response") {
        put("command", command)
        put("result", result)
        put("detail", detail)
        put("origin", origin)
        if (!packageName.isNullOrEmpty()) put("package", packageName)
    }

    private fun ok(detail: String, packageName: String?) = CommandOutcome("ok", detail, packageName)

    private fun error(detail: String, packageName: String?) = CommandOutcome("error", detail, packageName)

    private data class CommandOutcome(val result: String, val detail: String, val packageName: String?)

    private const val OLD_COMPONENT =
        "This phone was made Device Owner without the lock and wipe policies. Factory-reset it and use DeviceOwnerReceiver"

    /** Fine and coarse first: Android only grants background access on top of them. */
    private val LOCATE_PERMISSIONS = buildList {
        add(Manifest.permission.ACCESS_FINE_LOCATION)
        add(Manifest.permission.ACCESS_COARSE_LOCATION)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) add(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
    }

    private const val WIPE_DELAY_MS = 3_000L
    private const val UNINSTALL_TIMEOUT_MS = 60_000L
    private const val CURRENT_FIX_MS = 20_000L
    private const val LOCATE_PREFS = "device_commands"
    private const val KEY_LOCATE = "locate_restore"
}
