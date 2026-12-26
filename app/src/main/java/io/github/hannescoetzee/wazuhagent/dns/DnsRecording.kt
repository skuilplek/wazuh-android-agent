package io.github.hannescoetzee.wazuhagent.dns

import android.content.Context
import android.content.Intent
import android.net.Network
import android.net.VpnService
import android.os.Build
import androidx.core.content.edit
import io.github.hannescoetzee.wazuhagent.admin.NetworkLogGroup
import io.github.hannescoetzee.wazuhagent.app
import io.github.hannescoetzee.wazuhagent.collectors.AgentLog
import io.github.hannescoetzee.wazuhagent.collectors.networkLogEvent
import io.github.hannescoetzee.wazuhagent.queue.Lookup
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.ZoneId

/** Names looked up by one app since the last write. */
internal data class LookupBatch(val uid: Int, val host: String, val count: Int, val first: Long, val last: Long)

/** Merges repeats, because apps ask for the same name again and again. */
internal class PendingLookups {
    private val byKey = LinkedHashMap<Pair<Int, String>, LookupBatch>()

    /** Returns how many different lookups are waiting. */
    @Synchronized
    fun add(uid: Int, host: String, now: Long): Int {
        val key = uid to host
        val seen = byKey[key]
        byKey[key] = seen?.copy(count = seen.count + 1, last = now) ?: LookupBatch(uid, host, 1, now, now)
        return byKey.size
    }

    @Synchronized
    fun take(): List<LookupBatch> = byKey.values.toList().also { byKey.clear() }
}

/**
 * DNS recording is off until the user turns it on, and stays on the phone unless
 * [isSending] is also on. Then lookups go to the manager as the `network_log` events that
 * Device Owner phones send, so the suspicious-domain rules apply to them.
 */
object DnsRecording {
    private const val PREFS = "dns_recording"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_SENDING = "sending"

    internal val runningNow = MutableStateFlow(false)
    val running: StateFlow<Boolean> = runningNow.asStateFlow()

    /** The network lookups go out on while recording. */
    internal val networkNow = MutableStateFlow<Network?>(null)

    internal val bypassedNow = MutableStateFlow(false)
    /** Private DNS names a provider, so lookups go straight to it and are not seen here. */
    val bypassed: StateFlow<Boolean> = bypassedNow.asStateFlow()

    /** Android can name the app behind a lookup from version 10. */
    val supported: Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q

    fun isEnabled(context: Context): Boolean = supported && prefs(context).getBoolean(KEY_ENABLED, false)
    fun isSending(context: Context): Boolean = prefs(context).getBoolean(KEY_SENDING, false)
    fun setSending(context: Context, sending: Boolean) = prefs(context).edit { putBoolean(KEY_SENDING, sending) }
    internal fun setEnabled(context: Context, enabled: Boolean) = prefs(context).edit { putBoolean(KEY_ENABLED, enabled) }

    /** The Android dialog to show first, or null when the user already agreed. */
    fun consent(context: Context): Intent? = VpnService.prepare(context)

    fun turnOn(context: Context) {
        if (!supported) return
        setEnabled(context, true)
        start(context)
    }

    fun turnOff(context: Context) {
        setEnabled(context, false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) DnsRecorderService.stop(context)
    }

    /** After a restart of the phone or the agent. */
    fun startIfEnabled(context: Context) {
        if (!isEnabled(context)) return
        if (consent(context) != null) {
            setEnabled(context, false)
            AgentLog.warn("DNS recording is off: Android no longer allows it, usually because another VPN was used")
            return
        }
        start(context)
    }

    private fun start(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        runCatching { context.startService(Intent(context, DnsRecorderService::class.java)) }
            .onFailure { AgentLog.warn("DNS recording could not start: ${it.message}") }
    }

    internal fun store(context: Context, batch: List<LookupBatch>) {
        val app = context.app
        app.appScope.launch(Dispatchers.IO) {
            val named = batch.map { packageOf(app, it.uid) to it }
            app.lookups.add(named.map { (name, lookup) -> Lookup(name, lookup.host, dayOf(lookup.last), lookup.count, lookup.last) })
            if (!isSending(app) || app.store.agentKey == null) return@launch
            named.forEach { (name, lookup) ->
                app.queue.enqueue(
                    networkLogEvent(NetworkLogGroup("dns", name, lookup.host, null, emptyList(), lookup.count, lookup.first, lookup.last)),
                )
            }
        }
    }

    /** The first package of the app's user id. System services share one, and an unknown id is reported as such. */
    private fun packageOf(context: Context, uid: Int): String = when {
        uid < 0 -> "unknown"
        else -> context.packageManager.getPackagesForUid(uid)?.minOrNull() ?: "uid:$uid"
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}

internal fun dayOf(millis: Long): Long = Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()).toLocalDate().toEpochDay()
