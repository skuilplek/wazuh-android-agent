package io.github.hannescoetzee.wazuhagent.collectors

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import android.os.SystemClock
import androidx.core.content.edit
import io.github.hannescoetzee.wazuhagent.queue.EventQueue
import kotlinx.coroutines.delay

/**
 * Notes every minute that the agent is running. When it starts and the last note is old, it sends
 * `monitoring_gap`: how long nothing was watched, and why as far as Android says.
 */
class Heartbeat(private val context: Context) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    suspend fun run(queue: EventQueue) {
        report(queue)
        while (true) {
            prefs.edit {
                putLong(KEY_LAST, System.currentTimeMillis())
                remove(KEY_STOPPED)
            }
            delay(INTERVAL_MS)
        }
    }

    /** The user pressed Stop, which would otherwise look like Android ending the app. */
    fun markStopped() = prefs.edit(commit = true) { putBoolean(KEY_STOPPED, true) }

    private suspend fun report(queue: EventQueue) {
        val last = prefs.getLong(KEY_LAST, 0)
        if (last == 0L) return
        val now = System.currentTimeMillis()
        val booted = now - SystemClock.elapsedRealtime()
        val gap = gap(last, booted, now) ?: return
        val reason = when {
            prefs.getBoolean(KEY_STOPPED, false) -> "stopped_in_app"
            gap.minutesPhoneOn < MIN_MINUTES -> "phone_off"
            else -> exitReason(last)
        }
        queue.enqueue(
            Events.build("monitoring_gap") {
                put("from", Events.iso(last))
                put("to", Events.iso(now))
                put("minutes", gap.minutes)
                put("minutes_phone_on", gap.minutesPhoneOn)
                put("reason", reason)
            },
        )
    }

    /** Android 11 and newer say how the app's last process ended. */
    private fun exitReason(last: Long): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return "unknown"
        val exit = runCatching {
            context.getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(context.packageName, 0, 10)
                .filter { it.processName == context.packageName && it.timestamp >= last - INTERVAL_MS }
                .minByOrNull { it.timestamp }
        }.getOrNull() ?: return "unknown"
        return when (exit.reason) {
            ApplicationExitInfo.REASON_USER_REQUESTED, ApplicationExitInfo.REASON_USER_STOPPED -> "force_stopped"
            ApplicationExitInfo.REASON_LOW_MEMORY -> "low_memory"
            ApplicationExitInfo.REASON_CRASH, ApplicationExitInfo.REASON_CRASH_NATIVE, ApplicationExitInfo.REASON_ANR -> "crashed"
            else -> "ended_by_android"
        }
    }

    companion object {
        const val PREFS = "heartbeat"
        private const val KEY_LAST = "last"
        private const val KEY_STOPPED = "stopped_in_app"
        private const val INTERVAL_MS = 60_000L
    }
}

internal const val MIN_MINUTES = 30L

internal data class Gap(val minutes: Long, val minutesPhoneOn: Long)

/** Null for less than [MIN_MINUTES], such as an app update or a restart. The time before [booted] the phone may have been off. */
internal fun gap(last: Long, booted: Long, now: Long): Gap? {
    val minutes = (now - last) / 60_000
    if (minutes < MIN_MINUTES) return null
    return Gap(minutes, (now - maxOf(last, booted)) / 60_000)
}
