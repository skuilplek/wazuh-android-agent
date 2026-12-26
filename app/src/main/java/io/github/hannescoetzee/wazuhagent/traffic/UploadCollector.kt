package io.github.hannescoetzee.wazuhagent.traffic

import android.content.Context
import androidx.core.content.edit
import io.github.hannescoetzee.wazuhagent.collectors.AppSource
import io.github.hannescoetzee.wazuhagent.collectors.Capabilities
import io.github.hannescoetzee.wazuhagent.collectors.Events
import io.github.hannescoetzee.wazuhagent.queue.EventQueue
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Sends `background_upload` when an app that did not come with the phone sent an unusual amount
 * in the last 24 hours while it was not on screen. An app is reported at most once a day.
 */
class UploadCollector(private val context: Context) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    suspend fun collectAndReport(queue: EventQueue) = lock.withLock {
        if (!Capabilities.usageAccessGranted(context)) return@withLock
        val now = System.currentTimeMillis()
        val reader = TrafficReader(context)
        val today = reader.byUid(now - DAY_MS, now)
        if (today.values.none { it.sent >= UPLOAD_MIN_BYTES }) return@withLock
        val background = reader.backgroundSent(now)
        val before = reader.byUid(now - (AVERAGE_DAYS + 1) * DAY_MS, now - DAY_MS)

        unusualUploads(background, before.mapValues { it.value.sent / AVERAGE_DAYS }).forEach { upload ->
            val app = reader.describe(upload.uid, today[upload.uid] ?: Traffic())
            val name = app.packageName ?: return@forEach
            if (app.source == AppSource.SYSTEM || name == context.packageName) return@forEach
            if (now - prefs.getLong(name, 0) < DAY_MS) return@forEach
            queue.enqueue(
                Events.build("background_upload") {
                    put("package", name)
                    put("label", app.label)
                    put("sideloaded", app.source == AppSource.SIDELOADED)
                    put("uploaded_mb", upload.bytes / MB)
                    put("average_mb", upload.averageBytes / MB)
                    put("window_hours", 24)
                },
            )
            prefs.edit { putLong(name, now) }
        }
    }

    companion object {
        const val PREFS = "upload_state"
        private const val AVERAGE_DAYS = 7
        private const val DAY_MS = 24 * 60 * 60 * 1000L
        private val lock = Mutex()
    }
}

private const val MB = 1024 * 1024L
internal const val UPLOAD_MIN_BYTES = 50 * MB
internal const val UPLOAD_FACTOR = 3

internal data class Upload(val uid: Int, val bytes: Long, val averageBytes: Long)

/** At least [UPLOAD_MIN_BYTES] while not on screen, and at least [UPLOAD_FACTOR] times what the app sends in a whole average day. */
internal fun unusualUploads(background: Map<Int, Long>, averageSent: Map<Int, Long>): List<Upload> = background
    .map { (uid, bytes) -> Upload(uid, bytes, averageSent[uid] ?: 0) }
    .filter { it.bytes >= UPLOAD_MIN_BYTES && it.bytes >= it.averageBytes * UPLOAD_FACTOR }
    .sortedByDescending { it.bytes }
