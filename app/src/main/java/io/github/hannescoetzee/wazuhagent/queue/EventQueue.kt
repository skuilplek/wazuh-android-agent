package io.github.hannescoetzee.wazuhagent.queue

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * Durable FIFO of events the manager has not confirmed yet, so nothing is lost while the phone
 * is offline. Past [MAX_EVENTS] the oldest are dropped, and [onDropped] gets the number dropped
 * since the app started.
 *
 * Every event is also copied to the history the app shows, for [HISTORY_DAYS] days. [appLabel]
 * names an app from its package there.
 */
class EventQueue(
    private val dao: EventDao,
    private val appLabel: (String) -> String? = { null },
    private val onDropped: (total: Long) -> Unit = {},
) {
    private val wakeups = Channel<Unit>(Channel.CONFLATED)

    val size: Flow<Int> = dao.observeCount()

    suspend fun enqueue(event: JSONObject, location: String = LOCATION) {
        val queued = QueuedEvent(location = location, message = truncate(event.toString()), createdAt = System.currentTimeMillis())
        dao.store(queued, historyEntry(queued, event))
        val inserts = inserts.incrementAndGet()
        // Also right after a start, so a phone that restarts the app often still drops old history.
        if (inserts % TRIM_HISTORY_EVERY == 1) {
            dao.trimHistory(queued.createdAt - TimeUnit.DAYS.toMillis(HISTORY_DAYS), MAX_HISTORY)
        }
        if (inserts % TRIM_EVERY == 0) {
            val dropped = dao.trimTo(MAX_EVENTS)
            if (dropped > 0) onDropped(droppedTotal.addAndGet(dropped.toLong()))
        }
        wakeups.trySend(Unit)
    }

    /**
     * For the uncaught-exception handler. Room refuses to write on the main thread, so this writes
     * on another one and waits at most [timeoutMs], in case the database is stuck. A failure is
     * returned, not thrown: thrown on that thread it would reach the handler again.
     */
    fun enqueueBlocking(event: JSONObject, location: String = LOCATION, timeoutMs: Long = CRASH_WRITE_TIMEOUT_MS): Result<Unit> {
        var result: Result<Unit> = Result.failure(TimeoutException("Event not stored within $timeoutMs ms"))
        val writer = thread(isDaemon = true, name = "event-queue-blocking") {
            result = runCatching {
                val queued = QueuedEvent(location = location, message = truncate(event.toString()), createdAt = System.currentTimeMillis())
                dao.storeBlocking(queued, historyEntry(queued, event))
                wakeups.trySend(Unit)
            }
        }
        writer.join(timeoutMs)
        return result
    }

    /** The oldest events with an id above [afterId]. */
    suspend fun after(afterId: Long, limit: Int): List<QueuedEvent> = dao.after(afterId, limit)

    suspend fun remove(ids: List<Long>) {
        // SQLite before Android 11 allows 999 variables per statement.
        ids.chunked(500).forEach { dao.confirm(it) }
    }

    suspend fun clear() = dao.clear()

    /** Suspends until something is enqueued or [timeoutMs] passes. */
    suspend fun awaitNew(timeoutMs: Long) {
        withTimeoutOrNull(timeoutMs) { wakeups.receive() }
    }

    private val inserts = AtomicInteger()
    private val droppedTotal = AtomicLong()

    /** The id is filled in when the event is stored. Describing it must never stop it from being sent. */
    private fun historyEntry(queued: QueuedEvent, event: JSONObject): HistoryEntry {
        val body = event.optJSONObject("android")
        val type = body?.optString("type").orEmpty()
        val text = runCatching { describeEvent(type, body ?: event, appLabel) }.getOrDefault(EventText(type, ""))
        return HistoryEntry(
            id = 0,
            type = type,
            packageName = body?.optString("package")?.takeIf { it.isNotEmpty() },
            title = text.title,
            detail = text.detail,
            message = queued.message,
            createdAt = queued.createdAt,
        )
    }

    private fun truncate(message: String): String {
        if (message.length <= MAX_MESSAGE_CHARS) return message
        val type = runCatching { JSONObject(message).getJSONObject("android").optString("type") }.getOrDefault("")
        return JSONObject().put(
            "android",
            JSONObject().put("type", type).put("truncated", true).put("original_size", message.length),
        ).toString()
    }

    companion object {
        const val LOCATION = "android"
        const val MAX_EVENTS = 20_000
        const val HISTORY_DAYS = 30L
        const val MAX_HISTORY = 20_000
        private const val TRIM_EVERY = 500
        private const val TRIM_HISTORY_EVERY = 50
        private const val CRASH_WRITE_TIMEOUT_MS = 2_000L
        /** Leaves room under the manager's 65k limit for multi-byte characters and the queue header. */
        private const val MAX_MESSAGE_CHARS = 20_000
    }
}
