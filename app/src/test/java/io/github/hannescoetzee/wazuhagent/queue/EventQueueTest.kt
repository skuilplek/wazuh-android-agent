package io.github.hannescoetzee.wazuhagent.queue

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EventQueueTest {
    private val dao = FakeDao()
    private val dropped = mutableListOf<Long>()
    private val queue = EventQueue(dao, appLabel = { "Name of $it" }) { dropped.add(it) }

    private fun event(text: String = "x") = JSONObject().put("android", JSONObject().put("type", "test").put("text", text))

    private fun enqueue(count: Int) = runBlocking { repeat(count) { queue.enqueue(event()) } }

    @Test
    fun reportsNothingWhileNothingIsDropped() {
        enqueue(EventQueue.MAX_EVENTS)
        assertEquals(EventQueue.MAX_EVENTS, dao.events.size)
        assertEquals(emptyList<Long>(), dropped)
    }

    @Test
    fun reportsTheTotalDroppedWhenFull() {
        enqueue(EventQueue.MAX_EVENTS + 1_000)
        assertEquals(EventQueue.MAX_EVENTS, dao.events.size)
        assertEquals(1_001L, dao.events.first().id)
        assertEquals(listOf(500L, 1_000L), dropped)
    }

    @Test
    fun readsPastEventsThatAreSentButNotConfirmed() = runBlocking {
        enqueue(5)
        assertEquals(listOf(3L, 4L), queue.after(2, 2).map { it.id })
        assertEquals(5, dao.events.size)
    }

    @Test
    fun removesManyEventsWithinTheSqliteVariableLimit() = runBlocking {
        enqueue(1_200)
        queue.remove((1L..1_100L).toList())
        assertEquals((1_101L..1_200L).toList(), dao.events.map { it.id })
        assertTrue(dao.deleteSizes.all { it <= 999 })
    }

    @Test
    fun replacesAnOversizedEvent() = runBlocking {
        queue.enqueue(event("x".repeat(30_000)))
        val stored = JSONObject(dao.events.single().message).getJSONObject("android")
        assertEquals("test", stored.getString("type"))
        assertTrue(stored.getBoolean("truncated"))
    }

    @Test
    fun storesACrashFromAnotherThreadBeforeReturning() {
        // Room throws on the main thread, where most crashes happen.
        val caller = Thread.currentThread()
        dao.onInsertBlocking = { check(Thread.currentThread() !== caller) { "Cannot access database on the main thread" } }
        assertTrue(queue.enqueueBlocking(event()).isSuccess)
        assertEquals(1, dao.events.size)
    }

    @Test
    fun aFailedCrashWriteIsReturnedInsteadOfThrown() {
        val uncaught = mutableListOf<Throwable>()
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught.add(e) }
        try {
            dao.onInsertBlocking = { error("disk full") }
            assertEquals("disk full", queue.enqueueBlocking(event()).exceptionOrNull()?.message)
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(previous)
        }
        assertEquals(emptyList<Throwable>(), uncaught)
    }

    @Test(timeout = 5_000)
    fun aStuckDatabaseDoesNotHoldUpTheCrash() {
        dao.onInsertBlocking = { Thread.sleep(60_000) }
        assertTrue(queue.enqueueBlocking(event(), timeoutMs = 50).isFailure)
    }

    @Test
    fun keepsAReadableCopyAfterTheEventIsSent() = runBlocking {
        val lookup = JSONObject().put("type", "network_log").put("kind", "dns").put("package", "com.a").put("hostname", "example.com")
        queue.enqueue(JSONObject().put("android", lookup))
        queue.enqueue(event())
        queue.remove(listOf(1L))
        assertEquals(listOf(2L), dao.events.map { it.id })
        val kept = dao.history.first()
        assertEquals(1L, kept.id)
        assertEquals("com.a", kept.packageName)
        assertEquals("Name of com.a looked up example.com", kept.title)
        assertEquals(listOf(true, false), dao.history.map { it.sent })
    }

    @Test
    fun trimsHistoryOnTheFirstEventAndThenEveryFifty() {
        enqueue(101)
        assertEquals(3, dao.historyTrims)
    }

    private class FakeDao : EventDao {
        val events = ArrayDeque<QueuedEvent>()
        val history = mutableListOf<HistoryEntry>()
        var historyTrims = 0
        val deleteSizes = mutableListOf<Int>()
        var onInsertBlocking: () -> Unit = {}
        private var lastId = 0L

        override suspend fun insert(event: QueuedEvent) = store(event)
        override fun insertBlocking(event: QueuedEvent): Long {
            onInsertBlocking()
            return store(event)
        }
        private fun store(event: QueuedEvent): Long {
            events.addLast(event.copy(id = ++lastId))
            return lastId
        }
        override suspend fun after(afterId: Long, limit: Int) = events.filter { it.id > afterId }.take(limit)
        override suspend fun delete(ids: List<Long>) {
            deleteSizes.add(ids.size)
            val gone = ids.toSet()
            events.removeAll { it.id in gone }
        }
        override fun observeCount(): Flow<Int> = flowOf(events.size)
        override suspend fun trimTo(keep: Int): Int {
            val excess = (events.size - keep).coerceAtLeast(0)
            repeat(excess) { events.removeFirst() }
            return excess
        }
        override suspend fun insertHistory(entry: HistoryEntry) { history.add(entry) }
        override fun insertHistoryBlocking(entry: HistoryEntry) { history.add(entry) }
        override suspend fun markSent(ids: List<Long>) {
            val sent = ids.toSet()
            history.replaceAll { if (it.id in sent) it.copy(sent = true) else it }
        }
        override suspend fun trimHistory(before: Long, keep: Int) { historyTrims++ }
        override suspend fun clear() = events.clear()
    }
}
