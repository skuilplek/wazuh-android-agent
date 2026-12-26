package io.github.hannescoetzee.wazuhagent.queue

import android.content.Context
import androidx.room.AutoMigration
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "events")
data class QueuedEvent(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val location: String,
    val message: String,
    val createdAt: Long,
)

/**
 * A copy of an event for the app's own screens, kept after the manager confirmed the event.
 * [id] is the queue id. [title] and [detail] are written once, so an app keeps its name here
 * after it is uninstalled and a search finds the words on screen.
 */
@Entity(tableName = "history", indices = [Index("createdAt"), Index("type"), Index("packageName")])
data class HistoryEntry(
    @PrimaryKey val id: Long,
    val type: String,
    val packageName: String?,
    val title: String,
    val detail: String,
    val message: String,
    val createdAt: Long,
    val sent: Boolean = false,
)

enum class Delivery { SENT, QUEUED, NOT_SENT }

/** A [HistoryEntry] as read back. [queued] is whether the upload queue still holds it. */
data class HistoryEvent(
    val id: Long,
    val type: String,
    val packageName: String?,
    val title: String,
    val detail: String,
    val message: String,
    val createdAt: Long,
    val sent: Boolean,
    val queued: Boolean,
) {
    /** Neither sent nor queued: dropped from a full queue, or cleared when the enrollment was forgotten. */
    val delivery: Delivery
        get() = when {
            sent -> Delivery.SENT
            queued -> Delivery.QUEUED
            else -> Delivery.NOT_SENT
        }
}

/** Names one app looked up on one day ([day] counts from 1970). [lastSeen] is the time of the latest. */
@Entity(tableName = "lookups", primaryKeys = ["packageName", "host", "day"], indices = [Index("day")])
data class Lookup(
    val packageName: String,
    val host: String,
    val day: Long,
    val count: Int,
    val lastSeen: Long,
)

/** One name over several days. */
data class HostCount(val host: String, val count: Int, val lastSeen: Long)

/** DNS lookups for the app's own screens. They stay on the phone; what is sent goes through the queue. */
@Dao
interface LookupDao {
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(lookup: Lookup): Long

    @Query(
        "UPDATE lookups SET count = count + :count, lastSeen = max(lastSeen, :lastSeen) " +
            "WHERE packageName = :packageName AND host = :host AND day = :day",
    )
    suspend fun increase(packageName: String, host: String, day: Long, count: Int, lastSeen: Long)

    @Query("DELETE FROM lookups WHERE day < :before OR rowid <= (SELECT max(rowid) FROM lookups) - :keep")
    suspend fun trim(before: Long, keep: Int)

    @Transaction
    suspend fun add(lookups: List<Lookup>) {
        if (lookups.isEmpty()) return
        lookups.forEach { if (insert(it) == -1L) increase(it.packageName, it.host, it.day, it.count, it.lastSeen) }
        trim(lookups.maxOf { it.day } - KEEP_DAYS, KEEP_ROWS)
    }

    @Query(
        "SELECT host, SUM(count) AS count, MAX(lastSeen) AS lastSeen FROM lookups WHERE packageName = :packageName " +
            "GROUP BY host ORDER BY lastSeen DESC LIMIT :limit",
    )
    fun observe(packageName: String, limit: Int): Flow<List<HostCount>>

    @Query("SELECT COUNT(DISTINCT host) FROM lookups")
    fun observeHosts(): Flow<Int>

    @Query("SELECT * FROM lookups ORDER BY lastSeen DESC")
    suspend fun all(): List<Lookup>

    @Query("DELETE FROM lookups")
    suspend fun clear()

    companion object {
        const val KEEP_DAYS = 30L
        const val KEEP_ROWS = 20_000
    }
}

data class TypeCount(val type: String, val count: Int)

@Dao
interface EventDao {
    @Insert
    suspend fun insert(event: QueuedEvent): Long

    @Insert
    fun insertBlocking(event: QueuedEvent): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertHistory(entry: HistoryEntry)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    fun insertHistoryBlocking(entry: HistoryEntry)

    @Transaction
    suspend fun store(event: QueuedEvent, history: HistoryEntry): Long {
        val id = insert(event)
        insertHistory(history.copy(id = id))
        return id
    }

    @Transaction
    fun storeBlocking(event: QueuedEvent, history: HistoryEntry): Long {
        val id = insertBlocking(event)
        insertHistoryBlocking(history.copy(id = id))
        return id
    }

    @Query("SELECT * FROM events WHERE id > :afterId ORDER BY id ASC LIMIT :limit")
    suspend fun after(afterId: Long, limit: Int): List<QueuedEvent>

    @Query("DELETE FROM events WHERE id IN (:ids)")
    suspend fun delete(ids: List<Long>)

    @Query("UPDATE history SET sent = 1 WHERE id IN (:ids)")
    suspend fun markSent(ids: List<Long>)

    @Transaction
    suspend fun confirm(ids: List<Long>) {
        markSent(ids)
        delete(ids)
    }

    @Query("SELECT COUNT(*) FROM events")
    fun observeCount(): Flow<Int>

    @Query("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT :keep)")
    suspend fun trimTo(keep: Int): Int

    @Query(
        "DELETE FROM history WHERE createdAt < :before " +
            "OR id <= (SELECT id FROM history ORDER BY id DESC LIMIT 1 OFFSET :keep)",
    )
    suspend fun trimHistory(before: Long, keep: Int)

    @Query("DELETE FROM events")
    suspend fun clear()
}

/** Reads for the app's screens. Nothing here changes what is sent. */
@Dao
interface HistoryDao {
    /** Newest first, for reading all of it in parts. */
    @Query(
        "SELECT h.*, EXISTS(SELECT 1 FROM events e WHERE e.id = h.id) AS queued FROM history h " +
            "WHERE h.id < :before ORDER BY h.id DESC LIMIT :limit",
    )
    suspend fun page(before: Long, limit: Int): List<HistoryEvent>

    /** Newest first. An empty [search] and a null [type] or [packageName] match everything. */
    @Query(
        "SELECT h.*, EXISTS(SELECT 1 FROM events e WHERE e.id = h.id) AS queued FROM history h " +
            "WHERE (:type IS NULL OR h.type = :type) " +
            "AND (:packageName IS NULL OR h.packageName = :packageName) " +
            "AND (:search = '' OR instr(lower(h.title || ' ' || h.detail || ' ' || h.type || ' ' || h.message), lower(:search)) > 0) " +
            "ORDER BY h.id DESC LIMIT :limit",
    )
    fun observe(type: String?, packageName: String?, search: String, limit: Int): Flow<List<HistoryEvent>>

    @Query("SELECT type, COUNT(*) AS count FROM history GROUP BY type ORDER BY count DESC, type")
    fun observeTypes(): Flow<List<TypeCount>>

    @Query("SELECT createdAt FROM history WHERE createdAt >= :from")
    fun observeTimes(from: Long): Flow<List<Long>>

    @Query("DELETE FROM history")
    suspend fun clear()
}

@Database(
    entities = [QueuedEvent::class, HistoryEntry::class, Lookup::class],
    version = 3,
    exportSchema = true,
    autoMigrations = [AutoMigration(from = 1, to = 2), AutoMigration(from = 2, to = 3)],
)
abstract class EventDatabase : RoomDatabase() {
    abstract fun events(): EventDao
    abstract fun history(): HistoryDao
    abstract fun lookups(): LookupDao

    companion object {
        fun create(context: Context): EventDatabase =
            Room.databaseBuilder(context, EventDatabase::class.java, "event-queue.db").build()
    }
}
