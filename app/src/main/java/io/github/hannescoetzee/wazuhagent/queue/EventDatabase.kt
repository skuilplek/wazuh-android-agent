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
    entities = [QueuedEvent::class, HistoryEntry::class],
    version = 2,
    exportSchema = true,
    autoMigrations = [AutoMigration(from = 1, to = 2)],
)
abstract class EventDatabase : RoomDatabase() {
    abstract fun events(): EventDao
    abstract fun history(): HistoryDao

    companion object {
        fun create(context: Context): EventDatabase =
            Room.databaseBuilder(context, EventDatabase::class.java, "event-queue.db").build()
    }
}
