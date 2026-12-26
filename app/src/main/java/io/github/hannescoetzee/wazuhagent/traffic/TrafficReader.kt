package io.github.hannescoetzee.wazuhagent.traffic

import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.net.ConnectivityManager
import android.util.Log
import io.github.hannescoetzee.wazuhagent.collectors.AppSource
import io.github.hannescoetzee.wazuhagent.collectors.PackageReader
import io.github.hannescoetzee.wazuhagent.collectors.appSource

/** Bytes on Wi-Fi and mobile data. */
data class Traffic(val sent: Long = 0, val received: Long = 0) {
    operator fun plus(other: Traffic) = Traffic(sent + other.sent, received + other.received)
    val total: Long get() = sent + received
}

/** Android counts per user id, which a few apps share. [packageName] is the first of them, or null when none is installed any more. */
data class AppTraffic(val uid: Int, val packageName: String?, val label: String, val source: AppSource, val traffic: Traffic)

/** Traffic per app from Android's own counters. Needs Usage Access. Android keeps them in two-hour blocks, so short periods are estimates. */
class TrafficReader(private val context: Context) {
    private val packages = PackageReader(context)
    private val stats = context.getSystemService(NetworkStatsManager::class.java)

    /** Apps that used the network in the period, most sent first. */
    fun read(from: Long, to: Long): List<AppTraffic> = byUid(from, to)
        .filterValues { it.total > 0 }
        .map { (uid, traffic) -> describe(uid, traffic) }
        // The parts of Android that use the network under ids of their own are one row.
        .groupBy { if (it.uid in 0 until FIRST_APP_UID && it.packageName == null) SYSTEM_UID else it.uid }
        .map { (uid, same) -> same.first().copy(uid = uid, traffic = same.map { it.traffic }.reduce(Traffic::plus)) }
        .sortedWith(compareByDescending<AppTraffic> { it.traffic.sent }.thenBy { it.label })

    fun uidOf(packageName: String): Int? = packages.packageInfo(packageName)?.applicationInfo?.uid

    fun byUid(from: Long, to: Long): Map<Int, Traffic> {
        val totals = HashMap<Int, Traffic>()
        // A phone without one of the two answers with an error, not with zero.
        val failures = NETWORKS.mapNotNull { network ->
            runCatching {
                stats.querySummary(network, null, from, to).use { result ->
                    val bucket = NetworkStats.Bucket()
                    while (result.hasNextBucket()) {
                        result.getNextBucket(bucket)
                        totals[bucket.uid] = (totals[bucket.uid] ?: Traffic()) + Traffic(bucket.txBytes, bucket.rxBytes)
                    }
                }
            }.exceptionOrNull()
        }
        if (failures.size == NETWORKS.size) throw failures.first()
        return totals
    }

    /**
     * What each user id sent in the last 24 hours while none of its apps was on screen.
     *
     * Android's own foreground counter is not used: it also counts an app as in the foreground
     * while it only runs a foreground or accessibility service, which is how spyware runs.
     */
    fun backgroundSent(now: Long): Map<Int, Long> {
        val from = now - DAY_MS
        val slices = HashMap<Int, MutableList<SentSlice>>()
        NETWORKS.forEach { network ->
            runCatching {
                // Android leaves out blocks that are not entirely in the period, and the current one ends later.
                stats.queryDetails(network, null, from, now + BLOCK_MS).use { result ->
                    val bucket = NetworkStats.Bucket()
                    while (result.hasNextBucket()) {
                        result.getNextBucket(bucket)
                        if (bucket.txBytes > 0) {
                            slices.getOrPut(bucket.uid) { mutableListOf() }.add(SentSlice(bucket.startTimeStamp, bucket.endTimeStamp, bucket.txBytes))
                        }
                    }
                }
            }.onFailure { Log.d("TrafficReader", "No traffic details for network type $network: ${it.message}") }
        }
        val onScreen = onScreen(from - BLOCK_MS, now)
        return slices.mapValues { (uid, sent) ->
            val periods = context.packageManager.getPackagesForUid(uid).orEmpty().flatMap { onScreen[it].orEmpty() }
            sentOffScreen(sent, periods)
        }
    }

    /** When each package was on screen. */
    private fun onScreen(from: Long, to: Long): Map<String, List<LongRange>> {
        val usage = context.getSystemService(UsageStatsManager::class.java)
        val changes = mutableListOf<ScreenChange>()
        val events = usage.queryEvents(from, to)
        val event = UsageEvents.Event()
        @Suppress("DEPRECATION")
        while (events?.getNextEvent(event) == true) {
            when (event.eventType) {
                UsageEvents.Event.MOVE_TO_FOREGROUND -> changes.add(ScreenChange(event.packageName, event.timeStamp, true))
                UsageEvents.Event.MOVE_TO_BACKGROUND -> changes.add(ScreenChange(event.packageName, event.timeStamp, false))
            }
        }
        val periods = screenPeriods(changes, from, to)
        // An app that never left the screen, as on a kiosk, has no events but does have screen time.
        val always = usage.queryAndAggregateUsageStats(from, to)
            .filter { (name, stats) -> name !in periods && stats.totalTimeInForeground > 0 && stats.lastTimeUsed >= from }
            .mapValues { listOf(from..to) }
        return periods + always
    }

    fun describe(uid: Int, traffic: Traffic): AppTraffic {
        val names = context.packageManager.getPackagesForUid(uid)?.sorted().orEmpty()
        val info = names.firstNotNullOfOrNull { packages.packageInfo(it) }
        val system = uid in 0 until FIRST_APP_UID && names.size != 1
        val label = when {
            uid == NetworkStats.Bucket.UID_REMOVED -> "Removed apps"
            uid == NetworkStats.Bucket.UID_TETHERING -> "Hotspot and tethering"
            system -> "Android system"
            info != null -> packages.label(info) + if (names.size > 1) " and ${names.size - 1} more" else ""
            else -> "Unknown app ($uid)"
        }
        val source = if (info == null) AppSource.SYSTEM else appSource(packages.isSystem(info), packages.installerOf(info.packageName))
        return AppTraffic(uid, if (system) null else info?.packageName, label, source, traffic)
    }

    private inline fun <T> NetworkStats.use(block: (NetworkStats) -> T): T = try {
        block(this)
    } finally {
        close()
    }

    private companion object {
        const val FIRST_APP_UID = 10_000
        const val SYSTEM_UID = 1_000
        const val DAY_MS = 24 * 60 * 60 * 1000L
        /** How finely Android keeps traffic. */
        const val BLOCK_MS = 2 * 60 * 60 * 1000L

        @Suppress("DEPRECATION")
        val NETWORKS = listOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)
    }
}

internal data class SentSlice(val start: Long, val end: Long, val bytes: Long)

internal data class ScreenChange(val packageName: String, val time: Long, val shown: Boolean)

/** Bytes from the blocks during which the app was never on screen. A block it was on screen for even briefly does not count. */
internal fun sentOffScreen(sent: List<SentSlice>, onScreen: List<LongRange>): Long =
    sent.filter { slice -> onScreen.none { it.first < slice.end && it.last >= slice.start } }.sumOf { it.bytes }

/** Pairs up the changes. An app that was already on screen at [from], or still is at [to], gets that end. */
internal fun screenPeriods(changes: List<ScreenChange>, from: Long, to: Long): Map<String, List<LongRange>> =
    changes.groupBy { it.packageName }.mapValues { (_, own) ->
        val periods = mutableListOf<LongRange>()
        var since: Long? = if (own.first().shown) null else from
        own.forEach { change ->
            if (change.shown) {
                since = since ?: change.time
            } else {
                since?.let { periods.add(it..change.time) }
                since = null
            }
        }
        since?.let { periods.add(it..to) }
        periods
    }
