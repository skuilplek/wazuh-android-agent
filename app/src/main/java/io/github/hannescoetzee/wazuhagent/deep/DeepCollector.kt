package io.github.hannescoetzee.wazuhagent.deep

import android.content.Context
import android.provider.Settings
import androidx.core.content.edit
import io.github.hannescoetzee.wazuhagent.collectors.AppSource
import io.github.hannescoetzee.wazuhagent.collectors.Events
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApp
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApps
import io.github.hannescoetzee.wazuhagent.queue.EventQueue
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

/**
 * Sends what [DeepMonitor] finds, not what it reads: background use of a sensor, repeated refusals,
 * changed special access, ports that apps opened, and programs that should not be running.
 * Does nothing unless the user turned deep monitoring on.
 */
class DeepCollector(private val context: Context) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    suspend fun collectAndReport(queue: EventQueue) = lock.withLock {
        val state = DeepMonitor.read(context) ?: return@withLock
        val now = System.currentTimeMillis()
        val userApps = InstalledApps(context).list()
            .filter { it.source != AppSource.SYSTEM && it.packageName != context.packageName }
            .associateBy { it.packageName }

        reportUses(queue, state.uses.filter { it.packageName in userApps }, userApps, now)
        reportSpecial(queue, state.special.filterKeys { it in userApps }, userApps)
        state.sockets?.let { reportSockets(queue, it, userApps) }
        state.processes?.let { reportProcesses(queue, it) }
    }

    private suspend fun reportUses(queue: EventQueue, uses: List<SensorUse>, apps: Map<String, InstalledApp>, now: Long) {
        val keyboard = Settings.Secure.getString(context.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD)?.substringBefore('/')
        // The keyboard needs the clipboard to paste.
        val watched = uses.filterNot { it.sensor == Sensor.CLIPBOARD && it.packageName == keyboard }
        val (findings, next) = sensorFindings(watched, parseSeen(prefs.getString(KEY_SEEN, null)), now)
        findings.forEach { finding ->
            val app = apps.getValue(finding.use.packageName)
            queue.enqueue(
                Events.build("sensitive_access") {
                    putApp(app)
                    put("access", finding.use.sensor.id)
                    put("result", if (finding.use.refused) "refused" else "used")
                    put("app_state", stateName(finding.use.state))
                    put("last_time", Events.iso(finding.use.time))
                    if (finding.use.refused) put("times", finding.refusals)
                },
            )
        }
        prefs.edit { putString(KEY_SEEN, seenJson(next)) }
    }

    private suspend fun reportSpecial(queue: EventQueue, now: Map<String, Set<String>>, apps: Map<String, InstalledApp>) {
        val before = DeepMonitor.special(context)
        DeepMonitor.saveSpecial(context, now)
        // The first check is the starting point, not a change.
        if (before == null) return
        (before.keys + now.keys).sorted().forEach { name ->
            val app = apps[name] ?: return@forEach
            val gained = (now[name].orEmpty() - before[name].orEmpty()).sorted()
            val lost = (before[name].orEmpty() - now[name].orEmpty()).sorted()
            if (gained.isEmpty() && lost.isEmpty()) return@forEach
            queue.enqueue(
                Events.build("permission_change") {
                    putApp(app)
                    put("change", if (gained.isNotEmpty()) "gained" else "lost")
                    put("gained", Events.array(gained))
                    put("lost", Events.array(lost))
                },
            )
        }
    }

    private suspend fun reportSockets(queue: EventQueue, sockets: List<Socket>, apps: Map<String, InstalledApp>) {
        val open = sockets.filter { it.remote == null && !isLoopback(it.localIp) }.mapNotNull { socket ->
            val app = packageOf(socket.uid)?.let(apps::get) ?: return@mapNotNull null
            "${app.packageName}:${socket.localPort}" to (app to socket.localPort)
        }.toMap()
        newSince(KEY_PORTS, open.keys).forEach { key ->
            val (app, port) = open.getValue(key)
            queue.enqueue(
                Events.build("open_port") {
                    putApp(app)
                    put("port", port)
                },
            )
        }
    }

    private suspend fun reportProcesses(queue: EventQueue, processes: List<RunningProcess>) {
        val own = android.os.Process.myUid()
        val found = processes.filter { it.uid != own }.mapNotNull { process ->
            val reason = suspicion(process) ?: return@mapNotNull null
            "${process.uid}:${process.command}" to (process to reason)
        }.toMap()
        newSince(KEY_PROCESSES, found.keys).forEach { key ->
            val (process, reason) = found.getValue(key)
            queue.enqueue(
                Events.build("suspicious_process") {
                    put("package", packageOf(process.uid).orEmpty())
                    put("user_id", process.uid)
                    put("command", process.command.take(200))
                    put("reason", reason)
                },
            )
        }
    }

    /** What is there now and was not at the last check. Something that stopped and came back counts again. */
    private fun newSince(key: String, now: Set<String>): List<String> {
        val before = prefs.getStringSet(key, null).orEmpty()
        prefs.edit { putStringSet(key, now) }
        return (now - before).sorted()
    }

    private fun packageOf(uid: Int): String? = if (uid < FIRST_APP_UID) null else context.packageManager.getPackagesForUid(uid)?.minOrNull()

    private fun JSONObject.putApp(app: InstalledApp) {
        put("package", app.packageName)
        put("label", app.label)
        put("sideloaded", app.source == AppSource.SIDELOADED)
        put("system_app", false)
    }

    companion object {
        /** Kept apart from the user's choice in [DeepMonitor], so that a new enrollment does not turn it off. */
        const val PREFS = "deep_state"
        private const val KEY_SEEN = "seen"
        private const val KEY_PORTS = "ports"
        private const val KEY_PROCESSES = "processes"
        private val lock = Mutex()
    }
}

private const val FIRST_APP_UID = 10_000

/** ADB and Shizuku. It can do more than an app, but it is not the system. */
private const val SHELL_UID = 2_000
private const val DAY_MS = 24 * 60 * 60 * 1000L
internal const val REFUSALS_TO_REPORT = 3

/** What was seen of one app and sensor: the last time, when it was last reported, and refusals since [countingFrom]. */
internal data class Seen(val time: Long, val reported: Long = 0, val refusals: Int = 0, val countingFrom: Long = 0)

internal data class SensorFinding(val use: SensorUse, val refusals: Int)

/**
 * Uses while the app was not on screen, and an app that was refused [REFUSALS_TO_REPORT] times in a
 * day. Android keeps only the latest time, so a refusal counts at most once per check. Screen
 * capture is always reported. Each is sent at most once a day, and nothing older than a day.
 */
internal fun sensorFindings(uses: List<SensorUse>, seen: Map<String, Seen>, now: Long): Pair<List<SensorFinding>, Map<String, Seen>> {
    val next = seen.filterValues { now - it.time < DAY_MS || now - it.reported < DAY_MS }.toMutableMap()
    val findings = mutableListOf<SensorFinding>()
    uses.sortedBy { it.time }.forEach { use ->
        if (now - use.time >= DAY_MS) return@forEach
        val key = "${use.packageName}|${use.sensor.id}|${use.refused}"
        val before = next[key] ?: Seen(0)
        if (use.time <= before.time) return@forEach
        val sameDay = use.time - before.countingFrom < DAY_MS
        val refusals = if (!use.refused) 0 else if (sameDay) before.refusals + 1 else 1
        val matters = if (use.refused) refusals >= REFUSALS_TO_REPORT else use.sensor == Sensor.SCREEN || !onScreen(use.state)
        val report = matters && now - before.reported >= DAY_MS
        if (report) findings += SensorFinding(use, refusals)
        next[key] = Seen(use.time, if (report) now else before.reported, refusals, if (sameDay) before.countingFrom else use.time)
    }
    return findings to next
}

/** `top` is on screen and `pers` is a part of Android. An app that only runs a service is not on screen. */
private fun onScreen(state: String) = state == "top" || state == "pers"

private fun stateName(state: String) = when (state) {
    "top", "pers" -> "on_screen"
    "fgsvc", "fgsvcl", "fg" -> "service"
    else -> "background"
}

/** Why a process stands out, or null. Apps run inside Android's own runtime, so an app that runs a shell or a loose program is unusual. */
internal fun suspicion(process: RunningProcess): String? {
    val name = process.command.substringAfterLast('/')
    val fromData = process.command.startsWith("/data/") && !process.command.startsWith("/data/adb/")
    return when {
        fromData && process.uid < FIRST_APP_UID && process.uid != SHELL_UID -> "system_rights_from_data"
        fromData -> "program_from_data"
        process.uid >= FIRST_APP_UID && name in SHELL_TOOLS -> "shell_in_app"
        else -> null
    }
}

private val SHELL_TOOLS = setOf("sh", "bash", "su", "nc", "ncat", "netcat", "socat", "busybox", "toybox", "tcpdump", "screenrecord", "screencap")

internal fun seenJson(seen: Map<String, Seen>): String = JSONObject().apply {
    seen.forEach { (key, s) -> put(key, JSONObject().put("t", s.time).put("r", s.reported).put("n", s.refusals).put("f", s.countingFrom)) }
}.toString()

internal fun parseSeen(raw: String?): Map<String, Seen> = runCatching {
    val json = JSONObject(raw.orEmpty())
    json.keys().asSequence().associateWith { key ->
        val s = json.getJSONObject(key)
        Seen(s.getLong("t"), s.getLong("r"), s.getInt("n"), s.getLong("f"))
    }
}.getOrDefault(emptyMap())
