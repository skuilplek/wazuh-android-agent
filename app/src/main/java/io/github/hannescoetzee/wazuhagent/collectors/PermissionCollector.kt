package io.github.hannescoetzee.wazuhagent.collectors

import android.content.Context
import androidx.core.content.edit
import io.github.hannescoetzee.wazuhagent.queue.EventQueue
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject

/**
 * Sends `permission_change` when an installed app gains or loses a dangerous permission, and
 * `app_risk` when it reaches a combination from [AppRisk]. Android does not tell other apps about
 * a grant, so this compares with the last run: about every 15 minutes, and right after an
 * accessibility or notification access change.
 */
class PermissionCollector(private val context: Context) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val installed = InstalledApps(context)

    suspend fun collectAndReport(queue: EventQueue) = lock.withLock {
        val apps = installed.list().filter { it.packageName != context.packageName }
        val previous = prefs.getString(KEY_STATE, null)?.let { runCatching { parseHeld(it) }.getOrNull() }
        val current = apps.associate { app -> app.packageName to Held(app.permissions, app.risks.mapTo(HashSet()) { it.id }) }
        val byName = apps.associateBy { it.packageName }

        heldChanges(previous, current).forEach { change ->
            val app = byName.getValue(change.packageName)
            if (change.gained.isNotEmpty() || change.lost.isNotEmpty()) {
                queue.enqueue(
                    Events.build("permission_change") {
                        putApp(app)
                        put("change", if (change.gained.isNotEmpty()) "gained" else "lost")
                        put("gained", Events.array(change.gained))
                        put("lost", Events.array(change.lost))
                    },
                )
            }
            app.risks.filter { it.id in change.newRisks }.forEach { risk ->
                queue.enqueue(
                    Events.build("app_risk") {
                        putApp(app)
                        put("risk", risk.id)
                        put("severity", if (risk.severe) "high" else "medium")
                        put("detail", risk.title)
                        put("access", Events.array(app.access.map { it.name.lowercase() }.sorted()))
                        put("dangerous_permissions", Events.array(app.permissions.sorted()))
                    },
                )
            }
        }
        prefs.edit { putString(KEY_STATE, heldJson(current)) }
    }

    private fun JSONObject.putApp(app: InstalledApp) {
        put("package", app.packageName)
        put("label", app.label)
        put("sideloaded", app.source == AppSource.SIDELOADED)
        put("system_app", app.source == AppSource.SYSTEM)
    }

    companion object {
        const val PREFS = "permission_state"
        private const val KEY_STATE = "held"

        /** The service, the settings observer and the periodic worker may all trigger a run. */
        private val lock = Mutex()
    }
}

/** What one app held at the last run. */
internal data class Held(val permissions: Set<String>, val risks: Set<String>)

internal data class HeldChange(val packageName: String, val gained: List<String>, val lost: List<String>, val newRisks: Set<String>)

/**
 * Differences between two runs. An app that is new since the last run gives no permission change,
 * because its install event lists what it holds. Its risks do count, and so do all risks on the
 * first run, when [previous] is null: those are problems that are present, not changes.
 */
internal fun heldChanges(previous: Map<String, Held>?, current: Map<String, Held>): List<HeldChange> =
    current.entries.sortedBy { it.key }.mapNotNull { (name, now) ->
        val before = previous?.get(name)
        val change = HeldChange(
            packageName = name,
            gained = if (before == null) emptyList() else (now.permissions - before.permissions).sorted(),
            lost = if (before == null) emptyList() else (before.permissions - now.permissions).sorted(),
            newRisks = now.risks - before?.risks.orEmpty(),
        )
        change.takeIf { it.gained.isNotEmpty() || it.lost.isNotEmpty() || it.newRisks.isNotEmpty() }
    }

internal fun heldJson(state: Map<String, Held>): String = JSONObject().apply {
    state.forEach { (name, held) ->
        put(name, JSONObject().put("p", JSONArray(held.permissions.sorted())).put("r", JSONArray(held.risks.sorted())))
    }
}.toString()

internal fun parseHeld(raw: String): Map<String, Held> {
    val json = JSONObject(raw)
    fun strings(array: JSONArray) = (0 until array.length()).mapTo(HashSet()) { array.getString(it) }
    return json.keys().asSequence().associateWith { name ->
        val app = json.getJSONObject(name)
        Held(strings(app.getJSONArray("p")), strings(app.getJSONArray("r")))
    }
}
