package io.github.hannescoetzee.wazuhagent.deep

import android.content.Context
import androidx.core.content.edit
import io.github.hannescoetzee.wazuhagent.collectors.AgentLog
import io.github.hannescoetzee.wazuhagent.collectors.RootShell
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

/** How the agent reads what Android hides from other apps. */
enum class DeepMethod(val label: String) { OFF("Off"), ROOT("Root"), SHIZUKU("Shizuku") }

/** [problem] is null after a check that worked. */
data class DeepStatus(val lastCheck: Long? = null, val problem: String? = null)

/** The user's choice, the last result, and what the app's screens show of it. */
object DeepMonitor {
    const val PREFS = "deep_monitoring"
    private const val KEY_METHOD = "method"
    private const val KEY_SPECIAL = "special"

    private val _status = MutableStateFlow(DeepStatus())
    val status: StateFlow<DeepStatus> = _status.asStateFlow()

    private val _connections = MutableStateFlow<Map<Int, List<String>>>(emptyMap())
    /** Remote addresses by user id, as they were at the last check. Never sent. */
    val connections: StateFlow<Map<Int, List<String>>> = _connections.asStateFlow()

    fun method(context: Context): DeepMethod =
        DeepMethod.entries.find { it.name == prefs(context).getString(KEY_METHOD, null) } ?: DeepMethod.OFF

    fun setMethod(context: Context, method: DeepMethod) {
        prefs(context).edit {
            clear()
            putString(KEY_METHOD, method.name)
        }
        if (method == DeepMethod.ROOT) RootShell(context).clearBackoff()
        _status.value = DeepStatus()
        _connections.value = emptyMap()
    }

    /** Special access per package from the last check, with full permission names. Null before the first one. */
    fun special(context: Context): Map<String, Set<String>>? = prefs(context).getString(KEY_SPECIAL, null)?.let { raw ->
        runCatching {
            val json = JSONObject(raw)
            json.keys().asSequence().associateWith { name ->
                val list = json.getJSONArray(name)
                (0 until list.length()).mapTo(HashSet()) { list.getString(it) }
            }
        }.getOrNull()
    }

    internal fun saveSpecial(context: Context, special: Map<String, Set<String>>) {
        val json = JSONObject()
        special.forEach { (name, held) -> json.put(name, JSONArray(held.sorted())) }
        prefs(context).edit { putString(KEY_SPECIAL, json.toString()) }
    }

    /** Null when monitoring is off or the read failed. [status] then says why. */
    internal suspend fun read(context: Context): SystemState? {
        val user = android.os.Process.myUid() / PER_USER
        val state = when (method(context)) {
            DeepMethod.OFF -> return null
            DeepMethod.ROOT -> RootShell(context).run(READ_COMMAND) { parseSystemState(it, user) }
                .also { if (it == null) fail("Root was refused or is not available. The agent tries again later.") }
            DeepMethod.SHIZUKU -> {
                val problem = ShizukuReader.problem(context)
                if (problem != null) {
                    fail(problem)
                    null
                } else {
                    ShizukuReader.read(context)?.let { parseSystemState(it, user) }
                        .also { if (it == null) fail("Shizuku did not answer. The agent tries again later.") }
                }
            }
        } ?: return null
        _connections.value = state.sockets.filter { it.remote != null && !isLoopback(it.localIp) }
            .groupBy({ it.uid }, { it.remote!! }).mapValues { it.value.distinct().sorted() }
        _status.value = DeepStatus(System.currentTimeMillis(), null)
        return state
    }

    private fun fail(problem: String) {
        // Once, not every 15 minutes: a warning raises an alert on the manager.
        if (_status.value.problem != problem) AgentLog.warn("Deep monitoring: $problem")
        _status.value = _status.value.copy(problem = problem)
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private const val PER_USER = 100_000
}

internal fun isLoopback(ip: String) = ip.startsWith("127.") || ip == "::1" || ip == "0:0:0:0:0:0:0:1"
