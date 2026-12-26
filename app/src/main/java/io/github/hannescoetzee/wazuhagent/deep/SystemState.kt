package io.github.hannescoetzee.wazuhagent.deep

import java.time.LocalDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private const val SOCKETS = "==wazuh-sockets=="
private const val PROCESSES = "==wazuh-processes=="

/** The part of [READ_COMMAND] that an app may run itself once it holds the DUMP permission. */
internal val APP_OPS_COMMAND = listOf("dumpsys", "appops")

/** Reads only. App-ops say which app used what and when, the rest is open sockets and running processes. */
internal const val READ_COMMAND =
    "dumpsys appops; echo $SOCKETS; cat /proc/net/tcp /proc/net/tcp6; echo $PROCESSES; ps -A -o UID,CMDLINE"

/** What the deep monitor watches. [id] is sent to the manager. */
enum class Sensor(val id: String, val label: String, internal val ops: Set<String>) {
    MICROPHONE("microphone", "the microphone", setOf("RECORD_AUDIO")),
    CAMERA("camera", "the camera", setOf("CAMERA")),
    LOCATION("location", "the location", setOf("FINE_LOCATION", "COARSE_LOCATION")),
    CLIPBOARD("clipboard", "the clipboard", setOf("READ_CLIPBOARD")),
    SCREEN("screen", "the screen contents", setOf("PROJECT_MEDIA"));

    internal companion object {
        val byOp = entries.flatMap { sensor -> sensor.ops.map { it to sensor } }.toMap()
    }
}

/** The latest time an app used, or was refused, one [sensor]. [state] is Android's name for how visible the app was. */
internal data class SensorUse(val packageName: String, val sensor: Sensor, val refused: Boolean, val state: String, val time: Long)

/** A TCP socket of the app with this [uid]. [remote] is null for one that waits for connections. */
internal data class Socket(val uid: Int, val localIp: String, val localPort: Int, val remote: String?)

internal data class RunningProcess(val uid: Int, val command: String)

internal data class SystemState(
    val uses: List<SensorUse>,
    /** Special access that Android hides from other apps, by package, with full permission names. */
    val special: Map<String, Set<String>>,
    /** Null when this method cannot read them, which is not the same as none. */
    val sockets: List<Socket>?,
    val processes: List<RunningProcess>?,
)

/** Null when the output is not that of [READ_COMMAND], for example a root manager's refusal. */
internal fun parseSystemState(output: String, user: Int, zone: ZoneId = ZoneId.systemDefault()): SystemState? {
    val sockets = output.indexOf(SOCKETS)
    val processes = output.indexOf(PROCESSES)
    if (sockets < 0 || processes < sockets || !output.contains("AppOps Service state")) return null
    val (uses, special) = parseAppOps(output.substring(0, sockets), user, zone)
    return SystemState(
        uses, special,
        parseSockets(output.substring(sockets, processes)),
        parseProcesses(output.substring(processes)),
    )
}

/** For the output of [APP_OPS_COMMAND] alone. Null when it is something else, such as a refusal. */
internal fun parseAppOpsOnly(output: String, user: Int, zone: ZoneId = ZoneId.systemDefault()): SystemState? {
    if (!output.contains("AppOps Service state")) return null
    val (uses, special) = parseAppOps(output, user, zone)
    return SystemState(uses, special, sockets = null, processes = null)
}

/** App-ops behind access that Android calls special. Only an explicit "allow" counts: the default is no. */
private val SPECIAL_OPS = mapOf(
    "SYSTEM_ALERT_WINDOW" to "android.permission.SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES" to "android.permission.REQUEST_INSTALL_PACKAGES",
    "MANAGE_EXTERNAL_STORAGE" to "android.permission.MANAGE_EXTERNAL_STORAGE",
    "WRITE_SETTINGS" to "android.permission.WRITE_SETTINGS",
    "GET_USAGE_STATS" to "android.permission.PACKAGE_USAGE_STATS",
)

private val UID_LINE = Regex("^  Uid (?:u(\\d+)a?\\w+|\\d+):$")
private val UID_MODE = Regex("^      ([A-Z_]+): mode=(\\w+)")
private val PACKAGE_LINE = Regex("^    Package (\\S+):$")
private val OP_LINE = Regex("^      ([A-Z_0-9]+) \\((\\w+)")
private val USE_LINE = Regex("^\\s+(Access|Reject): \\[(\\w+)-\\w+] ?(\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\.\\d{3})")
private val TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS")

/** From `dumpsys appops`, for the apps of [user]. Several entries for one app and sensor become the latest. */
internal fun parseAppOps(output: String, user: Int, zone: ZoneId): Pair<List<SensorUse>, Map<String, Set<String>>> {
    val uses = HashMap<Triple<String, Sensor, Boolean>, SensorUse>()
    val special = HashMap<String, MutableSet<String>>()
    var ownUser = false
    val uidModes = HashMap<String, String>()
    var packageName: String? = null
    var op: String? = null
    for (line in output.lineSequence()) {
        val uid = UID_LINE.find(line)
        if (uid != null) {
            // System ids such as 1000 are printed without a user and belong to the first one.
            ownUser = (uid.groupValues[1].toIntOrNull() ?: 0) == user
            uidModes.clear()
            packageName = null
            op = null
            continue
        }
        if (!ownUser) continue
        val name = PACKAGE_LINE.find(line)?.groupValues?.get(1)
        if (name != null) {
            packageName = name
            op = null
            SPECIAL_OPS.forEach { (o, permission) -> if (uidModes[o] == "allow") special.getOrPut(name) { HashSet() } += permission }
            continue
        }
        val current = packageName
        if (current == null) {
            UID_MODE.find(line)?.let { uidModes[it.groupValues[1]] = it.groupValues[2] }
            continue
        }
        val opLine = OP_LINE.find(line)
        if (opLine != null) {
            op = opLine.groupValues[1]
            val permission = SPECIAL_OPS[op]
            if (permission != null && opLine.groupValues[2] == "allow") special.getOrPut(current) { HashSet() } += permission
            continue
        }
        val sensor = Sensor.byOp[op] ?: continue
        val use = USE_LINE.find(line) ?: continue
        val refused = use.groupValues[1] == "Reject"
        val time = runCatching { LocalDateTime.parse(use.groupValues[3], TIME).atZone(zone).toInstant().toEpochMilli() }.getOrNull() ?: continue
        val key = Triple(current, sensor, refused)
        if ((uses[key]?.time ?: 0) < time) uses[key] = SensorUse(current, sensor, refused, use.groupValues[2], time)
    }
    return uses.values.toList() to special
}

/** From `/proc/net/tcp` and `tcp6`: sockets that wait for connections (state 0A) or are connected (01). */
internal fun parseSockets(output: String): List<Socket> = output.lineSequence().mapNotNull { line ->
    val columns = line.trim().split(Regex("\\s+"))
    if (columns.size < 8 || !columns[0].endsWith(":")) return@mapNotNull null
    val (localIp, localPort) = address(columns[1]) ?: return@mapNotNull null
    val (remoteIp, remotePort) = address(columns[2]) ?: return@mapNotNull null
    val uid = columns[7].toIntOrNull() ?: return@mapNotNull null
    when (columns[3]) {
        "0A" -> Socket(uid, localIp, localPort, null)
        "01" -> Socket(uid, localIp, localPort, if (':' in remoteIp) "[$remoteIp]:$remotePort" else "$remoteIp:$remotePort")
        else -> null
    }
}.toList()

/** The kernel prints addresses as hex words in the byte order of the CPU, which is little-endian on Android. */
private fun address(value: String): Pair<String, Int>? {
    val (hex, port) = value.split(':').takeIf { it.size == 2 } ?: return null
    if (hex.length != 8 && hex.length != 32) return null
    val bytes = runCatching {
        hex.chunked(8).flatMap { word -> word.chunked(2).reversed().map { it.toInt(16).toByte() } }.toByteArray()
    }.getOrNull() ?: return null
    // An IPv4 address inside IPv6 comes back as plain IPv4.
    val ip = java.net.InetAddress.getByAddress(bytes).hostAddress ?: return null
    return ip to (port.toIntOrNull(16) ?: return null)
}

private fun parseProcesses(output: String): List<RunningProcess> = output.lineSequence().mapNotNull { line ->
    val parts = line.trim().split(Regex("\\s+"))
    val uid = parts[0].toIntOrNull() ?: return@mapNotNull null
    // Only the program. Its arguments can hold passwords.
    parts.getOrNull(1)?.let { RunningProcess(uid, it) }
}.toList()
