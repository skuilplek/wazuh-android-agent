package io.github.hannescoetzee.wazuhagent.export

import android.content.Context
import io.github.hannescoetzee.wazuhagent.app
import io.github.hannescoetzee.wazuhagent.collectors.Capabilities
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApps
import io.github.hannescoetzee.wazuhagent.traffic.TrafficReader
import java.io.OutputStream
import java.io.Writer
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Writes what the app's screens show as a ZIP of CSV files. Holds no key or password. */
class LogExport(private val context: Context) {
    suspend fun write(output: OutputStream) {
        val app = context.app
        ZipOutputStream(output).use { zip ->
            val writer = zip.bufferedWriter()
            suspend fun file(name: String, header: List<String>, rows: suspend (suspend (List<Any?>) -> Unit) -> Unit) {
                zip.putNextEntry(ZipEntry(name))
                writer.row(header)
                rows { writer.row(it) }
                writer.flush()
                zip.closeEntry()
            }

            file("events.csv", listOf("time", "type", "package", "title", "detail", "delivery", "json")) { row ->
                var before = Long.MAX_VALUE
                while (true) {
                    val page = app.history.page(before, PAGE)
                    page.forEach { row(listOf(time(it.createdAt), it.type, it.packageName, it.title, it.detail, it.delivery.name.lowercase(), it.message)) }
                    before = page.lastOrNull()?.id ?: break
                }
            }
            file("apps.csv", listOf("package", "name", "source", "enabled", "risks", "special_access", "permissions")) { row ->
                InstalledApps(context).list().forEach { a ->
                    row(
                        listOf(
                            a.packageName, a.label, a.source.name.lowercase(), a.enabled, a.risks.joinToString(" ") { it.id },
                            a.access.joinToString(" ") { it.name.lowercase() }, a.permissions.sorted().joinToString(" "),
                        ),
                    )
                }
            }
            file("domains.csv", listOf("day", "package", "domain", "lookups", "last_seen")) { row ->
                app.lookups.all().forEach { row(listOf(LocalDate.ofEpochDay(it.day), it.packageName, it.host, it.count, time(it.lastSeen))) }
            }
            if (Capabilities.usageAccessGranted(context)) {
                file("traffic.csv", listOf("package", "name", "sent_bytes_30_days", "received_bytes_30_days")) { row ->
                    val now = System.currentTimeMillis()
                    TrafficReader(context).read(now - TRAFFIC_MS, now).forEach { row(listOf(it.packageName, it.label, it.traffic.sent, it.traffic.received)) }
                }
            }
        }
    }

    private fun time(millis: Long): String =
        Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME)

    companion object {
        private const val PAGE = 500
        private const val TRAFFIC_MS = 30 * 24 * 60 * 60 * 1000L

        fun fileName(day: LocalDate = LocalDate.now()) = "wazuh-agent-$day.zip"
    }
}

private fun Writer.row(cells: List<Any?>) {
    write(cells.joinToString(",", postfix = "\r\n") { csvCell(it?.toString().orEmpty()) })
}

/** App names and domains come from other apps. A cell that a spreadsheet would run as a formula gets a quote in front. */
internal fun csvCell(value: String): String {
    val safe = if (value.firstOrNull() in setOf('=', '+', '-', '@', '\t', '\r')) "'$value" else value
    return if (safe.any { it in "\",\r\n" }) "\"${safe.replace("\"", "\"\"")}\"" else safe
}
