package io.github.hannescoetzee.wazuhagent.collectors

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Runs one of the agent's own fixed commands through `su`. Only when a root indicator and an `su`
 * binary are present, and not during the backoff after a failure, which all commands share. See
 * [rootBackoffMs] for how long each failure waits.
 */
class RootShell(context: Context) {
    private val context = context.applicationContext
    private val prefs = context.getSharedPreferences("process_state", Context.MODE_PRIVATE)

    /** [parse] returns null for output that is not what the command should give, which counts as a failure. */
    suspend fun <T : Any> run(command: String, parse: (String) -> T?): T? = lock.withLock {
        if (RootCheck.indicators(context).isEmpty() || backoffActive()) return@withLock null
        val su = RootCheck.suBinary() ?: return@withLock null
        val result = runProcess(listOf(su, "-c", command), SU_TIMEOUT_MS)
        val parsed = result.output?.let(parse)
        if (parsed != null) {
            clearBackoff()
        } else if (currentCoroutineContext().isActive) {
            prefs.edit {
                putLong(KEY_FAILED_AT, System.currentTimeMillis())
                putLong(KEY_BACKOFF_MS, rootBackoffMs(result.exitCode, result.elapsedMs))
            }
        }
        parsed
    }

    /** For when the user asks for root now. */
    fun clearBackoff() = prefs.edit {
        remove(KEY_FAILED_AT)
        remove(KEY_BACKOFF_MS)
    }

    private fun backoffActive(): Boolean {
        val failedAt = prefs.getLong(KEY_FAILED_AT, 0L)
        if (failedAt == 0L) return false
        return System.currentTimeMillis() - failedAt < prefs.getLong(KEY_BACKOFF_MS, ROOT_DENIAL_BACKOFF_MS)
    }

    private companion object {
        const val KEY_FAILED_AT = "root_failed_at"
        const val KEY_BACKOFF_MS = "root_backoff_ms"
        /** Magisk's grant dialog counts down from 10 seconds. Leave room to answer it. */
        const val SU_TIMEOUT_MS = 20_000L

        /** Two prompts at once would confuse the person and the backoff. */
        val lock = Mutex()
    }
}

internal const val ROOT_DENIAL_BACKOFF_MS = 24 * 60 * 60 * 1000L

internal const val ROOT_RETRY_BACKOFF_MS = 60 * 60 * 1000L

/** Faster than a person can answer a prompt, so the root manager answered from a saved rule. */
internal const val QUICK_DENIAL_MS = 2_000L

/**
 * A quick non-zero exit is a saved denial: retrying shows no prompt, so a day is enough.
 * A slow one means a prompt was shown and then denied or left to expire, which cannot be
 * told apart, so it is tried again after an hour. If the user saved a denial, the next try
 * exits quickly and falls into the day-long wait. A timeout is also retried after an hour.
 */
internal fun rootBackoffMs(exitCode: Int?, elapsedMs: Long): Long =
    if (exitCode != null && exitCode != 0 && elapsedMs < QUICK_DENIAL_MS) ROOT_DENIAL_BACKOFF_MS else ROOT_RETRY_BACKOFF_MS

/** [exitCode] is null when the command did not start, timed out, or its output was cut off. */
internal data class CommandResult(val exitCode: Int?, val elapsedMs: Long, val output: String?)

/** Reads combined stdout and stderr. [CommandResult.output] is only set on exit code 0. */
internal fun runProcess(argv: List<String>, timeoutMs: Long): CommandResult {
    val startedAt = System.nanoTime()
    fun elapsed() = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)
    val process = try {
        ProcessBuilder(argv).redirectErrorStream(true).start()
    } catch (_: IOException) {
        return CommandResult(exitCode = null, elapsedMs = elapsed(), output = null)
    }
    val output = StringBuilder()
    val reader = Thread {
        try {
            process.inputStream.bufferedReader().use { source ->
                val buf = CharArray(4096)
                while (output.length < MAX_COMMAND_OUTPUT) {
                    val n = source.read(buf)
                    if (n < 0) break
                    output.append(buf, 0, minOf(n, MAX_COMMAND_OUTPUT - output.length))
                }
            }
        } catch (_: IOException) {
        }
    }
    reader.isDaemon = true
    reader.name = "command-output"
    return try {
        reader.start()
        val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
        val waited = elapsed()
        if (!finished) process.destroyForcibly()
        joinReader(reader)
        when {
            !finished || reader.isAlive -> CommandResult(exitCode = null, elapsedMs = waited, output = null)
            else -> {
                val code = process.exitValue()
                CommandResult(code, waited, if (code == 0) output.toString().ifBlank { null } else null)
            }
        }
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        CommandResult(exitCode = null, elapsedMs = elapsed(), output = null)
    } finally {
        if (process.isAlive) process.destroyForcibly()
        joinReader(reader)
    }
}

private fun joinReader(reader: Thread) {
    try {
        reader.join(1_000)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
}

private const val MAX_COMMAND_OUTPUT = 4_000_000
