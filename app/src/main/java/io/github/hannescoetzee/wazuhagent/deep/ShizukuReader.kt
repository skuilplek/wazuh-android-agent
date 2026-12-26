package io.github.hannescoetzee.wazuhagent.deep

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.util.Log
import io.github.hannescoetzee.wazuhagent.BuildConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku

/**
 * Reads through the Shizuku app, which the user starts over ADB or with root. Shizuku runs
 * [DeepReader] with its own rights for one read, and it is ended right after.
 */
object ShizukuReader {
    private const val PACKAGE = "moe.shizuku.privileged.api"
    private const val REQUEST_CODE = 41
    private const val MIN_VERSION = 11
    private const val TIMEOUT_MS = 30_000L

    /** What is missing before Shizuku can be used, or null. */
    fun problem(context: Context): String? = when {
        !running() -> if (installed(context)) "Shizuku is not running. Open the Shizuku app and start it." else "The Shizuku app is not installed."
        Shizuku.isPreV11() || Shizuku.getVersion() < MIN_VERSION -> "This version of Shizuku is too old."
        !allowed() -> "Shizuku has not allowed this app."
        else -> null
    }

    /** Shows Shizuku's own question. The answer arrives through [onAnswer]. */
    fun requestAccess(onAnswer: () -> Unit) {
        if (!running() || Shizuku.isPreV11() || allowed()) return onAnswer()
        val listener = object : Shizuku.OnRequestPermissionResultListener {
            override fun onRequestPermissionResult(requestCode: Int, grantResult: Int) {
                if (requestCode != REQUEST_CODE) return
                Shizuku.removeRequestPermissionResultListener(this)
                onAnswer()
            }
        }
        Shizuku.addRequestPermissionResultListener(listener)
        runCatching { Shizuku.requestPermission(REQUEST_CODE) }.onFailure {
            Shizuku.removeRequestPermissionResultListener(listener)
            onAnswer()
        }
    }

    suspend fun read(context: Context): String? {
        val args = Shizuku.UserServiceArgs(ComponentName(context.packageName, DeepReader::class.java.name))
            .processNameSuffix("deep_reader").daemon(false).version(BuildConfig.VERSION_CODE)
        val binder = CompletableDeferred<IBinder>()
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service != null) binder.complete(service)
            }

            override fun onServiceDisconnected(name: ComponentName?) = Unit
        }
        return try {
            withTimeoutOrNull(TIMEOUT_MS) {
                withContext(Dispatchers.IO) {
                    Shizuku.bindUserService(args, connection)
                    readFrom(IDeepReader.Stub.asInterface(binder.await()))
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.w("ShizukuReader", "Read failed", e)
            null
        } finally {
            runCatching { Shizuku.unbindUserService(args, connection, true) }
        }
    }

    /** A pipe, because the output is larger than one binder call can carry. */
    private suspend fun readFrom(reader: IDeepReader): String = coroutineScope {
        val (source, sink) = ParcelFileDescriptor.createPipe()
        launch { sink.use { reader.read(it) } }
        runInterruptible { ParcelFileDescriptor.AutoCloseInputStream(source).bufferedReader().use { it.readText() } }
    }

    private fun running() = runCatching { Shizuku.pingBinder() }.getOrDefault(false)

    private fun allowed() = runCatching { Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED }.getOrDefault(false)

    private fun installed(context: Context) = runCatching { context.packageManager.getPackageInfo(PACKAGE, 0) }.isSuccess
}
