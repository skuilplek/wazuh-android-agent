package io.github.hannescoetzee.wazuhagent.deep

import android.os.ParcelFileDescriptor
import androidx.annotation.Keep
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/** Started by Shizuku, outside the app's own process. The command is fixed, so a caller can only ask for the same read. */
@Keep
class DeepReader : IDeepReader.Stub() {
    override fun read(output: ParcelFileDescriptor) {
        ParcelFileDescriptor.AutoCloseOutputStream(output).use { out ->
            val process = ProcessBuilder("sh", "-c", READ_COMMAND).redirectErrorStream(true).start()
            try {
                process.outputStream.close()
                process.inputStream.use { it.copyTo(out) }
                process.waitFor(5, TimeUnit.SECONDS)
            } finally {
                process.destroy()
            }
        }
    }

    override fun destroy() = exitProcess(0)
}
