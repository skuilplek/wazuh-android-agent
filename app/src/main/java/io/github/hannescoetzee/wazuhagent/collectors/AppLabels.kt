package io.github.hannescoetzee.wazuhagent.collectors

import android.content.pm.PackageManager
import java.util.concurrent.ConcurrentHashMap

/** App names by package. Null while the app is not installed. */
class AppLabels(private val pm: PackageManager) {
    private val known = ConcurrentHashMap<String, String>()

    fun of(packageName: String): String? = known[packageName]
        ?: runCatching { pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString() }.getOrNull()
            ?.also { known[packageName] = it }
}
