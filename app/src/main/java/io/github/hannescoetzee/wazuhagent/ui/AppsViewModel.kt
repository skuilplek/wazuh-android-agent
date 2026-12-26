package io.github.hannescoetzee.wazuhagent.ui

import android.app.Application
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.hannescoetzee.wazuhagent.app
import io.github.hannescoetzee.wazuhagent.collectors.AppDetails
import io.github.hannescoetzee.wazuhagent.collectors.AppProfile
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApp
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApps
import io.github.hannescoetzee.wazuhagent.queue.HistoryEvent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** A read that can still be running, or find nothing. */
sealed interface Loadable<out T> {
    data object Loading : Loadable<Nothing>
    data object Missing : Loadable<Nothing>
    data class Ready<T>(val value: T) : Loadable<T>
}

class AppsViewModel(application: Application) : AndroidViewModel(application) {
    private val installed = InstalledApps(application)
    private val history = application.app.history

    private val _apps = MutableStateFlow<Loadable<List<InstalledApp>>>(Loadable.Loading)
    val apps: StateFlow<Loadable<List<InstalledApp>>> = _apps.asStateFlow()

    /** Keeps the current list on screen while it reads. */
    fun refresh() {
        viewModelScope.launch {
            val list = read { installed.list() }
            if (list != null) _apps.value = Loadable.Ready(list) else if (_apps.value is Loadable.Loading) _apps.value = Loadable.Missing
        }
    }

    suspend fun details(packageName: String): Loadable<AppDetails> = read { installed.details(packageName) }.loadable()

    suspend fun profile(packageName: String): Loadable<AppProfile> = read { installed.profile(packageName) }.loadable()

    fun events(packageName: String): Flow<List<HistoryEvent>> = history.observe(null, packageName, "", APP_EVENTS)

    private suspend fun <T> read(block: () -> T?): T? = withContext(Dispatchers.IO) {
        runCatching(block).onFailure { Log.w("AppsViewModel", "Could not read installed apps", it) }.getOrNull()
    }

    private fun <T : Any> T?.loadable(): Loadable<T> = if (this == null) Loadable.Missing else Loadable.Ready(this)

    private companion object {
        const val APP_EVENTS = 5
    }
}
