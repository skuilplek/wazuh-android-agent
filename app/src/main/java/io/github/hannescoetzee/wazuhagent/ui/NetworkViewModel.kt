package io.github.hannescoetzee.wazuhagent.ui

import android.app.Application
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.hannescoetzee.wazuhagent.admin.DeviceOwner
import io.github.hannescoetzee.wazuhagent.app
import io.github.hannescoetzee.wazuhagent.collectors.Capabilities
import io.github.hannescoetzee.wazuhagent.dns.DnsRecording
import io.github.hannescoetzee.wazuhagent.queue.HostCount
import io.github.hannescoetzee.wazuhagent.traffic.AppTraffic
import io.github.hannescoetzee.wazuhagent.traffic.Traffic
import io.github.hannescoetzee.wazuhagent.traffic.TrafficReader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class TrafficRange(val label: String, val days: Int) { DAY("24 hours", 1), WEEK("7 days", 7), MONTH("30 days", 30) }

/** The last 24 hours and 7 days of one app. */
data class AppUse(val day: Traffic, val dayOffScreen: Long, val week: Traffic)

data class NetworkState(
    val usageAccess: Boolean = true,
    val range: TrafficRange = TrafficRange.DAY,
    val traffic: Loadable<List<AppTraffic>> = Loadable.Loading,
    /** By user id. Only for the last 24 hours, because Android keeps screen times for a few days only. */
    val offScreen: Map<Int, Long> = emptyMap(),
    val deviceOwner: Boolean = false,
    val recording: Boolean = false,
    val sending: Boolean = false,
)

class NetworkViewModel(application: Application) : AndroidViewModel(application) {
    private val reader = TrafficReader(application)
    private val lookups = application.app.lookups
    private var reading: Job? = null

    private val _state = MutableStateFlow(NetworkState())
    val state: StateFlow<NetworkState> = _state.asStateFlow()
    val hosts: Flow<Int> = lookups.observeHosts()

    fun setRange(range: TrafficRange) {
        _state.value = _state.value.copy(range = range, traffic = Loadable.Loading)
        refresh()
    }

    fun refresh() {
        val context = getApplication<Application>()
        _state.value = _state.value.copy(
            usageAccess = Capabilities.usageAccessGranted(context),
            deviceOwner = DeviceOwner.isDeviceOwner(context),
            recording = DnsRecording.isEnabled(context),
            sending = DnsRecording.isSending(context),
        )
        reading?.cancel()
        if (!_state.value.usageAccess) return
        val days = _state.value.range.days
        reading = viewModelScope.launch {
            val now = System.currentTimeMillis()
            val list = read { reader.read(now - days * DAY_MS, now) }
            val offScreen = if (days == 1) read { reader.backgroundSent(now) }.orEmpty() else emptyMap()
            _state.value = _state.value.copy(traffic = if (list == null) Loadable.Missing else Loadable.Ready(list), offScreen = offScreen)
        }
    }

    fun setRecording(on: Boolean) {
        val context = getApplication<Application>()
        if (on) DnsRecording.turnOn(context) else DnsRecording.turnOff(context)
        _state.value = _state.value.copy(recording = DnsRecording.isEnabled(context))
    }

    fun setSending(on: Boolean) {
        DnsRecording.setSending(getApplication(), on)
        _state.value = _state.value.copy(sending = on)
    }

    fun clearLookups() {
        viewModelScope.launch { lookups.clear() }
    }

    /** Null without Usage Access. */
    suspend fun use(packageName: String): AppUse? {
        if (!Capabilities.usageAccessGranted(getApplication())) return null
        val now = System.currentTimeMillis()
        return read {
            val uid = reader.uidOf(packageName) ?: return@read null
            AppUse(
                day = reader.byUid(now - DAY_MS, now)[uid] ?: Traffic(),
                dayOffScreen = reader.backgroundSent(now)[uid] ?: 0,
                week = reader.byUid(now - TrafficRange.WEEK.days * DAY_MS, now)[uid] ?: Traffic(),
            )
        }
    }

    fun uidOf(packageName: String): Int? = reader.uidOf(packageName)

    fun hosts(packageName: String): Flow<List<HostCount>> = lookups.observe(packageName, MAX_HOSTS)

    private suspend fun <T> read(block: () -> T?): T? = withContext(Dispatchers.IO) {
        runCatching(block).onFailure {
            if (it is CancellationException) throw it
            Log.w("NetworkViewModel", "Could not read traffic", it)
        }.getOrNull()
    }

    private companion object {
        const val DAY_MS = 24 * 60 * 60 * 1000L
        const val MAX_HOSTS = 500
    }
}
