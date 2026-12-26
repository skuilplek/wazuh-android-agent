package io.github.hannescoetzee.wazuhagent.ui

import android.app.Application
import android.net.Uri
import android.provider.DocumentsContract
import java.io.IOException
import kotlinx.coroutines.CancellationException
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.hannescoetzee.wazuhagent.DeviceInfo
import io.github.hannescoetzee.wazuhagent.admin.AppRestriction
import io.github.hannescoetzee.wazuhagent.admin.AppRestrictions
import io.github.hannescoetzee.wazuhagent.admin.DeviceCommands
import io.github.hannescoetzee.wazuhagent.admin.OrgPolicy
import io.github.hannescoetzee.wazuhagent.app
import io.github.hannescoetzee.wazuhagent.collectors.CollectorManager
import io.github.hannescoetzee.wazuhagent.collectors.PostureCollector
import io.github.hannescoetzee.wazuhagent.collectors.PostureFinding
import io.github.hannescoetzee.wazuhagent.collectors.PostureWorker
import io.github.hannescoetzee.wazuhagent.export.LogExport
import io.github.hannescoetzee.wazuhagent.queue.HistoryEvent
import io.github.hannescoetzee.wazuhagent.queue.TypeCount
import io.github.hannescoetzee.wazuhagent.service.AgentForegroundService
import io.github.hannescoetzee.wazuhagent.service.AgentState
import io.github.hannescoetzee.wazuhagent.service.Enroller
import io.github.hannescoetzee.wazuhagent.storage.ManagerConfig
import io.github.hannescoetzee.wazuhagent.storage.enrollmentPassword
import io.github.hannescoetzee.wazuhagent.storage.validatedCertPin
import io.github.hannescoetzee.wazuhagent.storage.validatedManagerConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant
import java.time.ZoneId

data class SetupForm(
    val host: String = "",
    val enrollPort: String = "1515",
    val port: String = "1514",
    val password: String = "",
    val agentName: String = DeviceInfo.defaultAgentName(),
    val groups: String = "",
    val keepaliveSeconds: String = "60",
    val certPin: String = "",
)

data class EnrollmentInfo(
    val agentId: String,
    val agentName: String,
    val agentVersion: String?,
    val certSha256: String?,
)

private data class Loaded(
    val config: ManagerConfig?,
    val enrollment: EnrollmentInfo?,
    val agentEnabled: Boolean,
    val orgPolicy: Boolean,
    val pinnedHost: String?,
)

data class UiState(
    val form: SetupForm = SetupForm(),
    val enrollment: EnrollmentInfo? = null,
    val busy: Boolean = false,
    val message: String? = null,
    val isError: Boolean = false,
    val agentEnabled: Boolean = false,
    val orgPolicy: Boolean = false,
    val loaded: Boolean = false,
    /** Host with a password stored for a later enrollment. The password itself is never shown. */
    val savedPasswordHost: String? = null,
    /** Host whose certificate fingerprint is stored. */
    val savedPinHost: String? = null,
) {
    val hasSavedPassword: Boolean get() = form.host.trim().equals(savedPasswordHost, ignoreCase = true)
    val hasSavedPin: Boolean get() = form.host.trim().equals(savedPinHost, ignoreCase = true)
}

/** What the Events screen shows. [limit] grows as the list is scrolled. */
data class EventFilter(
    val type: String? = null,
    val packageName: String? = null,
    val search: String = "",
    val limit: Int = PAGE,
) {
    val active: Boolean get() = type != null || packageName != null || search.isNotBlank()

    companion object {
        const val PAGE = 200
    }
}

private const val PREVIEW_EVENTS = 5
private const val TAG = "MainViewModel"

@OptIn(ExperimentalCoroutinesApi::class)
class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val store = application.app.store
    private val queue = application.app.queue

    private val _ui = MutableStateFlow(UiState())
    val ui: StateFlow<UiState> = _ui.asStateFlow()

    val status = AgentState.status
    val queueSize: StateFlow<Int> = queue.size.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    private val history = application.app.history
    val recentEvents: StateFlow<List<HistoryEvent>> = history.observe(null, null, "", PREVIEW_EVENTS).whileShown(emptyList())
    val eventTypes: StateFlow<List<TypeCount>> = history.observeTypes().whileShown(emptyList())

    private val _eventFilter = MutableStateFlow(EventFilter())
    val eventFilter: StateFlow<EventFilter> = _eventFilter.asStateFlow()

    /** Null until the first read, so an empty history is not announced while it loads. */
    val events: StateFlow<List<HistoryEvent>?> = _eventFilter
        .flatMapLatest { history.observe(it.type, it.packageName, it.search.trim(), it.limit) }
        .whileShown(null)

    private val _activityRange = MutableStateFlow(ActivityRange.TODAY)
    val activityRange: StateFlow<ActivityRange> = _activityRange.asStateFlow()
    val activity: StateFlow<List<ActivityBucket>> = combine(_activityRange, minutes()) { range, now -> range to now }
        .flatMapLatest { (range, now) ->
            val zone = ZoneId.systemDefault()
            history.observeTimes(range.startMillis(now.atZone(zone).toLocalDate(), zone))
                .map { activityBuckets(it, range, now, zone) }
        }
        .flowOn(Dispatchers.Default)
        .whileShown(emptyList())

    private val _findings = MutableStateFlow(emptyList<PostureFinding>())
    val findings: StateFlow<List<PostureFinding>> = _findings.asStateFlow()

    init {
        viewModelScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                Loaded(store.config, enrollmentInfo(), store.agentEnabled, OrgPolicy.isEnabled(getApplication()), store.pinnedHost)
            }
            if (loaded.enrollment != null && loaded.agentEnabled) AgentForegroundService.start(getApplication())
            _ui.update { state ->
                state.copy(
                    form = loaded.config?.toForm() ?: state.form,
                    enrollment = loaded.enrollment,
                    agentEnabled = loaded.agentEnabled,
                    orgPolicy = loaded.orgPolicy,
                    loaded = true,
                    savedPasswordHost = loaded.config.passwordHost(),
                    savedPinHost = loaded.pinnedHost,
                )
            }
        }
    }

    fun updateForm(transform: (SetupForm) -> SetupForm) = _ui.update { it.copy(form = transform(it.form), message = null) }

    fun enroll() {
        val (config, certPin) = validatedSettings() ?: return
        _ui.update { it.copy(busy = true, message = "Enrolling with ${config.host}:${config.enrollPort}…", isError = false) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    Enroller.enroll(
                        getApplication(),
                        config.copy(password = enrollmentPassword(config.host, config.password, store.config)),
                        certPin,
                    )
                }
            }
            result.onSuccess { enrolled ->
                _ui.update {
                    it.copy(
                        busy = false,
                        form = it.form.copy(password = "", certPin = ""),
                        savedPasswordHost = null,
                        savedPinHost = store.pinnedHost,
                        enrollment = enrollmentInfo(),
                        agentEnabled = true,
                        message = "Enrolled as agent ${enrolled.key.id}. Agent started.",
                        isError = false,
                    )
                }
            }.onFailure { e ->
                _ui.update { it.copy(busy = false, message = e.message ?: e.javaClass.simpleName, isError = true) }
            }
        }
    }

    fun saveSettings() {
        val (config, certPin) = validatedSettings() ?: return
        viewModelScope.launch(Dispatchers.IO) {
            certPin?.let { store.savePin(config.host, it) }
            store.config = config.copy(password = enrollmentPassword(config.host, config.password, store.config))
            val passwordHost = store.config.passwordHost()
            _ui.update {
                it.copy(
                    // Once stored it is not shown again. An enrolled phone does not store it.
                    form = (if (passwordHost != null) it.form.copy(password = "") else it.form).copy(certPin = ""),
                    savedPasswordHost = passwordHost,
                    savedPinHost = store.pinnedHost,
                    enrollment = enrollmentInfo(),
                    message = "Settings saved. Restart the agent to apply.",
                    isError = false,
                )
            }
        }
    }

    fun clearSavedPassword() {
        viewModelScope.launch(Dispatchers.IO) {
            store.config = store.config?.copy(password = "")
            _ui.update { it.copy(savedPasswordHost = null) }
        }
    }

    fun startAgent() {
        store.agentEnabled = true
        AgentForegroundService.start(getApplication())
        _ui.update { it.copy(agentEnabled = true, message = null) }
    }

    fun stopAgent() {
        AgentForegroundService.stop(getApplication())
        _ui.update { it.copy(agentEnabled = false, message = null) }
    }

    fun setOrgPolicy(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val failure = runCatching { OrgPolicy.setEnabled(getApplication(), enabled) }.exceptionOrNull()
            _ui.update {
                it.copy(
                    orgPolicy = OrgPolicy.isEnabled(getApplication()),
                    message = failure?.message ?: if (enabled) "Organization policy is on." else "Organization policy is off.",
                    isError = failure != null,
                )
            }
        }
    }

    private val _restrictions = MutableStateFlow<List<AppRestriction>>(emptyList())
    /** Apps suspended or hidden on this phone. Always empty without Device Owner. */
    val restrictions: StateFlow<List<AppRestriction>> = _restrictions.asStateFlow()

    private val _appChanges = MutableStateFlow(0)
    /** Goes up after every app command, so that an open app page reads the app again. */
    val appChanges: StateFlow<Int> = _appChanges.asStateFlow()

    fun refreshRestrictions() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { AppRestrictions(getApplication()).list() }
                .onSuccess { _restrictions.value = it }
                .onFailure { Log.w(TAG, "Could not read the restricted apps", it) }
        }
    }

    /** Runs the commands in order and stops at the first that fails. Finishes even if the screen is closed. */
    fun controlApp(commands: List<String>, packageName: String) {
        val app = getApplication<Application>().app
        app.appScope.launch(Dispatchers.IO) {
            for (command in commands) {
                val (detail, ok) = DeviceCommands.fromPhone(app, app.queue, command, packageName)
                _ui.update { it.copy(message = detail, isError = !ok) }
                if (!ok) break
            }
            refreshRestrictions()
            _appChanges.update { it + 1 }
        }
    }

    fun export(target: Uri) {
        val context = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            val failure = runCatching {
                val output = context.contentResolver.openOutputStream(target, "wt") ?: throw IOException("The file could not be opened")
                LogExport(context).write(output)
            }.onFailure {
                if (it is CancellationException) throw it
                Log.w(TAG, "Export failed", it)
                runCatching { DocumentsContract.deleteDocument(context.contentResolver, target) }
            }.exceptionOrNull()
            _ui.update {
                it.copy(message = if (failure == null) "Logs exported." else "Could not export the logs: ${failure.message}", isError = failure != null)
            }
        }
    }

    /** Reads the posture checks for the Status screen. Reporting stays with the collectors. */
    fun refreshFindings() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { PostureCollector(getApplication()).currentFindings() }
                .onSuccess { _findings.value = it }
                .onFailure { Log.w(TAG, "Could not read the posture checks", it) }
        }
    }

    fun setActivityRange(range: ActivityRange) { _activityRange.value = range }

    /** A changed filter starts again from the newest events. */
    fun filterEvents(transform: (EventFilter) -> EventFilter) =
        _eventFilter.update { transform(it).copy(limit = EventFilter.PAGE) }

    fun loadMoreEvents() = _eventFilter.update { it.copy(limit = it.limit + EventFilter.PAGE) }

    /** Empties the history on this phone. Events still waiting in the queue are sent as usual. */
    fun clearHistory() {
        viewModelScope.launch(Dispatchers.IO) { history.clear() }
    }

    private fun <T> Flow<T>.whileShown(initial: T): StateFlow<T> =
        stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), initial)

    /** Moves the chart on to the next hour or day while it is on screen. */
    private fun minutes(): Flow<Instant> = flow {
        while (true) {
            emit(Instant.now())
            delay(60_000)
        }
    }

    fun consumeMessage(message: String) = _ui.update { if (it.message == message) it.copy(message = null) else it }

    /** Drops the local key; the agent must also be removed on the manager to free the name. */
    fun forgetEnrollment() {
        AgentForegroundService.stop(getApplication())
        viewModelScope.launch(Dispatchers.IO) {
            store.clearEnrollment()
            queue.clear()
            PostureWorker.cancel(getApplication())
            CollectorManager.resetState(getApplication())
            _ui.update {
                it.copy(enrollment = null, savedPinHost = null, agentEnabled = false, message = "Enrollment removed from this phone.", isError = false)
            }
        }
    }

    private fun showError(message: String) = _ui.update { it.copy(message = message, isError = true) }

    /** Shows the first problem and returns null, or writes the cleaned-up values back into the form. */
    private fun validatedSettings(): Pair<ManagerConfig, String?>? {
        val form = _ui.value.form
        val (config, certPin) = try {
            form.toConfig() to validatedCertPin(form.certPin)
        } catch (e: IllegalArgumentException) {
            showError(e.message ?: "Invalid settings")
            return null
        }
        _ui.update { it.copy(form = config.toForm().copy(password = config.password, certPin = certPin.orEmpty())) }
        return config to certPin
    }

    private fun enrollmentInfo(): EnrollmentInfo? = store.agentKey?.let {
        EnrollmentInfo(it.id, it.name, store.agentVersion, store.pinnedCertSha256)
    }

    private fun ManagerConfig?.passwordHost(): String? = this?.host?.takeIf { password.isNotEmpty() }

    /** Without the password, so a stored one cannot be revealed on the settings screen. */
    private fun ManagerConfig.toForm() = SetupForm(
        host = host,
        enrollPort = enrollPort.toString(),
        port = port.toString(),
        agentName = agentName,
        groups = groups,
        keepaliveSeconds = keepaliveSeconds.toString(),
    )

    private fun SetupForm.toConfig(): ManagerConfig =
        validatedManagerConfig(host, enrollPort, port, password, agentName, groups, keepaliveSeconds)
}
