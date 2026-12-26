package io.github.hannescoetzee.wazuhagent

import android.app.Application
import android.content.Context
import io.github.hannescoetzee.wazuhagent.collectors.AgentLog
import io.github.hannescoetzee.wazuhagent.collectors.AppLabels
import io.github.hannescoetzee.wazuhagent.queue.EventDatabase
import io.github.hannescoetzee.wazuhagent.queue.EventQueue
import io.github.hannescoetzee.wazuhagent.queue.HistoryDao
import io.github.hannescoetzee.wazuhagent.queue.LookupDao
import io.github.hannescoetzee.wazuhagent.service.Notifications
import io.github.hannescoetzee.wazuhagent.storage.SecureStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

class WazuhAgentApp : Application() {
    val store: SecureStore by lazy { SecureStore(this) }
    private val database: EventDatabase by lazy { EventDatabase.create(this) }
    val history: HistoryDao by lazy { database.history() }
    val lookups: LookupDao by lazy { database.lookups() }
    val queue: EventQueue by lazy {
        EventQueue(database.events(), appLabel = AppLabels(packageManager)::of) { total ->
            AgentLog.warn("Event queue is full. Dropped the $total oldest events since the app started")
        }
    }
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onCreate() {
        super.onCreate()
        Notifications.createChannels(this)
        AgentLog.init(queue, appScope)
        installCrashReporter()
    }

    private fun installCrashReporter() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            runCatching { AgentLog.crash(thread.name, error) }
            previous?.uncaughtException(thread, error)
        }
    }
}

val Context.app: WazuhAgentApp
    get() = applicationContext as WazuhAgentApp
