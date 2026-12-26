package io.github.hannescoetzee.wazuhagent.service

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update

enum class ConnectionState { STOPPED, CONNECTING, CONNECTED, WAITING_RETRY }

data class AgentStatus(
    val state: ConnectionState = ConnectionState.STOPPED,
    val detail: String = "",
    val lastAckAt: Long = 0,
    val eventsSent: Long = 0,
)

/**
 * Process-wide status shared between the service and the UI. The connection state belongs to the
 * current [Run]: a connection attempt cannot be cancelled while it blocks, so it may finish after
 * Stop, and must not overwrite the state then.
 */
object AgentState {
    private val _status = MutableStateFlow(AgentStatus())
    val status: StateFlow<AgentStatus> = _status

    private var current: Run? = null

    /** Starts a new run. Earlier ones can no longer change the state. */
    @Synchronized
    fun startRun(): Run = Run().also { current = it }

    /** Ends the current run. */
    @Synchronized
    fun stopped(detail: String = "") {
        current = null
        update(ConnectionState.STOPPED, detail)
    }

    class Run internal constructor() {
        fun set(state: ConnectionState, detail: String = "") = synchronized(AgentState) {
            if (current === this) update(state, detail)
        }
    }

    private fun update(state: ConnectionState, detail: String) = _status.update { it.copy(state = state, detail = detail) }

    fun acked(at: Long) = _status.update { it.copy(lastAckAt = at) }

    fun sent(count: Int) = _status.update { it.copy(eventsSent = it.eventsSent + count) }
}
