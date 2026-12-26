package io.github.hannescoetzee.wazuhagent.service

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test

class AgentStateTest {
    private val state get() = AgentState.status.value.state

    @After
    fun reset() = AgentState.stopped()

    @Test
    fun anAttemptThatEndsAfterStopDoesNotChangeTheState() {
        val run = AgentState.startRun()
        run.set(ConnectionState.CONNECTING)
        assertEquals(ConnectionState.CONNECTING, state)
        AgentState.stopped("Stopped")
        run.set(ConnectionState.WAITING_RETRY, "Socket closed")
        run.set(ConnectionState.CONNECTED)
        assertEquals(ConnectionState.STOPPED, state)
        assertEquals("Stopped", AgentState.status.value.detail)
    }

    @Test
    fun anOldRunDoesNotOverwriteTheNextOne() {
        val old = AgentState.startRun()
        AgentState.stopped()
        val new = AgentState.startRun()
        new.set(ConnectionState.CONNECTED)
        old.set(ConnectionState.WAITING_RETRY)
        assertEquals(ConnectionState.CONNECTED, state)
    }
}
