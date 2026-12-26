package io.github.hannescoetzee.wazuhagent.storage

import org.junit.Assert.assertEquals
import org.junit.Test

class EnrollmentPasswordTest {
    private val saved = ManagerConfig(host = "wazuh.example", password = "saved", agentName = "pixel")

    @Test
    fun usesTheSavedPasswordForItsOwnManager() {
        assertEquals("saved", enrollmentPassword("Wazuh.example", "", saved))
        assertEquals("typed", enrollmentPassword("wazuh.example", "typed", saved))
    }

    @Test
    fun neverUsesTheSavedPasswordForAnotherManager() {
        assertEquals("", enrollmentPassword("attacker.example", "", saved))
        assertEquals("", enrollmentPassword("wazuh.example", "", null))
    }
}
