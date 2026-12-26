package io.github.hannescoetzee.wazuhagent.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DeepFindingsTest {
    private val hour = 3_600_000L
    private val now = 1_800_000_000_000
    private fun use(state: String, time: Long, sensor: Sensor = Sensor.MICROPHONE, refused: Boolean = false) =
        SensorUse("com.example.spy", sensor, refused, state, time)

    @Test
    fun reportsBackgroundUseOnceADay() {
        assertTrue(sensorFindings(listOf(use("top", now)), emptyMap(), now).first.isEmpty())
        val (first, seen) = sensorFindings(listOf(use("bg", now)), emptyMap(), now)
        assertEquals(1, first.size)
        assertTrue(sensorFindings(listOf(use("bg", now)), seen, now + 1).first.isEmpty())
        val (later, seenLater) = sensorFindings(listOf(use("bg", now + hour)), seen, now + hour)
        assertTrue(later.isEmpty())
        assertEquals(1, sensorFindings(listOf(use("bg", now + 25 * hour)), seenLater, now + 25 * hour).first.size)
    }

    @Test
    fun leavesOutOldUsesButAlwaysReportsTheScreen() {
        assertTrue(sensorFindings(listOf(use("bg", now - 25 * hour)), emptyMap(), now).first.isEmpty())
        assertEquals(1, sensorFindings(listOf(use("top", now, Sensor.SCREEN)), emptyMap(), now).first.size)
    }

    @Test
    fun reportsTheThirdRefusalInADay() {
        var seen = emptyMap<String, Seen>()
        val sizes = (0L..3L).map { i ->
            val (found, next) = sensorFindings(listOf(use("bg", now + i * hour, refused = true)), seen, now + i * hour)
            seen = parseSeen(seenJson(next))
            found.size
        }
        assertEquals(listOf(0, 0, 1, 0), sizes)
    }

    @Test
    fun picksOutUnusualPrograms() {
        assertEquals("system_rights_from_data", suspicion(RunningProcess(0, "/data/local/tmp/x")))
        assertEquals("program_from_data", suspicion(RunningProcess(2000, "/data/local/tmp/x")))
        assertEquals("program_from_data", suspicion(RunningProcess(10150, "/data/data/com.example.spy/files/x")))
        assertEquals("shell_in_app", suspicion(RunningProcess(10150, "/system/bin/sh")))
        assertNull(suspicion(RunningProcess(0, "/data/adb/magiskd")))
        assertNull(suspicion(RunningProcess(2000, "sh")))
        assertNull(suspicion(RunningProcess(10150, "com.example.chat")))
    }
}
