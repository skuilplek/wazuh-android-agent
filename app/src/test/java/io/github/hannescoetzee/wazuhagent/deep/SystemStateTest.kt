package io.github.hannescoetzee.wazuhagent.deep

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneOffset

class SystemStateTest {
    private val appOps = """
        |Current AppOps Service state:
        |  Settings:
        |  Uid 1000:
        |    Package com.android.settings:
        |      FINE_LOCATION (allow):
        |        null=[
        |          Access: [pers-s] 2026-12-26 09:36:28.206 (-41m17s60ms)
        |        ]
        |  Uid u0a150:
        |    state=cch
        |      SYSTEM_ALERT_WINDOW: mode=allow
        |    Package com.example.spy:
        |      RECORD_AUDIO (allow / switch RECORD_AUDIO=allow):
        |        null=[
        |          Access: [top-s] 2026-12-26 10:00:00.000 (-9m) duration=+206ms
        |          Access: [bg-s] 2026-12-26 10:05:00.000 (-4m)
        |          Reject: [cch-s]2026-12-26 10:06:00.000 (-3m)
        |        ]
        |      WAKE_LOCK (allow):
        |        null=[
        |          Access: [bg-s] 2026-12-26 10:08:00.000 (-1m)
        |        ]
        |      WRITE_SETTINGS (allow):
        |      GET_USAGE_STATS (default):
        |  Uid u10a150:
        |    Package com.example.other:
        |      CAMERA (allow):
        |        null=[
        |          Access: [bg-s] 2026-12-26 10:05:00.000 (-4m)
        |        ]
    """.trimMargin()

    @Test
    fun readsTheLatestUsePerAppAndSensorOfThisUser() {
        val (uses, special) = parseAppOps(appOps, 0, ZoneOffset.UTC)
        assertEquals(
            setOf("com.android.settings LOCATION false pers", "com.example.spy MICROPHONE false bg", "com.example.spy MICROPHONE true cch"),
            uses.map { "${it.packageName} ${it.sensor} ${it.refused} ${it.state}" }.toSet(),
        )
        assertEquals(1_798_279_500_000, uses.single { it.state == "bg" }.time)
        assertEquals(mapOf("com.example.spy" to setOf("android.permission.SYSTEM_ALERT_WINDOW", "android.permission.WRITE_SETTINGS")), special)
    }

    @Test
    fun readsSocketsOfBothFamilies() {
        val sockets = parseSockets(
            """
            |  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
            |   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10150        0 1 1
            |   0: 00000000000000000000000000000000:15B3 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 13566 1
            |   1: 0000000000000000FFFF00001002000A:9B18 0000000000000000FFFF00000202000A:05EA 01 00000000:00000000 02:000AE12E 00000000 10148        0 101107 2
            |   2: 0100007F:1F90 0100007F:0001 06 00000000:00000000 00:00000000 00000000 10150        0 1 1
            """.trimMargin(),
        )
        assertEquals(Socket(10150, "127.0.0.1", 8080, null), sockets[0])
        assertEquals(5555, sockets[1].localPort)
        assertTrue(!isLoopback(sockets[1].localIp))
        assertEquals(Socket(10148, "10.0.2.16", 39704, "10.0.2.2:1514"), sockets[2])
        assertEquals(3, sockets.size)
    }

    @Test
    fun keepsOnlyTheProgramOfAProcessAndRefusesOtherOutput() {
        val state = parseSystemState("$appOps\n==wazuh-sockets==\n==wazuh-processes==\n  UID CMDLINE\n10150 sh -c secret\n", 0)
        assertEquals(listOf(RunningProcess(10150, "sh")), state?.processes)
        assertNull(parseSystemState("Permission denied", 0))
    }

    @Test
    fun appOpsAloneLeavesSocketsAndProcessesUnknown() {
        val state = parseAppOpsOnly(appOps, 0)
        assertEquals(3, state?.uses?.size)
        assertNull(state?.sockets)
        assertNull(state?.processes)
        assertNull(parseAppOpsOnly("Permission Denial: can't dump AppOps", 0))
    }
}
