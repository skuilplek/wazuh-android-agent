package io.github.hannescoetzee.wazuhagent.collectors

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

class PostureFindingsTest {
    private fun snapshot(vararg values: Pair<String, Any>) = JSONObject(mapOf("device_secure" to true, *values))

    private fun checks(previous: JSONObject?, current: JSONObject, vararg changed: String) =
        newFindings(previous, current, changed.toList()).map { it.check }

    @Test
    fun theFirstReportSendsEveryFinding() {
        assertEquals(listOf("adb", "developer_options"), checks(null, snapshot("adb_enabled" to true, "developer_options" to true)))
    }

    @Test
    fun aStandingFindingIsNotSentAgain() {
        val before = snapshot("developer_options" to true)
        assertEquals(emptyList<String>(), checks(before, before))
        assertEquals(listOf("adb"), checks(before, snapshot("developer_options" to true, "adb_enabled" to true), "adb_enabled"))
    }

    @Test
    fun aFindingThatComesBackIsSentAgain() {
        assertEquals(listOf("adb"), checks(snapshot("adb_enabled" to false), snapshot("adb_enabled" to true), "adb_enabled"))
    }

    @Test
    fun aPatchThatPassesTheAgeLimitIsNew() {
        fun aged(days: Int) = snapshot("security_patch" to "2026-09-01", "security_patch_age_days" to days)
        assertEquals(listOf("security_patch"), checks(aged(90), aged(91)))
        assertEquals(emptyList<String>(), checks(aged(91), aged(92)))
    }

    @Test
    fun aStandingFindingWithOtherValuesIsSentAgain() {
        val orange = snapshot("verified_boot_state" to "orange")
        assertEquals(listOf("verified_boot"), checks(orange, snapshot("verified_boot_state" to "red"), "verified_boot_state"))
    }
}
