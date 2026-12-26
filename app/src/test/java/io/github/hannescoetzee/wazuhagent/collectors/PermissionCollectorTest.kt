package io.github.hannescoetzee.wazuhagent.collectors

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PermissionCollectorTest {
    private val sms = "android.permission.READ_SMS"
    private val camera = "android.permission.CAMERA"
    private val background = "android.permission.ACCESS_BACKGROUND_LOCATION"
    private fun held(vararg permissions: String, risks: Set<String> = emptySet()) = Held(permissions.toSet(), risks)

    @Test
    fun reportsWhatChangedForAppsSeenBefore() {
        val before = mapOf("a" to held(camera), "b" to held(sms), "c" to held(sms))
        val now = mapOf("a" to held(camera, sms), "b" to held(), "c" to held(sms), "new" to held(sms))
        assertEquals(
            listOf(HeldChange("a", listOf(sms), emptyList(), emptySet()), HeldChange("b", emptyList(), listOf(sms), emptySet())),
            heldChanges(before, now),
        )
    }

    @Test
    fun theFirstRunReportsRisksButNoPermissionChanges() {
        val now = mapOf("a" to held(camera), "b" to held(sms, risks = setOf("x")))
        assertEquals(listOf(HeldChange("b", emptyList(), emptyList(), setOf("x"))), heldChanges(null, now))
    }

    @Test
    fun aRiskIsReportedOnceAndAgainAfterItWentAway() {
        val risky = mapOf("a" to held(sms, risks = setOf("x")))
        val safe = mapOf("a" to held(sms))
        assertTrue(heldChanges(risky, risky).isEmpty())
        assertTrue(heldChanges(risky, safe).isEmpty())
        assertEquals(setOf("x"), heldChanges(safe, risky).single().newRisks)
    }

    @Test
    fun theSavedStateReadsBackTheSame() {
        val state = mapOf("a" to held(sms, camera, risks = setOf("x")), "b" to held())
        assertEquals(state, parseHeld(heldJson(state)))
    }

    @Test
    fun findsRiskyCombinations() {
        val all = SpecialAccess.entries.toSet()
        assertTrue(appRisks(AppSource.SYSTEM, all, listOf(sms, camera, background)).isEmpty())
        assertTrue(appRisks(AppSource.STORE, setOf(SpecialAccess.ACCESSIBILITY), listOf(camera)).isEmpty())
        assertTrue(appRisks(AppSource.SIDELOADED, emptySet(), listOf(camera)).isEmpty())
        assertEquals(listOf(AppRisk.SCREEN_AND_SMS), appRisks(AppSource.STORE, setOf(SpecialAccess.ACCESSIBILITY), listOf(sms)))
        assertEquals(
            listOf(AppRisk.SCREEN_CONTROL, AppRisk.SCREEN_AND_SMS, AppRisk.READS_CODES),
            appRisks(AppSource.SIDELOADED, setOf(SpecialAccess.ACCESSIBILITY), listOf(sms)),
        )
        assertEquals(listOf(AppRisk.TRACKS), appRisks(AppSource.SIDELOADED, emptySet(), listOf(background, camera)))
        assertEquals(listOf(AppRisk.HARD_TO_REMOVE), appRisks(AppSource.SIDELOADED, setOf(SpecialAccess.DEVICE_ADMIN), emptyList()))
    }
}
