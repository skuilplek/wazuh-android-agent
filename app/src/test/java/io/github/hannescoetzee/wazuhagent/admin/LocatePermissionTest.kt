package io.github.hannescoetzee.wazuhagent.admin

import android.app.admin.DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT
import android.app.admin.DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED
import android.app.admin.DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocatePermissionTest {
    private fun before(state: Int, granted: Boolean) = LocatePermission("p", state, granted)

    @Test
    fun revokesWhatTheCommandGranted() {
        assertTrue(mustRevoke(before(PERMISSION_GRANT_STATE_DEFAULT, false), isGranted = true))
        assertTrue(mustRevoke(before(PERMISSION_GRANT_STATE_DENIED, false), isGranted = true))
    }

    @Test
    fun keepsWhatWasAlreadyGranted() {
        assertFalse(mustRevoke(before(PERMISSION_GRANT_STATE_DEFAULT, true), isGranted = true))
        assertFalse(mustRevoke(before(PERMISSION_GRANT_STATE_GRANTED, true), isGranted = true))
    }

    @Test
    fun aRestoreInterruptedAfterRevokingDoesNotRevokeAgain() {
        assertFalse(mustRevoke(before(PERMISSION_GRANT_STATE_DEFAULT, false), isGranted = false))
    }

    @Test
    fun recordSurvivesARestart() {
        val record = LocateRecord(listOf(before(PERMISSION_GRANT_STATE_DEFAULT, false)), locationWasEnabled = false)
        assertEquals(record, LocateRecord.parse(record.toJson()))
        assertNull(LocateRecord.parse("broken"))
    }
}
