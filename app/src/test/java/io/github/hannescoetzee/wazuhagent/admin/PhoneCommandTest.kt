package io.github.hannescoetzee.wazuhagent.admin

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PhoneCommandTest {
    private fun suspended(byPhone: Boolean) = AppRestriction("com.a", "A", suspended = true, hidden = false, byPhone = byPhone, since = null)

    @Test
    fun thePhoneCannotUndoWhatTheManagerDid() {
        assertNotNull(phoneRefusal("android-unsuspend", false, suspended(byPhone = false)))
        assertNotNull(phoneRefusal("android-unhide", false, suspended(byPhone = false)))
        assertNull(phoneRefusal("android-unsuspend", false, suspended(byPhone = true)))
    }

    @Test
    fun theManagersRestrictionStaysTheManagers() {
        assertFalse(byPhoneAfter(fromPhone = true, before = suspended(byPhone = false)))
        assertFalse(byPhoneAfter(fromPhone = false, before = suspended(byPhone = true)))
        assertTrue(byPhoneAfter(fromPhone = true, before = suspended(byPhone = true)))
        assertTrue(byPhoneAfter(fromPhone = true, before = null))
    }

    @Test
    fun thePhoneOnlyRunsAppCommandsOnUserApps() {
        val refused = DEVICE_COMMANDS.filter { phoneRefusal(it, false, null) != null }
        assertEquals(listOf("android-clear", "android-lock", "android-locate", "android-wipe"), refused)
        assertNotNull(phoneRefusal("android-hide", true, null))
    }
}
