package io.github.hannescoetzee.wazuhagent.ui

import io.github.hannescoetzee.wazuhagent.collectors.AppSource
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApp
import io.github.hannescoetzee.wazuhagent.collectors.PermissionGroup
import io.github.hannescoetzee.wazuhagent.collectors.SpecialAccess
import io.github.hannescoetzee.wazuhagent.collectors.appSource
import org.junit.Assert.assertEquals
import org.junit.Test

class AppFilterTest {
    private fun app(name: String, source: AppSource) = InstalledApp("com.$name", name, source, true, false, emptySet())
    private val apps = listOf(app("Clock", AppSource.SYSTEM), app("Chat", AppSource.STORE), app("Mod", AppSource.SIDELOADED))

    @Test
    fun listsSideloadedFirstAndSearchesNameAndPackage() {
        assertEquals(listOf(AppSource.SIDELOADED, AppSource.STORE, AppSource.SYSTEM), filterApps(apps, "", null).keys.toList())
        assertEquals(listOf("Chat"), filterApps(apps, " com.CH ", null).values.flatten().map { it.label })
        assertEquals(setOf(AppSource.STORE), filterApps(apps, "", AppSource.STORE).keys)
    }

    @Test
    fun groupsAppsByWhatTheyHold() {
        val camera = setOf("android.permission.CAMERA")
        val held = listOf(apps[0].copy(permissions = camera), apps[1].copy(permissions = camera), apps[2].copy(access = setOf(SpecialAccess.ACCESSIBILITY)))
        val holders = permissionHolders(held, includeSystem = false)
        assertEquals(listOf("Chat"), holders.getValue(PermissionGroup.CAMERA).map { it.label })
        assertEquals(listOf("Mod"), holders.getValue(PermissionGroup.ACCESSIBILITY).map { it.label })
        assertEquals(listOf("Clock", "Chat"), permissionHolders(held, includeSystem = true).getValue(PermissionGroup.CAMERA).map { it.label })
    }

    @Test
    fun aSystemAppIsNeverSideloaded() {
        assertEquals(AppSource.SYSTEM, appSource(system = true, installer = null))
        assertEquals(AppSource.SIDELOADED, appSource(system = false, installer = null))
        assertEquals(AppSource.STORE, appSource(system = false, installer = "com.android.vending"))
    }
}
