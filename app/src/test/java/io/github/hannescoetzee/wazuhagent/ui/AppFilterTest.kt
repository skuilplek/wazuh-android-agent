package io.github.hannescoetzee.wazuhagent.ui

import io.github.hannescoetzee.wazuhagent.collectors.AppSource
import io.github.hannescoetzee.wazuhagent.collectors.InstalledApp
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
    fun aSystemAppIsNeverSideloaded() {
        assertEquals(AppSource.SYSTEM, appSource(system = true, installer = null))
        assertEquals(AppSource.SIDELOADED, appSource(system = false, installer = null))
        assertEquals(AppSource.STORE, appSource(system = false, installer = "com.android.vending"))
    }
}
