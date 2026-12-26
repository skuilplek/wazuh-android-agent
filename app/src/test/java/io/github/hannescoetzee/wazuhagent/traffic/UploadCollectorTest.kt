package io.github.hannescoetzee.wazuhagent.traffic

import org.junit.Assert.assertEquals
import org.junit.Test

class UploadCollectorTest {
    private val mb = 1024 * 1024L

    private fun found(backgroundMb: Long, averageMb: Long?) = unusualUploads(
        mapOf(1 to backgroundMb * mb),
        if (averageMb == null) emptyMap() else mapOf(1 to averageMb * mb),
    ).map { it.bytes / mb to it.averageBytes / mb }

    @Test
    fun reportsALargeBackgroundUploadFromAnAppThatRarelySends() {
        assertEquals(listOf(50L to 0L), found(50, null))
        assertEquals(listOf(90L to 30L), found(90, 30))
    }

    @Test
    fun ignoresSmallUploadsAndAppsThatAlwaysSendThisMuch() {
        assertEquals(emptyList<Any>(), found(49, null))
        assertEquals(emptyList<Any>(), found(89, 30))
    }

    @Test
    fun countsOnlyBlocksInWhichTheAppWasNeverOnScreen() {
        val sent = listOf(SentSlice(0, 100, 1), SentSlice(100, 200, 10), SentSlice(200, 300, 100))
        assertEquals(111, sentOffScreen(sent, emptyList()))
        assertEquals(101, sentOffScreen(sent, listOf(150L..151L)))
        assertEquals(1, sentOffScreen(sent, listOf(150L..250L)))
    }

    @Test
    fun screenPeriodsCoverAppsAlreadyOrStillOnScreen() {
        val changes = listOf(
            ScreenChange("open.before", 20, false),
            ScreenChange("used.twice", 30, true), ScreenChange("used.twice", 40, false),
            ScreenChange("used.twice", 50, true), ScreenChange("used.twice", 60, false),
            ScreenChange("still.open", 70, true),
        )
        assertEquals(
            mapOf("open.before" to listOf(10L..20L), "used.twice" to listOf(30L..40L, 50L..60L), "still.open" to listOf(70L..100L)),
            screenPeriods(changes, 10, 100),
        )
    }
}
