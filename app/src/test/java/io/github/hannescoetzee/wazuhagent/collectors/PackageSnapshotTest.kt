package io.github.hannescoetzee.wazuhagent.collectors

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PackageSnapshotTest {
    @Test
    fun aChangeBeforeTheFirstInventoryDoesNotCreateASnapshot() {
        assertNull(updatedSnapshot(null, "com.new", 1))
        assertNull(updatedSnapshot<Int>(null, "com.old", null))
    }

    @Test
    fun changesAnExistingSnapshot() {
        val snapshot = mapOf("a" to 1, "b" to 1)
        assertEquals(mapOf("a" to 1, "b" to 2), updatedSnapshot(snapshot, "b", 2))
        assertEquals(mapOf("a" to 1, "b" to 1, "c" to 1), updatedSnapshot(snapshot, "c", 1))
        assertEquals(mapOf("a" to 1), updatedSnapshot(snapshot, "b", null))
    }
}
