package io.github.hannescoetzee.wazuhagent.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsTest {
    private val query = message(id = 7, flags = 0x0100, name = "Example.com")

    private fun message(id: Int, flags: Int, name: String): ByteArray {
        val labels = name.split('.').flatMap { listOf(it.length.toByte()) + it.toByteArray().toList() }
        val header = listOf(id shr 8, id, flags shr 8, flags, 0, 1, 0, 0, 0, 0, 0, 0).map { it.toByte() }
        return (header + labels + listOf<Byte>(0, 0, 1, 0, 1)).toByteArray()
    }

    @Test
    fun aQuerySurvivesBeingWrappedInAPacketAndReadBack() {
        val phone = byteArrayOf(10, 1, 2, 3)
        val dns = byteArrayOf(10, 1, 2, 4)
        val packet = DnsPacket.writeUdp4(phone, 40_000, dns, 53, query)
        val read = DnsPacket.readUdp4(packet, packet.size)!!
        assertArrayEquals(query, read.payload)
        assertEquals(40_000, read.srcPort)
        assertEquals(53, read.dstPort)
        assertEquals("example.com", DnsPacket.readMessage(read.payload)?.name)
    }

    @Test
    fun acceptsOnlyTheAnswerToTheQuery() {
        fun accepts(answer: ByteArray) = DnsPacket.isAnswerTo(query, answer, answer.size)
        assertTrue(accepts(message(7, 0x8180, "example.com")))
        assertFalse(accepts(message(8, 0x8180, "example.com")))
        assertFalse(accepts(message(7, 0x8180, "evil.com")))
        assertFalse(accepts(query))
    }

    @Test
    fun brokenMessagesAreIgnored() {
        assertNull(DnsPacket.readMessage(query.copyOf(15)))
        assertNull(DnsPacket.readUdp4(ByteArray(10), 10))
        // A name that points at itself.
        assertNull(DnsPacket.readMessage(query.copyOf(12) + byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1)))
    }

    @Test
    fun repeatedLookupsAreMergedPerApp() {
        val pending = PendingLookups()
        pending.add(1, "a.com", 10)
        pending.add(1, "a.com", 20)
        assertEquals(2, pending.add(2, "a.com", 30))
        assertEquals(listOf(LookupBatch(1, "a.com", 2, 10, 20), LookupBatch(2, "a.com", 1, 30, 30)), pending.take())
        assertEquals(emptyList<LookupBatch>(), pending.take())
    }
}
