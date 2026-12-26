package io.github.hannescoetzee.wazuhagent.collectors

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import java.net.InetAddress

class AddressIdentityTest {
    private fun identity(vararg addresses: String) = addressIdentity(addresses.map { InetAddress.getByName(it) })

    @Test
    fun aNewPrivacyAddressIsTheSameNetwork() {
        val before = identity("192.168.1.20", "fe80::1", "2001:db8:1:2:aaaa::1")
        assertEquals(before, identity("192.168.1.20", "fe80::1", "2001:db8:1:2:bbbb::7", "2001:db8:1:2:aaaa::1"))
        assertEquals(listOf("192.168.1.20", "2001:0db8:0001:0002::/64", "fe80:0000:0000:0000::/64"), before)
    }

    @Test
    fun anotherNetworkIsDifferent() {
        assertNotEquals(identity("2001:db8:1:2::1"), identity("2001:db8:1:3::1"))
        assertNotEquals(identity("192.168.1.20"), identity("192.168.1.21"))
    }
}
