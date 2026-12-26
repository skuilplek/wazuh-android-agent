package io.github.hannescoetzee.wazuhagent.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class CertPinTest {
    private val pin = "ab".repeat(32)

    @Test
    fun acceptsOpensslFingerprintFormat() {
        assertEquals(pin, validatedCertPin(" " + List(32) { "AB" }.joinToString(":") + "\n"))
        assertNull(validatedCertPin(" "))
    }

    @Test
    fun rejectsPlaceholdersInsteadOfTrustingAnyCertificate() {
        assertThrows(IllegalArgumentException::class.java) { validatedCertPin("REPLACE_WITH_SHA256_OF_AUTHD_CERT_OR_REMOVE") }
        assertThrows(IllegalArgumentException::class.java) { validatedCertPin("ab") }
    }

    @Test
    fun pinAppliesOnlyToItsOwnHost() {
        assertEquals(pin, pinForHost("Wazuh.example", pin, "wazuh.example"))
        assertNull(pinForHost("other.example", pin, "wazuh.example"))
        assertNull(pinForHost("wazuh.example", pin, null))
        assertNull(pinForHost("wazuh.example", null, "wazuh.example"))
    }
}
