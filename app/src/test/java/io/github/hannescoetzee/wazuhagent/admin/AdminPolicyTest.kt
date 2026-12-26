package io.github.hannescoetzee.wazuhagent.admin

import org.junit.Assert.assertEquals
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class AdminPolicyTest {
    @Test
    fun personalAdminCanOnlyWatchLogins() {
        assertEquals(setOf("watch-login"), policies("device_admin"))
    }

    @Test
    fun deviceOwnerAdminHasThePoliciesLockAndWipeNeed() {
        assertEquals(setOf("watch-login", "force-lock", "wipe-data"), policies("device_owner_admin"))
    }

    private fun policies(name: String): Set<String> {
        val xml = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File("src/main/res/xml/$name.xml"))
        val nodes = xml.getElementsByTagName("uses-policies").item(0).childNodes
        return (0 until nodes.length).map { nodes.item(it) }.filterIsInstance<Element>().map { it.tagName }.toSet()
    }
}
