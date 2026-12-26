package io.github.hannescoetzee.wazuhagent.queue

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

class EventTextTest {
    private fun describe(type: String, json: String) =
        describeEvent(type, JSONObject(json)) { if (it == "com.chat") "Chat" else null }

    @Test
    fun namesTheAppAndBothVersionsOfAnUpdate() = assertEquals(
        EventText("Chat was updated", "Version 1.0 to 1.1 · Google Play"),
        describe("package", """{"action":"updated","package":"com.chat","label":"Chat","version":"1.1","previous_version":"1.0","installer_type":"play_store"}"""),
    )

    @Test
    fun looksUpAnAppNameAndFallsBackToThePackage() {
        assertEquals("Chat looked up a.example", describe("network_log", """{"kind":"dns","package":"com.chat","hostname":"a.example"}""").title)
        assertEquals(
            EventText("com.gone connected to 192.0.2.1:443", "3 times"),
            describe("network_log", """{"kind":"connect","package":"com.gone","ip":"192.0.2.1","port":443,"count":3}"""),
        )
    }

    @Test
    fun leavesOutADetailThatRepeatsTheTitle() {
        assertEquals(EventText("USB debugging is on", ""), describe("posture_finding", """{"check":"adb","detail":"USB debugging is enabled"}"""))
        assertEquals("Root indicators: x", describe("posture_finding", """{"check":"root","detail":"Root indicators: x"}""").detail)
    }

    @Test
    fun describesPermissionChangesAndRisks() {
        assertEquals(
            EventText("Chat gained a permission", "Gained: read sms, camera"),
            describe("permission_change", """{"package":"com.chat","gained":["android.permission.READ_SMS","android.permission.CAMERA"],"lost":[]}"""),
        )
        assertEquals(EventText("Chat is risky", "Can read login codes"), describe("app_risk", """{"package":"com.chat","detail":"Can read login codes"}"""))
    }

    @Test
    fun describesUploads() = assertEquals(
        EventText("Chat sent a lot in the background", "62 MB in 24 hours while not on screen, usually 3 MB a day"),
        describe("background_upload", """{"package":"com.chat","label":"Chat","uploaded_mb":62,"average_mb":3}"""),
    )

    @Test
    fun describesUnlocks() {
        assertEquals(EventText("Failed unlock attempt", "4 in a row"), describe("unlock", """{"result":"failed","failed_attempts":4}"""))
        assertEquals(EventText("Phone unlocked", "After 1 failed attempt"), describe("unlock", """{"result":"success","failures_before":1}"""))
    }

    @Test
    fun saysWhenAConnectionIsNotEncrypted() = assertEquals(
        EventText("Connected to Wi-Fi", "Cafe · Not encrypted"),
        describe("network", """{"connected":true,"transport":"wifi","wifi_ssid":"Cafe","wifi_security":"open"}"""),
    )

    @Test
    fun handlesTruncatedAndUnknownEvents() {
        assertEquals(EventText("App inventory", "Too large to keep in full"), describe("package_inventory", """{"truncated":true}"""))
        assertEquals(EventText("New thing", "Some field: 1"), describe("new_thing", """{"type":"new_thing","some_field":1,"list":[1]}"""))
    }
}
