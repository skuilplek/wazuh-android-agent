package io.github.hannescoetzee.wazuhagent.collectors

/**
 * Access that is ordinary on its own and dangerous together, as stalkerware and banking trojans
 * hold it. [id] is sent in `app_risk`, so do not rename one.
 */
enum class AppRisk(val id: String, val title: String, val explanation: String, val severe: Boolean) {
    SCREEN_CONTROL(
        "sideloaded_accessibility", "Can read and control the screen",
        "It did not come from an app store and has accessibility access, so it can read what is on screen and tap for you.", true,
    ),
    HARD_TO_REMOVE(
        "sideloaded_device_admin", "Can resist being removed",
        "It did not come from an app store and is a device admin app. It has to be turned off there before it can be uninstalled.", true,
    ),
    SCREEN_AND_SMS(
        "accessibility_sms", "Can control the screen and read messages",
        "Accessibility and SMS access together are enough to take over accounts that send login codes by message.", true,
    ),
    READS_CODES(
        "sideloaded_messages", "Can read login codes",
        "It did not come from an app store and can read your messages or notifications, where login codes arrive.", false,
    ),
    TRACKS(
        "sideloaded_tracking", "Can follow and record you",
        "It did not come from an app store, knows the location all the time, and may use the microphone or camera.", false,
    ),
    COVERS_APPS(
        "sideloaded_overlay", "Can draw over other apps",
        "It did not come from an app store and can cover other apps, for example with a fake login screen.", false,
    ),
}

private const val PREFIX = "android.permission."
private val READS_SMS = setOf("READ_SMS", "RECEIVE_SMS").map { PREFIX + it }
private val RECORDS = setOf("RECORD_AUDIO", "CAMERA").map { PREFIX + it }

/** Risks of an app from what it holds now. [special] is only known with deep monitoring. System apps are left out: they need such access to work. */
fun appRisks(source: AppSource, access: Set<SpecialAccess>, permissions: Collection<String>, special: Set<String> = emptySet()): List<AppRisk> {
    if (source == AppSource.SYSTEM) return emptyList()
    val sideloaded = source == AppSource.SIDELOADED
    val screen = SpecialAccess.ACCESSIBILITY in access
    val sms = READS_SMS.any { it in permissions }
    return buildList {
        if (sideloaded && screen) add(AppRisk.SCREEN_CONTROL)
        if (sideloaded && SpecialAccess.DEVICE_ADMIN in access) add(AppRisk.HARD_TO_REMOVE)
        if (screen && sms) add(AppRisk.SCREEN_AND_SMS)
        if (sideloaded && (sms || SpecialAccess.NOTIFICATIONS in access)) add(AppRisk.READS_CODES)
        if (sideloaded && PREFIX + "ACCESS_BACKGROUND_LOCATION" in permissions && RECORDS.any { it in permissions }) add(AppRisk.TRACKS)
        if (sideloaded && PREFIX + "SYSTEM_ALERT_WINDOW" in special) add(AppRisk.COVERS_APPS)
    }
}
