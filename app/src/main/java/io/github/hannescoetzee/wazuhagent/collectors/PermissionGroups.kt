package io.github.hannescoetzee.wazuhagent.collectors

/** Permissions as people think of them. An app is a holder when it has any of [permissions] or the [access]. */
enum class PermissionGroup(
    val label: String,
    val explanation: String,
    val access: SpecialAccess? = null,
    private val names: Set<String> = emptySet(),
) {
    ACCESSIBILITY("Accessibility", "Can read the screen and tap for you", access = SpecialAccess.ACCESSIBILITY),
    DEVICE_ADMIN("Device admin", "Can enforce rules and has to be turned off before removal", access = SpecialAccess.DEVICE_ADMIN),
    NOTIFICATIONS("Notification access", "Can read every notification, including login codes", access = SpecialAccess.NOTIFICATIONS),
    LOCATION_ALWAYS("Location all the time", "Can read the location while the app is closed", names = setOf("ACCESS_BACKGROUND_LOCATION")),
    LOCATION("Location", "Can read the location while the app is open", names = setOf("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION")),
    MICROPHONE("Microphone", "Can record sound", names = setOf("RECORD_AUDIO")),
    CAMERA("Camera", "Can take photos and video", names = setOf("CAMERA")),
    SMS("Messages", "Can read, receive or send SMS", names = setOf("READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH")),
    CALLS(
        "Calls", "Can read the call history, or make and answer calls",
        names = setOf("READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE", "ANSWER_PHONE_CALLS", "PROCESS_OUTGOING_CALLS"),
    ),
    CONTACTS("Contacts", "Can read or change contacts and accounts", names = setOf("READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS")),
    CALENDAR("Calendar", "Can read or change the calendar", names = setOf("READ_CALENDAR", "WRITE_CALENDAR")),
    FILES(
        "Photos and files", "Can read shared photos, media or files",
        names = setOf(
            "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
            "READ_MEDIA_VISUAL_USER_SELECTED", "ACCESS_MEDIA_LOCATION",
        ),
    ),
    BODY("Body and activity", "Can read health sensors or physical activity", names = setOf("BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "ACTIVITY_RECOGNITION")),
    ;

    val permissions: Set<String> = names.mapTo(HashSet()) { "android.permission.$it" }

    fun heldBy(app: InstalledApp): Boolean =
        (access != null && access in app.access) || permissions.any { it in app.permissions }
}
