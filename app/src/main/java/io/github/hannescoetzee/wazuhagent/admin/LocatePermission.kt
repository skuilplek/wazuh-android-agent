package io.github.hannescoetzee.wazuhagent.admin

import android.app.admin.DevicePolicyManager
import org.json.JSONArray
import org.json.JSONObject

/** How a location permission was set before `android-locate` granted it. */
internal data class LocatePermission(val name: String, val grantState: Int, val wasGranted: Boolean)

internal data class LocateRecord(val permissions: List<LocatePermission>, val locationWasEnabled: Boolean) {
    fun toJson(): String = JSONObject()
        .put(
            "permissions",
            JSONArray().also { array ->
                permissions.forEach {
                    array.put(JSONObject().put("name", it.name).put("state", it.grantState).put("granted", it.wasGranted))
                }
            },
        )
        .put("location_was_enabled", locationWasEnabled)
        .toString()

    companion object {
        fun parse(raw: String): LocateRecord? = runCatching {
            val json = JSONObject(raw)
            val array = json.optJSONArray("permissions") ?: JSONArray()
            LocateRecord(
                (0 until array.length()).map { index ->
                    val item = array.getJSONObject(index)
                    LocatePermission(item.getString("name"), item.getInt("state"), item.getBoolean("granted"))
                },
                json.optBoolean("location_was_enabled", true),
            )
        }.getOrNull()
    }
}

/**
 * True when the permission has to be denied before its old grant state is set again. The default
 * state does not revoke anything: on its own it would leave the permission granted.
 */
internal fun mustRevoke(before: LocatePermission, isGranted: Boolean): Boolean =
    isGranted && !before.wasGranted && before.grantState != DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED
