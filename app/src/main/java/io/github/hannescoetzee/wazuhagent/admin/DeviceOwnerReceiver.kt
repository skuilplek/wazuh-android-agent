package io.github.hannescoetzee.wazuhagent.admin

import android.content.ComponentName
import android.content.Context

/**
 * The admin component for Device Owner phones. It adds the lock and wipe policies, which the
 * admin offered on personal phones ([AgentDeviceAdminReceiver]) must never have.
 */
class DeviceOwnerReceiver : AgentDeviceAdminReceiver() {
    companion object {
        fun component(context: Context) = ComponentName(context, DeviceOwnerReceiver::class.java)
    }
}
