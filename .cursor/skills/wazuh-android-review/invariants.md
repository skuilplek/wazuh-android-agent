# Invariants

These are current behavior. A review finding is a change that breaks one, or a fix that would require breaking one without saying so.

## Device admin

`device_admin.xml` uses only `watch-login`. The admin reports failed unlocks. It does not lock, wipe, reset the password, disable the camera, or set password rules. Reject any new `<uses-policies>` child there. `device_owner_admin.xml` (`DeviceOwnerReceiver`, hidden from the admin list) adds only `force-lock` and `wipe-data`, for `android-lock` and `android-wipe` on Device Owner phones. Organization policy (`DISALLOW_INSTALL_UNKNOWN_SOURCES`, automatic system updates, medium password complexity) stays off unless a QR extra or the Settings switch turns it on, and it applies only when the app is Device Owner.

## Process

- `AgentForegroundService` is `exported="false"`, `foregroundServiceType="specialUse"`, and `stopWithTask="false"`. The special-use property describes the persistent manager connection.
- `BootReceiver` is `exported="false"` and only starts the service when the agent is enabled and a key exists.
- Stop sets `agentEnabled` false and cancels the restart alarm. `onDestroy` does not clear `agentEnabled` by itself.
- `CollectorManager.start` / `stop` start and stop the live collectors with the service. The UI starts and stops the service. It does not collect.
- `PostureWorker` still runs `PostureCollector`, `PackageCollector.reconcile`, `PermissionCollector` and `ProcessCollector` about every 15 minutes while the agent is enabled and enrolled, including when the service is paused. It calls `scheduleRestart`. It does not call `startForegroundService` itself.

## Enrollment and identity

- The key stored at enrollment is what the session uses. Clearing the key stops the agent.
- The pinned certificate SHA-256 from first enrollment is reused. Replacing the pin silently on every connect is a finding.
- The agent version negotiated at enrollment is reused for the startup handshake.

## Session

- An event leaves the queue only when `DeliveryTracker` matches it to an acked keepalive, never after a write alone.
- `ReceiverCounter` rejects manager messages with an old counter. It is shared between sessions and persisted per manager address and agent key.

## Events and rules

- Collectors build events with `Events.build`, so the JSON is `{"android": {"type", "event_time", "app_version", ...}}`.
- `EventQueue.truncate` is the exception. Over 20,000 characters it replaces the body with `{"android": {"type", "truncated": true, "original_size"}}` and drops `event_time` and `app_version`. Keep that shape.
- The location string sent to the manager is `android` and must not contain `:`.
- `manager/rules/android_rules.xml` rule `100200` lists the known types: `posture`, `posture_finding`, `posture_change`, `package`, `package_inventory`, `package_summary`, `network`, `agent_log`, `unlock`, `agent_admin`, `security_log`, `network_log`, `process_snapshot`, `threat_intel`, `response`, `location`, `permission_change`, `app_risk`. A new type or a renamed field is incomplete until a rule in `100200`–`100299` matches it.
- `#!-execd` runs only `android-suspend`, `android-unsuspend`, `android-hide`, `android-unhide`, `android-clear`, `android-uninstall`, `android-lock`, `android-locate`, and `android-wipe`, and only when the app is Device Owner. Unknown commands are ignored. `android-wipe` runs only when the extra arguments include `confirm-wipe`. The handler does not start a shell. `#!-req` stays unsupported.
- `AppRisk.id` values are sent to the manager. Do not rename one. `PermissionCollector` reports existing risks on its first run, but a permission only as a change.
- Rule IDs stay inside `100200`–`100299`.

## What this app is not

Do not recommend Hilt, Clean Architecture layers, Retrofit, OkHttp, Firebase, or a second networking stack. UI changes stay in the existing Compose tabs (`Status`, `Events`, `Apps`, `Permissions`, `Settings`), `MainViewModel` and `AppsViewModel`.

The app screens only read. `InstalledApps` and `PostureCollector.currentFindings` never enqueue an event.
