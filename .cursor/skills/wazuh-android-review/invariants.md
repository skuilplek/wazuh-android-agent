# Invariants

These are current behavior. A review finding is a change that breaks one, or a fix that would require breaking one without saying so.

## Device admin

`device_admin.xml` uses only `watch-login`. The admin reports failed unlocks. It does not lock, wipe, reset the password, disable the camera, or set password rules. Reject any new `<uses-policies>` child there. `device_owner_admin.xml` (`DeviceOwnerReceiver`, hidden from the admin list) adds only `force-lock` and `wipe-data`, for `android-lock` and `android-wipe` on Device Owner phones. Organization policy (`DISALLOW_INSTALL_UNKNOWN_SOURCES`, automatic system updates, medium password complexity) stays off unless a QR extra or the Settings switch turns it on, and it applies only when the app is Device Owner.

## Process

- `AgentForegroundService` is `exported="false"`, `foregroundServiceType="specialUse"`, and `stopWithTask="false"`. The special-use property describes the persistent manager connection.
- `BootReceiver` is `exported="false"` and only starts the service when the agent is enabled and a key exists.
- Stop sets `agentEnabled` false and cancels the restart alarm. `onDestroy` does not clear `agentEnabled` by itself.
- `CollectorManager.start` / `stop` start and stop the live collectors with the service. The UI starts and stops the service. It does not collect.
- `PostureWorker` still runs `PostureCollector`, `PackageCollector.reconcile`, `PermissionCollector`, `ProcessCollector`, `UploadCollector` and `DeepCollector` about every 15 minutes while the agent is enabled and enrolled, including when the service is paused. It calls `scheduleRestart`. It does not call `startForegroundService` itself.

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
- `manager/rules/android_rules.xml` rule `100200` lists the known types: `posture`, `posture_finding`, `posture_change`, `package`, `package_inventory`, `package_summary`, `network`, `agent_log`, `unlock`, `agent_admin`, `security_log`, `network_log`, `process_snapshot`, `threat_intel`, `response`, `location`, `permission_change`, `app_risk`, `background_upload`, `sensitive_access`, `open_port`, `suspicious_process`, `monitoring_gap`. A new type or a renamed field is incomplete until a rule in `100200`–`100299` matches it.
- `#!-execd` runs only `android-suspend`, `android-unsuspend`, `android-hide`, `android-unhide`, `android-clear`, `android-uninstall`, `android-lock`, `android-locate`, and `android-wipe`, and only when the app is Device Owner. Unknown commands are ignored. `android-wipe` runs only when the extra arguments include `confirm-wipe`. The handler does not start a shell. `#!-req` stays unsupported.
- `DeviceCommands.fromPhone` is the only way a screen changes an app. It allows `PHONE_COMMANDS` on apps that did not come with the phone, never undoes what the manager did, and reports a `response` with `origin` `phone`. The check is in the command, not only in the screen.
- `AppRisk.id` values are sent to the manager. Do not rename one. `PermissionCollector` reports existing risks on its first run, but a permission only as a change.
- Rule IDs stay inside `100200`–`100299`.

## DNS recording

- Off until the user turns it on in the app, and Android's own VPN dialog follows. The manager cannot turn it on. Sending is a second switch, also off by default.
- `DnsRecorderService` routes only its own private DNS address, forwards queries and answers unchanged, and leaves the agent itself out. Adding a route or a filter is a finding.
- `NetworkCollector` reports the network underneath while it runs, so rule `100252` is only about other VPNs.
- `dns/DnsPacket.kt`, `dns/DnsTcp.kt` and `dns/DnsRecorderService.kt` come from Jiumi under Apache 2.0. Keep their headers and `NOTICE`.
- `UploadCollector` goes by screen time, not by Android's foreground counter, which counts apps with a foreground or accessibility service as in use.

## Deep monitoring

- Off until the user picks a method in Settings: a permission granted over ADB, root or Shizuku. The manager cannot turn it on. `DeepMonitor.PREFS` holds that choice and is not cleared by a new enrollment.
- It runs one fixed command, `READ_COMMAND`, which only reads. `DeepReader` in the Shizuku process takes no command from its caller. A parameter there is a finding.
- With the permission alone, the app runs only `APP_OPS_COMMAND`, without a shell. Sockets and processes are then null, which means unknown. Do not treat that as none.
- `RootShell` is the only place that runs `su`, with commands written in this repository, and one backoff for all of them.
- It sends findings about apps that did not come with the phone, not what it read. Process arguments are dropped while parsing, and connections stay in memory for the app's page.
- `Heartbeat` reports a gap of 30 minutes or more when the service starts. Stop is recorded first, so it is not blamed on Android.

## What this app is not

Do not recommend Hilt, Clean Architecture layers, Retrofit, OkHttp, Firebase, or a second networking stack. UI changes stay in the existing Compose tabs (`Status`, `Events`, `Apps`, `Permissions`, `Settings`), `MainViewModel`, `AppsViewModel` and `NetworkViewModel`. The bottom bar is full, so a new screen opens from `Status`.

Apart from the buttons for app control, domain recording, deep monitoring and organization policy, the app screens only read. `InstalledApps` and `PostureCollector.currentFindings` never enqueue an event.
