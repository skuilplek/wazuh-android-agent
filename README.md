# Wazuh Android Agent

A native Kotlin agent for Android phones. Root is not required. It enrolls with a Wazuh manager
through `wazuh-authd` (TLS, port 1515), then speaks the regular agent protocol to
`wazuh-remoted` (AES, port 1514), so the phone shows up in the dashboard as a normal
active agent.

It reports:

- **Posture**: screen lock, encryption, patch age, developer options, USB and wireless
  debugging, root and emulator indicators, verified boot, and device admin, accessibility
  and notification-listener apps.
- **Apps**: installs, updates and removals, with the installer, sideload flag, granted
  dangerous permissions, and the signer SHA-256. A new or updated app, and the first
  inventory, also include the APK SHA-256. Later reconciles do not hash unchanged apps.
- **Permissions**: an app that gains or loses a dangerous permission, found within about 15
  minutes, and apps with a risky combination of access, such as a sideloaded app that can control
  the screen or read messages. System apps are never called risky.
- **Network**: changes in transport, VPN, addresses, DNS and Wi-Fi security. The Wi-Fi name
  is only included if you grant location permission.
- **Unusual uploads**: with Usage Access, an app that sent 50 MB or more in 24 hours while it was
  not on screen, and at least three times what it sends on an average day. Apps that came with the
  phone are left out. An app is reported at most once a day.
- **Domains** (off until you turn it on, Android 10 and newer): which app looks up which domain,
  without Device Owner. See [Recording domains](#recording-domains-optional).
- **Failed unlocks**: each wrong PIN, pattern or password, if you turn on the agent's device
  admin. The manager alerts on 5 failures within 5 minutes.
- **Capabilities**: what the agent can and cannot see on this phone (device admin, Device
  Owner, location, Usage Access, battery exemption), sent with each posture report and shown in the app.
- **Security and network logs** (Device Owner phones only): ADB shell commands, CA
  certificate installs, logging stopped, storage mounts, Bluetooth connections, keystore
  keys, backup changes, package installs the broadcast missed, an APK hash when it changes,
  and DNS lookups and connections per app. See [Device Owner mode](#device-owner-mode-optional).
- **Processes and memory**: RAM and swap every 15 minutes. On a rooted phone, the processes
  using the most memory. Otherwise, with Usage Access, the foreground app, recent apps and
  foreground services on Android 10 and newer. Usage Access does not include memory per app.
- **Deep monitoring** (off by default, needs a one-time ADB command, root or Shizuku): apps that use the microphone,
  camera, location, clipboard or screen in the background, special access, open ports and unusual
  programs. See [Deep monitoring](#deep-monitoring-optional).
- **Monitoring gaps**: when the agent was not running for 30 minutes or more, how long, and whether
  the phone was off, Android ended the app or someone stopped it.
- **Agent log**: the app's own errors and crashes.

Events are queued in a local database until the manager confirms them. The manager only acks
keepalives, so after sending events the agent sends one early, at most every 10 seconds.
Events sent but not confirmed when the connection drops are sent again, so the manager can
receive an event twice. The queue holds 20,000 events. When it is full the oldest are dropped
and the agent log says how many (rule 100271). The **Events** tab in the
app keeps the last 30 days, up to 20,000 events, on the phone. It says in plain words what
happened and whether each event was sent, groups repeats, and shows the full JSON on tap, with
search, a filter per event type and a pause button. Clearing it does not touch the upload queue.

The **Apps** tab lists installed apps by source, sideloaded first. Each app shows its sensitive
permissions and saved events, and a profile with its signing certificate, other apps from the
same signer, and its components. The **Permissions** tab lists which apps hold the location,
camera, messages, accessibility and other access. Android does not show other apps' "draw over
apps" or "install unknown apps" setting. With deep monitoring on, an app's own page lists them. **Network**, opened from the
Status tab, shows what each app sent and received and, if you record them, the domains it looked
up. These screens only read; they send nothing to the manager.

**Changes made**, also opened from the Status tab, lists every app that is suspended or hidden, the
organization policy and domain recording, each with its undo. On a Device Owner phone, an app's own
screen can suspend, hide or uninstall it. The manager is told each time (rule 100277). What the
manager suspended or hid can only be undone by the manager, and apps that came with the phone can
only be changed by the manager.

**Export logs** in Settings saves the events, apps, recorded domains and traffic as CSV files in one
ZIP, in a place you choose. The file is not encrypted.

## Screenshots

Taken on an Android 15 emulator. The app follows the phone's light or dark mode.

| Status | Events | Apps |
| --- | --- | --- |
| <img src="docs/images/status.png" alt="Status tab: connection, queue and what needs attention" width="220"> | <img src="docs/images/events.png" alt="Events tab: saved events and whether each was sent" width="220"> | <img src="docs/images/apps.png" alt="Apps tab: installed apps by source" width="220"> |

| App | App profile | Settings |
| --- | --- | --- |
| <img src="docs/images/app-detail.png" alt="App screen: installation details and sensitive permissions" width="220"> | <img src="docs/images/app-profile.png" alt="App profile: signing certificate and components" width="220"> | <img src="docs/images/settings.png" alt="Settings tab: manager connection and enrollment" width="220"> |

<img src="docs/images/status-dark.png" alt="Status tab in dark mode" width="220">

## Layout

- `protocol/`: pure Kotlin/JVM implementation of enrollment, key derivation, the message
  codec, framing and the agent session. It has unit tests with vectors that were built
  independently from the Wazuh C sources.
- `app/`: the Android app (Compose UI, foreground service, collectors, Room queue,
  encrypted key storage).
- `manager/`: rules, optional app and domain lists, adb test scenarios and setup notes for
  the Wazuh manager. See [manager/README.md](manager/README.md).
- `provisioning/`: an example QR code payload for Device Owner setup.

## Build

Requirements: JDK 17 and the Android SDK (platform 35).

```sh
brew install openjdk@17
brew install --cask android-commandlinetools
export JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools
sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0"
echo "sdk.dir=$ANDROID_HOME" > local.properties

./gradlew :protocol:test          # protocol unit tests
./build_app.sh                    # debug APK
./build_app.sh --create-key       # release signing key, once
./build_app.sh --release          # release APK, tag v<versionName>, GitHub Release
```

`./build_app.sh` runs `assembleDebug`. The APK is
`app/build/outputs/apk/debug/wazuh-agent-<version>-debug.apk`.
`./build_app.sh --release` runs `assembleRelease` for the `versionName` already in
`app/build.gradle.kts`. It refuses a detached HEAD, a dirty tree, or an existing
`v<versionName>` tag, pushes the current branch, and publishes a GitHub Release of
that commit. The release includes `wazuh-agent-<versionName>-release.apk` and
`wazuh-agent-release.apk`. The install page and the QR payload use
`https://github.com/skuilplek/wazuh-android-agent/releases/latest/download/wazuh-agent-release.apk`.

Release APKs are signed with your own key. `--create-key` puts it in
`~/.wazuh-agent/release.p12`, outside the repository, and asks for a password. `--release` asks
for that password and prints the certificate checksum for the QR payload. Set
`RELEASE_KEYSTORE` to keep the key elsewhere. **Back up the file and the password.** Android only
installs updates signed with the same key, so without them installed phones cannot be updated and
Device Owner phones need a factory reset. Running `assembleRelease` without the key, as CI does,
builds an unsigned APK. A phone with an older build signed with the debug key has to uninstall it
first.

To sign with a key you already have, or from CI, set these environment variables. They work with
`./build_app.sh --release` and with `./gradlew :app:assembleRelease`:

| Variable | Value |
|---|---|
| `RELEASE_KEYSTORE` | path to the keystore |
| `RELEASE_KEYSTORE_PASSWORD` | keystore password |
| `RELEASE_KEY_ALIAS` | key alias, `wazuh-agent` if not set |
| `RELEASE_KEY_PASSWORD` | key password, the keystore password if not set |

If any of them is set, `assembleRelease` needs the first two and fails with the name of the missing
one, so a typo in one name does not quietly produce an unsigned APK. Debug builds ignore them.

## Install on the phone

1. On the phone, enable **Developer options > USB debugging** and connect it by USB.
2. Run `$ANDROID_HOME/platform-tools/adb install -r app/build/outputs/apk/debug/wazuh-agent-*-debug.apk`.
3. Open **Wazuh Agent**. It opens on the **Settings** tab until the phone is enrolled. Enter
   the manager address, add the enrollment password if the manager uses one, then tap
   **Enroll**. To check the manager on the first enrollment too, also enter the SHA-256 of its
   certificate, from `openssl x509 -in /var/ossec/etc/sslmanager.cert -noout -fingerprint -sha256`
   (the part after `=`). Without it the app trusts the first certificate it sees. The password is deleted from the phone once it is enrolled, so type it again to
   re-enroll.
4. Allow the notification, and allow the app to run unrestricted in the background so
   Android does not kill the connection. While the agent is running it holds a wake lock
   so the session stays up with the screen off. **Run unrestricted in background** is still
   required on phones that kill foreground services anyway. On Android 12, also allow
   **Alarms and reminders** if the Status tab asks, so the agent can restart itself.
   The **Status** tab lists
   anything still missing under **Needs attention**, along with failing posture checks such as
   USB debugging or an old security patch.
5. Optionally, tap **Allow** next to **Device admin** to report failed unlock attempts. The
   admin only uses the "watch login" policy: it cannot lock, wipe or change the phone. If it
   is turned off later, the manager gets an alert (rule 100265).
6. To report which apps are in the foreground and unusual uploads, tap **Allow** next to **App activity
   (running apps and traffic)**. Android opens the Usage Access screen; turn the app on there. With
   adb, either of these works:
   `adb shell appops set com.wazuh_mobile_client.android GET_USAGE_STATS allow` or
   `adb shell pm grant com.wazuh_mobile_client.android android.permission.PACKAGE_USAGE_STATS`.
   On a rooted phone the process list comes from `ps` instead, including memory per
   process. Allow the app in the root manager first. Magisk shows a prompt the first time
   and the agent waits 20 seconds for an answer. KernelSU shows nothing until the app is
   allowed there. If a prompt was shown and denied or left to expire, the agent tries again
   after an hour. A denial the root manager has saved is retried once a day.

The app pins the manager's enrollment certificate the first time it enrolls. Later
enrollments to the same host must present the same certificate.

There are two versions:

- **App version** (`versionName`+`versionCode` in `app/build.gradle.kts`, for example
  `0.2.0+2`). It is shown in the app, sent in every event as `android.app_version`, and
  sent as the agent label `agent.app_version`. Bump it for each build you install.
- **Wazuh protocol version**, which the app negotiates at enrollment. It picks the newest
  version the manager accepts, because Wazuh rejects agents that are newer than the manager.

Once enrolled, you can turn USB debugging off again. The agent reports it as a posture
finding while it is on.

## Device Owner mode (optional)

On a phone dedicated to the agent, you can make it the Device Owner. The agent then turns on
Android's security log and network log. It sets no other policy unless you turn on
**Organization policy** in Settings, or set `org_policy` to `true` in the QR extras. That
blocks sideloading, installs system updates when they are published, and requires a medium
screen lock. This needs a factory-reset phone with no Google or other accounts added.

The manager can ask a Device Owner phone to suspend, hide, clear, or uninstall an app, lock
the phone, or report its location for that command only. A wipe runs only when the command's
extra arguments include `confirm-wipe`. The phone ignores every other active-response
command, and a device admin that is not Device Owner cannot run any of them.

With adb, after installing the app on the freshly reset phone:

```sh
adb shell dpm set-device-owner com.wazuh_mobile_client.android/io.github.hannescoetzee.wazuhagent.admin.DeviceOwnerReceiver
```

`DeviceOwnerReceiver` has the lock and wipe policies those commands need. The device admin
offered on personal phones does not. A phone made Device Owner with the older
`AgentDeviceAdminReceiver` cannot be locked or wiped until it is factory-reset and set up again.

Then open the app and enroll as usual. The **Capabilities** card shows whether the security
and network logs are on. Android delivers both logs in batches, often an hour or more apart,
so these events arrive late. DNS lookups and connections are grouped per app and
destination in each batch.

To remove Device Owner, factory-reset the phone.

### QR provisioning

Instead of adb, a factory-reset phone can be set up from a QR code. It downloads the app, makes
it Device Owner and enrolls with the manager without anyone typing the settings.

1. The phone downloads the latest release. `PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION`
   in the example payload is already
   `https://github.com/skuilplek/wazuh-android-agent/releases/latest/download/wazuh-agent-release.apk`.
   You do not host the APK yourself.
2. Copy [`provisioning/qr_payload.example.json`](provisioning/qr_payload.example.json) and
   fill in:
   - `PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM`: the SHA-256 of the signing certificate
     of that downloaded APK, not of a build on your computer, base64url-encoded. The checksum
     stays valid for later releases only while they are signed with the same key.
     ```sh
     curl -fsSL -o wazuh-agent-release.apk \
       https://github.com/skuilplek/wazuh-android-agent/releases/latest/download/wazuh-agent-release.apk
     apksigner verify --print-certs wazuh-agent-release.apk | grep 'SHA-256' | head -1 | awk '{print $NF}' \
       | xxd -r -p | base64 | tr '+/' '-_' | tr -d '='
     ```
   - The admin extras: `manager_host`, `enroll_port`, `agent_port`, `enrollment_password`,
     `groups`, and optionally `agent_name`, `keepalive_seconds`, and `org_policy` (`true` to
     turn on the organization policy above).
   - `manager_cert_sha256`: the SHA-256 of the manager's authd certificate, so the first
     enrollment is pinned instead of trusting whatever certificate it sees. Get it with
     `openssl x509 -in /var/ossec/etc/sslmanager.cert -noout -fingerprint -sha256`.
     Remove the key to trust the first certificate instead.
3. Turn the JSON into a QR code (for example `qrencode -o payload.png < payload.json`).
4. On the phone's welcome screen, tap six times to open the QR reader and scan the code.

If enrollment fails during setup (for example, the manager is not reachable yet), the
settings, password and pinned certificate are kept and you can tap **Enroll** in the app later.
The app does not show the password, uses it only for that manager address, and deletes it after
enrolling. A
manager with a different certificate is refused. If `manager_cert_sha256` is not a valid
SHA-256, none of the settings are used.

## Replayed manager messages

The agent remembers the newest message counter it received and drops older messages, so a
recorded command cannot be run again. If the manager is reinstalled or restored from an older
backup, its counter goes back and the phone reports that it rejected an old message. Re-enroll
the phone to fix it. Cluster nodes each keep their own counter, so point the phone at one node,
not at a load balancer.

## Live protocol test (optional)

This enrolls a throwaway agent against a real manager:

```sh
WAZUH_MANAGER=192.168.1.10 WAZUH_PASSWORD=secret ./gradlew :protocol:test --tests '*LiveManagerTest*'
```

## Recording domains (optional)

Open **Network** on the Status tab and turn on **Record domains**. The agent then sets up a VPN
that stays on the phone and carries only DNS lookups. Each lookup goes on to the network's own DNS
servers unchanged, and all other traffic goes out as before without passing through the agent.

- The domains stay on the phone for 30 days, unless you also turn on **Send to the manager**. Then
  they are sent as `network_log` events, so the domain rules (100256 and 100291) apply to them.
  Domains show a lot about what someone does with their phone, so tell the user first.
- Android allows one VPN at a time. Turning this on disconnects another VPN app, and starting
  another VPN turns this off.
- Lookups are missed when Private DNS is set to a named provider, and from apps that do their own
  encrypted DNS, as some browsers do.
- Device Owner phones do not need this. Their network log already has the domains.

## Deep monitoring (optional)

Android hides from an app what other apps do. With a permission granted once over ADB, with root, or
with the [Shizuku](https://shizuku.rikka.app/) app, the agent can read it. Turn it on under **Deep
monitoring** in Settings. It is off until then, and the manager cannot turn it on.

- **Permission**: works without root and keeps working after a restart. The app shows this command to
  run once on a computer, with USB debugging on. Turn USB debugging off again afterwards.

  ```sh
  adb shell "pm grant com.wazuh_mobile_client.android android.permission.DUMP && pm grant com.wazuh_mobile_client.android android.permission.PACKAGE_USAGE_STATS"
  ```

  It covers sensor use and special access, not open ports or unusual programs. The second permission
  is Usage Access, so it also turns on app activity and upload alerts. Run the command again if the
  app was uninstalled. Some manufacturers block it.
- **Root**: the root manager asks once whether to allow it.
- **Shizuku**: start Shizuku first, then allow the agent in the question it shows. On a phone
  without root, Shizuku has to be started again after every restart of the phone.

About every 15 minutes the agent reads Android's record of app operations (`dumpsys appops`) and, with
root or Shizuku, the TCP socket tables and the process list. It changes nothing and sends only what stands out, about
apps that did not come with the phone:

| Event | When |
|-------|------|
| `sensitive_access` | An app used the microphone, camera, location or clipboard while it was not open, captured the screen, or was refused at 3 checks in a day. Each at most once a day |
| `permission_change` | An app may now draw over other apps, install apps, read all files, change system settings or see which apps are used, or no longer may |
| `open_port` (root or Shizuku) | An app started to accept connections from the network |
| `suspicious_process` (root or Shizuku) | An app runs a shell or network tool, or a program runs from user storage. Only the program's name is sent, not its arguments |

What it does not see:

- Android keeps only the latest use of each kind, and very short processes and connections come and
  go between two checks. This finds patterns, not every use.
- An app with system rights, or root of its own, can hide from it.
- Older Android versions write the record of app operations in another form. There, the other checks
  still work. Sensor use was tested on Android 15.

An app's page also shows its connections at the last check. Those stay on the phone.

## Limitations

Without root, the agent cannot read the system logcat, monitor system file integrity, or
see other apps' data. The per-process list and memory per process need root. Without root
and without Usage Access, only system RAM and swap are reported. Security log and network
log events need Device Owner mode, which needs a factory-reset phone. Failed unlocks are only reported while the agent's device
admin is on. Remote upgrades (WPK) and remote configuration queries are not supported.
Active response is limited to the Device Owner commands above. Some OEM builds kill background services aggressively even with
the battery exemption. On those phones, also allow-list the app in the vendor's battery
settings.
