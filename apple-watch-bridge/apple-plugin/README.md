# AWC Apple Services

This APK contains the optional Apple Account, developer signing, Watch installation,
escrow recovery and iCloud Keychain flows.

Build the plugin from `apple-watch-bridge` with
`./gradlew -PwithApplePlugin=true :apple-plugin:assembleDebug`. It uses the shared
Android signing configuration. Bridge, Companion and the plugin must use the same
signing key. The plugin currently builds for ARM64.

Prepare Apple Account by importing the matching CoreADI image from your own iTunes
12.8.3 installer. Open **My Watch → Apple Account → Import CoreADI**. The plugin
checks the pinned image digest before saving it in private storage. The Android
ADI backend obtains its libraries at runtime from the source recorded in
`src/main/assets/adi-libraries.json`.

The plugin APK includes `libadi_core.so` from [mac-apple-proof](mac-apple-proof/README.md)
under GPL-2.0-only and `libawc_watch_app_signer.so` from
[watch-app-signer](watch-app-signer/README.txt) under LGPL-2.1-or-later. Their source,
license texts, dependency notices and build inputs live alongside this APK
module. The shipped assets contain the native library notices. The main Bridge APK
includes the shared IDS IPC contract and remains independently buildable.
