# Building & Validating the SoSC UDCA v1.1 Android Agent (Signed APK & AAB)

This directory contains the complete native Kotlin/Gradle Android application for **SoSC UDCA v1.1** with expanded Android hardware capability inspection, Stage 5 unified hardware resource arbitration (`AndroidResourceArbitrator`), and an embedded LAN UDCA v1.1 peer node (`port 7474`).

## Included Hardware Capabilities (All Graceful-Degradation Safe)
- **Radios & Networking**: Wi-Fi, Wi-Fi Direct, Wi-Fi Aware, LAN mDNS multicast, Cellular/Telephony, Bluetooth Classic, Bluetooth LE GATT, NFC, Ultra-Wideband (UWB).
- **Wired Buses**: USB Host (OTG) & USB Accessory enumeration (`usb_device_filter.xml`) with serialized priority wait-queue arbitration.
- **Sensors & Media**: IMU/Environmental/Body sensors (`SensorManager`), GNSS/GPS, Camera2, Microphone, Haptics.
- **Cryptography**: Persistent Ed25519 identity (`udca:node:<24-hex-sha256>`) persisted in app-private storage across restarts, wire-compatible with SoSC Core + Android StrongBox Keystore detection.

## Option 1 — Automated Signed Release Pipeline via GitHub Actions (No Local SDK Needed)
The workflow `.github/workflows/build-android-apk.yml` executes:
1. `gradle testDebugUnitTest` (Stage 5 unified arbitration, cross-node duplicate-ownership prevention, permission revocation cleanup, and canonical JSON signing tests).
2. `gradle assembleDebug assembleRelease bundleRelease` producing:
   - `sosc-udca-agent-debug.apk` (development testing)
   - `sosc-udca-agent-release.apk` (signed release APK for direct installation)
   - `sosc-udca-agent-release.aab` (signed Android App Bundle for distribution)
3. Signature verification via `apksigner verify --verbose --print-certs` and `jarsigner -verify`, plus `SHA256SUMS.txt` and `build-provenance.json`.

### Configuring Production Release Signing Secrets (Never Commit Keystores)
In your GitHub repository -> **Settings** -> **Secrets and variables** -> **Actions**, add:
- `ANDROID_KEYSTORE_BASE64`: Base64-encoded PKCS12/JKS keystore (`base64 -w 0 release.p12`)
- `ANDROID_KEYSTORE_PASSWORD`: Keystore password
- `ANDROID_KEY_ALIAS`: Signing key alias
- `ANDROID_KEY_PASSWORD`: Signing key password

*(If secrets are not yet configured, CI generates an explicit ephemeral self-signed keystore labeled `ci_ephemeral_self_signed` in `build-provenance.json` so you can verify signed builds immediately without leaking any credentials.)*

## Option 2 — Build & Sign Locally with Android Studio or Gradle
Requirements: JDK 17, Android SDK Platform 35, Gradle 8.10+.

```bash
cd android-agent

# 1. Run JVM validation unit tests
gradle testDebugUnitTest

# 2. Export release signing credentials via environment variables (never hardcode)
export SOSC_KEYSTORE_PATH="/secure/path/to/sosc-release.p12"
export SOSC_KEYSTORE_PASSWORD="your-keystore-password"
export SOSC_KEY_ALIAS="sosc-release"
export SOSC_KEY_PASSWORD="your-key-password"

# 3. Build Debug APK, Signed Release APK, and Signed Release AAB
gradle assembleDebug assembleRelease bundleRelease

# 4. Verify cryptographic signatures
apksigner verify --verbose --print-certs app/build/outputs/apk/release/app-release.apk
jarsigner -verify -verbose -certs app/build/outputs/bundle/release/app-release.aab
```

Install onto a physical Android device:
```bash
adb install -r app/build/outputs/apk/release/app-release.apk
```

## Physical Hardware Validation Checklist (Stage 6)
Before declaring production release readiness on physical hardware, validate on real Android devices:
1. **Persistent Identity**: Launch app, record `udca:node:...` ID, force-stop and relaunch — confirm identical Ed25519 `nodeId`.
2. **Multi-Device LAN Federation**: Start SoSC with `SOSC_ALLOW_PRIVATE_LAN_FEDERATION=true` and install on 2+ physical phones on the same Wi-Fi; probe each `http://<phone-ip>:7474` and verify Ed25519 signatures and live state sync.
3. **Connectivity Loss & Recovery**: Toggle Airplane Mode on one phone, verify SoSC marks peer stale/reclaims expired leases, then reconnect and verify signed state resynchronization.
4. **Permission Revocation**: Revoke Bluetooth/Location/Camera permissions in Android Settings while running — confirm `HardwareCapabilityInspector` degrades cleanly without crashing and stops advertising revoked capabilities.
5. **Resource Conflicts**: Request concurrent `usb.host.otg` (serialized), `media.camera` (exclusive_reject), and `sensor.array` (shared) leases via `/api/v1/android/leases` and cross-node `/api/v1/udca/federation/sync-state`.
