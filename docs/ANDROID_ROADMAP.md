# Android Security Scanner: Roadmap

**Status:** the web app already accepts an Android-agent payload (`POST /api/scan/device`, `"source": "android_agent"`) and scores it. The native app itself is a planned phase; `mobile/android_reference/DevicePostureCollector.kt` is an uncompiled sketch of the collector.

## What the agent may read (official APIs only)
| Signal | API |
|---|---|
| Screen lock enabled | `KeyguardManager.isDeviceSecure` |
| Security patch age | `Build.VERSION.SECURITY_PATCH` |
| Storage encryption | `DevicePolicyManager.getStorageEncryptionStatus()` |
| Sideloaded apps | `PackageManager.getInstallSourceInfo()` (API 30+) / `getInstallerPackageName()` |
| Sensitive permissions per app | `PackageInfo.requestedPermissions` (+ `AppOpsManager` for granted state) |
| Root / tampering | Play Integrity API (verdict verified server-side) |

## What it must never do
Read SMS/notification content, passwords, files or other apps' data; use Accessibility Services for scanning; run in the background without a visible notification; collect anything without an on-screen consent screen.

## Phases
1. **PWA (done):** the web UI installs on Android from the browser (manifest + service worker).
2. **Thin native shell:** Kotlin + Jetpack Compose (or Flutter), login with the existing JWT API, manual checklist screen.
3. **Collector:** implement the table above, show the user exactly what will be sent before sending.
4. **Hardening:** certificate pinning, encrypted token storage (Keystore), Play Integrity, store-policy review (`QUERY_ALL_PACKAGES`).
5. **Push alerts:** replace in-app notifications with FCM.

## Acceptance tests
Posture JSON validates against `DeviceIn`; the app works with all permissions denied (falls back to manual); no network call before consent; token never logged.
