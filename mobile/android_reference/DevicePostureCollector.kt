// REFERENCE SKETCH (not compiled or tested here). Collects device-posture values ONLY through official
// Android APIs and posts them to POST /api/scan/device with "source":"android_agent".
// It never reads message content, passwords, files or other apps' data, and requests no dangerous permissions.
package com.example.vipshield

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.time.LocalDate
import java.time.temporal.ChronoUnit

data class DevicePosture(
    val screenLock: String, val osPatchAgeDays: Int?, val encryption: Boolean,
    val unknownSources: Boolean, val rooted: Boolean, val sideloadedApps: Int, val riskyPermissionApps: Int
)

class DevicePostureCollector(private val ctx: Context) {
    fun collect(): DevicePosture {
        val km = ctx.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val lock = if (km.isDeviceSecure) "strong_pin_or_password" else "none" // quality detail needs device-owner APIs
        val patchAge = runCatching {
            ChronoUnit.DAYS.between(LocalDate.parse(Build.VERSION.SECURITY_PATCH), LocalDate.now()).toInt()
        }.getOrNull()
        val encrypted = dpm.storageEncryptionStatus == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
            dpm.storageEncryptionStatus == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER
        val pm = ctx.packageManager
        val installed = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        val sideloaded = installed.count {
            val src = if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(it.packageName).installingPackageName
                      else @Suppress("DEPRECATION") pm.getInstallerPackageName(it.packageName)
            src == null && (it.applicationInfo?.flags ?: 0) and android.content.pm.ApplicationInfo.FLAG_SYSTEM == 0
        }
        val sensitive = setOf("android.permission.READ_SMS", "android.permission.RECORD_AUDIO",
            "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW")
        val risky = installed.count { p -> p.requestedPermissions?.any { it in sensitive } == true &&
            (p.applicationInfo?.flags ?: 0) and android.content.pm.ApplicationInfo.FLAG_SYSTEM == 0 }
        // 'unknownSources' = pm.canRequestPackageInstalls() per app; 'rooted' needs Play Integrity API (server-verified).
        return DevicePosture(lock, patchAge, encrypted, unknownSources = false, rooted = false,
            sideloadedApps = sideloaded, riskyPermissionApps = risky)
    }
}
// Needs QUERY_ALL_PACKAGES (Play policy review) or a <queries> declaration; document the justification for store review.
