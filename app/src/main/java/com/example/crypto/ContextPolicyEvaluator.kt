package com.example.crypto

import java.util.Calendar
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.sqrt

data class EnvironmentalPolicy(
    val enabled: Boolean = false,
    val trustedWifiSsid: String = "",
    val allowedRegion: String = "",
    val timeWindowStartHour: Int = 0,
    val timeWindowEndHour: Int = 23,
    val geofenceEnabled: Boolean = false,
    val geofenceLat: Double = 0.0,
    val geofenceLng: Double = 0.0,
    val geofenceRadiusMeters: Int = 1000
)

data class EnvironmentalSnapshot(
    val currentHourOfDay: Int = Calendar.getInstance().get(Calendar.HOUR_OF_DAY),
    val currentWifiSsid: String? = null,
    val currentRegionCode: String? = null,
    val currentLat: Double? = null,
    val currentLng: Double? = null,
    val deviceRevoked: Boolean = false,
    val fallbackSecretVerified: Boolean = false
)

data class PolicyEvaluationResult(
    val authorized: Boolean,
    val usedFallback: Boolean = false,
    val reasons: List<String> = emptyList()
)

/**
 * Evaluates opt-in environmental & geographic authorization policies.
 *
 * SECURITY INVARIANT: Environmental signals (GPS, Wi-Fi SSID, time, region) are strictly
 * authorization gates and are NEVER used as cryptographic entropy or key derivation material.
 * When location/network telemetry is unavailable, legitimate users can satisfy an independent
 * cryptographic fallback secret.
 */
object ContextPolicyEvaluator {
    fun evaluate(
        policy: EnvironmentalPolicy,
        snapshot: EnvironmentalSnapshot
    ): PolicyEvaluationResult {
        if (snapshot.deviceRevoked) {
            return PolicyEvaluationResult(
                authorized = false,
                reasons = listOf("This device has been revoked and is not authorized to decrypt.")
            )
        }
        if (!policy.enabled) {
            return PolicyEvaluationResult(authorized = true)
        }

        val failures = mutableListOf<String>()
        var telemetryUnavailable = false

        // 1. Time window check
        val inTimeWindow = if (policy.timeWindowStartHour <= policy.timeWindowEndHour) {
            snapshot.currentHourOfDay in policy.timeWindowStartHour..policy.timeWindowEndHour
        } else {
            snapshot.currentHourOfDay >= policy.timeWindowStartHour ||
                snapshot.currentHourOfDay <= policy.timeWindowEndHour
        }
        if (!inTimeWindow) {
            failures += "Outside authorized access hours (${policy.timeWindowStartHour}:00–${policy.timeWindowEndHour}:59)."
        }

        // 2. Trusted Wi-Fi network check (optional)
        if (policy.trustedWifiSsid.isNotBlank()) {
            val ssid = snapshot.currentWifiSsid?.trim('"')
            if (ssid.isNullOrBlank()) {
                telemetryUnavailable = true
                failures += "Trusted Wi-Fi '${policy.trustedWifiSsid}' unavailable."
            } else if (!ssid.equals(policy.trustedWifiSsid, ignoreCase = true)) {
                failures += "Not connected to trusted Wi-Fi '${policy.trustedWifiSsid}'."
            }
        }

        // 3. Allowed region check (optional)
        if (policy.allowedRegion.isNotBlank()) {
            val region = snapshot.currentRegionCode
            if (region.isNullOrBlank()) {
                telemetryUnavailable = true
                failures += "Region verification unavailable."
            } else if (!region.equals(policy.allowedRegion, ignoreCase = true)) {
                failures += "Region '$region' does not match authorized region '${policy.allowedRegion}'."
            }
        }

        // 4. Opt-in Geofence check (optional)
        if (policy.geofenceEnabled && policy.geofenceRadiusMeters > 0) {
            val lat = snapshot.currentLat
            val lng = snapshot.currentLng
            if (lat == null || lng == null) {
                telemetryUnavailable = true
                failures += "GPS location unavailable for geofence verification."
            } else {
                val dist = haversineMeters(lat, lng, policy.geofenceLat, policy.geofenceLng)
                if (dist > policy.geofenceRadiusMeters) {
                    failures += "Outside authorized geofence (${dist.toInt()}m away; limit ${policy.geofenceRadiusMeters}m)."
                }
            }
        }

        if (failures.isEmpty()) {
            return PolicyEvaluationResult(authorized = true)
        }

        // Secure fallback for legitimate users when environmental telemetry is unavailable
        if (telemetryUnavailable && snapshot.fallbackSecretVerified) {
            return PolicyEvaluationResult(
                authorized = true,
                usedFallback = true,
                reasons = listOf("Environmental telemetry unavailable; authorized via verified independent cryptographic secret.")
            )
        }

        return PolicyEvaluationResult(authorized = false, reasons = failures)
    }

    fun summarize(policy: EnvironmentalPolicy): String {
        if (!policy.enabled) return ""
        val parts = mutableListOf<String>()
        parts += "hours=${policy.timeWindowStartHour}-${policy.timeWindowEndHour}"
        if (policy.trustedWifiSsid.isNotBlank()) parts += "wifi=restricted"
        if (policy.allowedRegion.isNotBlank()) parts += "region=${policy.allowedRegion}"
        if (policy.geofenceEnabled) parts += "geofence=${policy.geofenceRadiusMeters}m"
        return parts.joinToString(";")
    }

    internal fun haversineMeters(lat1: Double, lon1: Double, lat2: Double, lon2: Double): Double {
        val r = 6371000.0
        val dLat = Math.toRadians(lat2 - lat1)
        val dLon = Math.toRadians(lon2 - lon1)
        val a = sin(dLat / 2) * sin(dLat / 2) +
            cos(Math.toRadians(lat1)) * cos(Math.toRadians(lat2)) *
            sin(dLon / 2) * sin(dLon / 2)
        val c = 2 * atan2(sqrt(a), sqrt(1 - a))
        return r * c
    }
}
