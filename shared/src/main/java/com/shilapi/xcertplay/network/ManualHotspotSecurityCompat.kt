package com.shilapi.xcertplay.network

import com.shilapi.xcertplay.transport.Iap2WirelessSecurity

/**
 * Compatibility fallback for built-in car hotspots configured as WPA2/WPA3 Transition
 * (`WPA3_TRANSITION`).
 *
 * Some head-unit Wi-Fi drivers or iOS versions fail to join automatically when `0x5703`/`0x4301`
 * advertises `WPA3_TRANSITION (3)`, even though the same transition-mode AP accepts `WPA_WPA2 (2)`
 * (just as [ExistingWifiManager] advertises for WPA2/WPA3 mixed routers).
 *
 * The first attempt always honors the configured `WPA3_TRANSITION`. Only after an attempt sends
 * CarPlay StartSession (`0x4301`) and fails without a single AirPlay TCP connection does the next
 * retry switch to `WPA_WPA2` for that hotspot SSID; if `WPA_WPA2` also fails without TCP, it
 * alternates back so neither mode gets permanently stuck.
 */
object ManualHotspotSecurityCompat {
    private val lock = Any()
    private var wpa2FallbackSsid: String? = null

    fun effectiveSecurity(
        backend: WirelessHotspotBackend,
        ssid: String,
        configured: Iap2WirelessSecurity,
    ): Iap2WirelessSecurity {
        if (backend != WirelessHotspotBackend.MANUAL_HOTSPOT ||
            configured != Iap2WirelessSecurity.WPA3_TRANSITION
        ) {
            return configured
        }
        return synchronized(lock) {
            if (wpa2FallbackSsid == ssid) Iap2WirelessSecurity.WPA_WPA2 else configured
        }
    }

    /**
     * Records a failed attempt where `0x4301` was sent over iAP2 but no AirPlay TCP connection
     * ever arrived. Returns the security mode the next retry will use when it changed, or `null`
     * when no fallback applies.
     */
    fun noteStartSessionWithoutTcp(
        backend: WirelessHotspotBackend,
        ssid: String,
        configured: Iap2WirelessSecurity,
        used: Iap2WirelessSecurity,
    ): Iap2WirelessSecurity? {
        if (backend != WirelessHotspotBackend.MANUAL_HOTSPOT ||
            configured != Iap2WirelessSecurity.WPA3_TRANSITION
        ) {
            return null
        }
        return synchronized(lock) {
            if (used == Iap2WirelessSecurity.WPA3_TRANSITION) {
                wpa2FallbackSsid = ssid
                Iap2WirelessSecurity.WPA_WPA2
            } else if (used == Iap2WirelessSecurity.WPA_WPA2 && wpa2FallbackSsid == ssid) {
                wpa2FallbackSsid = null
                Iap2WirelessSecurity.WPA3_TRANSITION
            } else {
                null
            }
        }
    }

    /** Keeps a proven working security choice across reconnects in the current app process. */
    fun noteTcpAccepted(
        backend: WirelessHotspotBackend,
        ssid: String,
        used: Iap2WirelessSecurity,
    ) {
        if (backend != WirelessHotspotBackend.MANUAL_HOTSPOT) return
        synchronized(lock) {
            when (used) {
                Iap2WirelessSecurity.WPA3_TRANSITION -> if (wpa2FallbackSsid == ssid) wpa2FallbackSsid = null
                Iap2WirelessSecurity.WPA_WPA2 -> Unit // keep fallback pinned if active for this SSID
                else -> Unit
            }
        }
    }

    internal fun reset() {
        synchronized(lock) { wpa2FallbackSsid = null }
    }
}
