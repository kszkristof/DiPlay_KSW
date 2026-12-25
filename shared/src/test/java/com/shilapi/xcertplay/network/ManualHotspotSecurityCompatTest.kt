package com.shilapi.xcertplay.network

import com.shilapi.xcertplay.transport.Iap2WirelessSecurity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class ManualHotspotSecurityCompatTest {
    @Before fun resetState() {
        ManualHotspotSecurityCompat.reset()
    }

    @Test fun fallsBackFromWpa3TransitionToWpa2AfterSilentStartSession() {
        val backend = WirelessHotspotBackend.MANUAL_HOTSPOT
        assertEquals(
            Iap2WirelessSecurity.WPA3_TRANSITION,
            ManualHotspotSecurityCompat.effectiveSecurity(backend, "CarAP", Iap2WirelessSecurity.WPA3_TRANSITION),
        )

        val next = ManualHotspotSecurityCompat.noteStartSessionWithoutTcp(
            backend = backend,
            ssid = "CarAP",
            configured = Iap2WirelessSecurity.WPA3_TRANSITION,
            used = Iap2WirelessSecurity.WPA3_TRANSITION,
        )
        assertEquals(Iap2WirelessSecurity.WPA_WPA2, next)
        assertEquals(
            Iap2WirelessSecurity.WPA_WPA2,
            ManualHotspotSecurityCompat.effectiveSecurity(backend, "CarAP", Iap2WirelessSecurity.WPA3_TRANSITION),
        )
        // Other SSIDs stay on WPA3_TRANSITION.
        assertEquals(
            Iap2WirelessSecurity.WPA3_TRANSITION,
            ManualHotspotSecurityCompat.effectiveSecurity(backend, "OtherAP", Iap2WirelessSecurity.WPA3_TRANSITION),
        )

        // Accepting TCP pins the working WPA_WPA2 choice across reconnects.
        ManualHotspotSecurityCompat.noteTcpAccepted(backend, "CarAP", Iap2WirelessSecurity.WPA_WPA2)
        assertEquals(
            Iap2WirelessSecurity.WPA_WPA2,
            ManualHotspotSecurityCompat.effectiveSecurity(backend, "CarAP", Iap2WirelessSecurity.WPA3_TRANSITION),
        )

        // If WPA_WPA2 later fails without TCP, alternate back to WPA3_TRANSITION.
        val back = ManualHotspotSecurityCompat.noteStartSessionWithoutTcp(
            backend = backend,
            ssid = "CarAP",
            configured = Iap2WirelessSecurity.WPA3_TRANSITION,
            used = Iap2WirelessSecurity.WPA_WPA2,
        )
        assertEquals(Iap2WirelessSecurity.WPA3_TRANSITION, back)
        assertEquals(
            Iap2WirelessSecurity.WPA3_TRANSITION,
            ManualHotspotSecurityCompat.effectiveSecurity(backend, "CarAP", Iap2WirelessSecurity.WPA3_TRANSITION),
        )
    }

    @Test fun ignoresNonTransitionModesAndOtherBackends() {
        for (security in listOf(Iap2WirelessSecurity.NONE, Iap2WirelessSecurity.WPA_WPA2, Iap2WirelessSecurity.WPA3_ONLY)) {
            assertNull(
                ManualHotspotSecurityCompat.noteStartSessionWithoutTcp(
                    WirelessHotspotBackend.MANUAL_HOTSPOT,
                    "CarAP",
                    security,
                    security,
                ),
            )
            assertEquals(
                security,
                ManualHotspotSecurityCompat.effectiveSecurity(WirelessHotspotBackend.MANUAL_HOTSPOT, "CarAP", security),
            )
        }
        assertNull(
            ManualHotspotSecurityCompat.noteStartSessionWithoutTcp(
                WirelessHotspotBackend.WIFI_P2P,
                "DIRECT-Car",
                Iap2WirelessSecurity.WPA3_TRANSITION,
                Iap2WirelessSecurity.WPA3_TRANSITION,
            ),
        )
    }
}
