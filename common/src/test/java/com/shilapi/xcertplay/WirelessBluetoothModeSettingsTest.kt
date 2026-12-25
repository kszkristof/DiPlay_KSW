package com.shilapi.xcertplay

import android.Manifest
import android.content.Context
import android.os.Build
import com.shilapi.xcertplay.backup.SettingsBackupCodec
import com.shilapi.xcertplay.orchestration.WirelessHotspotMode
import com.shilapi.xcertplay.transport.WirelessBluetoothMode
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class WirelessBluetoothModeSettingsTest {
    private val context: Context get() = RuntimeEnvironment.getApplication()

    @After fun tearDown() {
        context.getSharedPreferences("xcertplay_airplay", Context.MODE_PRIVATE).edit().clear().commit()
    }

    @Test fun persistsWirelessBluetoothModeAndSerialPath() {
        assertEquals(WirelessBluetoothMode.ANDROID_SYSTEM, AirPlayPersistence.loadWirelessBluetoothMode(context))
        assertEquals("", AirPlayPersistence.loadKswBluetoothSerialPath(context))

        AirPlayPersistence.saveWirelessBluetoothMode(context, WirelessBluetoothMode.KSW_GOCSDK_SOCKET)
        AirPlayPersistence.saveKswBluetoothSerialPath(context, "  /dev/zj_bt_serial  ")

        assertEquals(WirelessBluetoothMode.KSW_GOCSDK_SOCKET, AirPlayPersistence.loadWirelessBluetoothMode(context))
        assertEquals("/dev/zj_bt_serial", AirPlayPersistence.loadKswBluetoothSerialPath(context))
    }

    @Test fun nonAndroidBluetoothModesDoNotRequireBluetoothConnectPermission() {
        val defaultPerms = WirelessPermissions.required(
            WirelessHotspotMode.MANUAL,
            Build.VERSION_CODES.TIRAMISU,
            WirelessBluetoothMode.ANDROID_SYSTEM,
        )
        assertTrue(Manifest.permission.BLUETOOTH_CONNECT in defaultPerms)
        assertTrue(Manifest.permission.NEARBY_WIFI_DEVICES in defaultPerms)

        for (mode in listOf(
            WirelessBluetoothMode.KSW_AUTO,
            WirelessBluetoothMode.KSW_GOCSDK_SOCKET,
            WirelessBluetoothMode.KSW_GOCSDK_SERIAL,
            WirelessBluetoothMode.WIFI_ONLY_NO_BLUETOOTH,
        )) {
            val perms = WirelessPermissions.required(WirelessHotspotMode.MANUAL, Build.VERSION_CODES.TIRAMISU, mode)
            assertFalse(mode.name, Manifest.permission.BLUETOOTH_CONNECT in perms)
            assertTrue(mode.name, Manifest.permission.NEARBY_WIFI_DEVICES in perms)
        }
    }

    @Test fun backupCodecExportsAndImportsKswBluetoothSettings() {
        AirPlayPersistence.saveWirelessBluetoothMode(context, WirelessBluetoothMode.KSW_GOCSDK_SERIAL)
        AirPlayPersistence.saveKswBluetoothSerialPath(context, "/dev/rf_serial")

        val exported = SettingsBackupCodec.export(context, "test")
        context.getSharedPreferences("xcertplay_airplay", Context.MODE_PRIVATE).edit().clear().commit()

        val outcome = SettingsBackupCodec.import(context, exported)
        assertFalse(outcome.invalid)
        assertEquals(WirelessBluetoothMode.KSW_GOCSDK_SERIAL, AirPlayPersistence.loadWirelessBluetoothMode(context))
        assertEquals("/dev/rf_serial", AirPlayPersistence.loadKswBluetoothSerialPath(context))
    }
}
