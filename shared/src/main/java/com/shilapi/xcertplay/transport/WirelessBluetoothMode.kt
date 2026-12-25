package com.shilapi.xcertplay.transport

/**
 * Selects how wireless CarPlay discovers and opens the initial iAP2 Bluetooth bootstrap link.
 *
 * Most head units expose a working Android [android.bluetooth.BluetoothAdapter] ([ANDROID_SYSTEM]).
 * KSW / Witstek automotive head units commonly route Bluetooth through an external MCU/UART chip
 * managed by the vendor `gocsdk` daemon rather than Android's built-in stack, leaving Android's
 * adapter off, empty, or unable to open RFCOMM sockets. The KSW and Wi-Fi-only options let the
 * driver choose a working backend on those head units without changing the default path.
 */
enum class WirelessBluetoothMode(val persistedValue: String) {
    /** Standard Android BluetoothAdapter + secure iAP2 RFCOMM UUID (upstream default). */
    ANDROID_SYSTEM("android_system"),

    /**
     * Automatically probes the KSW head unit via LocalAdb and tries GOCSDK socket, GOCSDK serial,
     * and Android BT compatibility fallback in order.
     */
    KSW_AUTO("ksw_auto"),

    /** KSW `gocsdk` control AT command + `/dev/socket/goc_spp` (or abstract `@goc_spp`) via ADB. */
    KSW_GOCSDK_SOCKET("ksw_gocsdk_socket"),

    /** KSW `gocsdk` serial node (`/dev/zj_bt_serial`, `/dev/rf_serial`, `/dev/goc_serial`) via ADB. */
    KSW_GOCSDK_SERIAL("ksw_gocsdk_serial"),

    /** Android Bluetooth with ADB auto-enable + insecure/reflection RFCOMM fallback. */
    ANDROID_COMPAT_RFCOMM("android_compat_rfcomm"),

    /** Skip Bluetooth completely and wait for an iPhone on the Wi-Fi hotspot / LAN via Bonjour. */
    WIFI_ONLY_NO_BLUETOOTH("wifi_only_no_bluetooth");

    /** True when Android's `BLUETOOTH_CONNECT` runtime permission is needed before starting. */
    val usesAndroidBluetoothPermissions: Boolean
        get() = this == ANDROID_SYSTEM || this == ANDROID_COMPAT_RFCOMM

    /** True when wireless startup uses a paired Bluetooth phone address. */
    val requiresPairedPhoneSelection: Boolean
        get() = this != WIFI_ONLY_NO_BLUETOOTH

    /** True when this mode talks to KSW's `gocsdk` daemon. */
    val usesKswGocsdk: Boolean
        get() = this == KSW_AUTO || this == KSW_GOCSDK_SOCKET || this == KSW_GOCSDK_SERIAL

    /** True when this mode uses the LocalAdb backend. */
    val usesAdbBackend: Boolean
        get() = this != ANDROID_SYSTEM && this != WIFI_ONLY_NO_BLUETOOTH

    companion object {
        fun fromPersisted(value: String?): WirelessBluetoothMode =
            entries.firstOrNull { it.persistedValue.equals(value, ignoreCase = true) }
                ?: ANDROID_SYSTEM
    }
}
