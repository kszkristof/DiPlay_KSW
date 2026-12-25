package com.shilapi.xcertplay.transport

import com.shilapi.xcertplay.adb.LocalAdb
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.util.Locale

/** A Bluetooth device discovered from KSW's `gocsdk` configuration, system settings, or Android BT. */
data class KswBluetoothDevice(
    val address: String,
    val name: String?,
    val source: String,
    val connected: Boolean = false,
)

/** Structured result of probing a KSW head unit's Bluetooth stack over LocalAdb. */
data class KswBluetoothProbeResult(
    val adbAccess: LocalAdb.Access,
    val uid: Int? = null,
    val gocsdkRunning: Boolean = false,
    val sppByUuidSupported: Boolean? = null,
    val dataSockets: List<String> = emptyList(),
    val serialNodes: List<String> = emptyList(),
    val localMac: String? = null,
    val devices: List<KswBluetoothDevice> = emptyList(),
    val androidBtEnabled: Boolean? = null,
    val detail: String? = null,
    val gocsdkBinaryPath: String? = null,
    val atCommands: List<String> = emptyList(),
    val btProcesses: List<String> = emptyList(),
    val otherBtSockets: List<String> = emptyList(),
    val gocsdkBinaryBytes: Long? = null,
    val gocsdkLibs: List<String> = emptyList(),
    val protocolTokens: List<String> = emptyList(),
    val zlinkZbtPortOpen: Boolean = false,
    val zlinkZbtRfcommReady: Boolean? = null,
    val zlinkZbtBusy: Boolean = false,
) {
    fun hasZlinkZbt(): Boolean =
        zlinkZbtPortOpen || gocsdkLibs.any { "zbt" in it.lowercase(Locale.US) }

    fun hasGocControlSocket(): Boolean =
        (serialNodes + otherBtSockets).any { "goc_control" in it.lowercase(Locale.US) }

    fun hasGocDataSocket(): Boolean =
        (dataSockets + otherBtSockets).any { "goc_data" in it.lowercase(Locale.US) }

    fun hasGocSppSocket(): Boolean =
        dataSockets.any { "goc_spp" in it.lowercase(Locale.US) || "goc_iap" in it.lowercase(Locale.US) }

    fun recommendedMode(): WirelessBluetoothMode = when {
        zlinkZbtPortOpen -> WirelessBluetoothMode.KSW_AUTO
        adbAccess != LocalAdb.Access.READY -> {
            if (androidBtEnabled == true) WirelessBluetoothMode.ANDROID_COMPAT_RFCOMM
            else WirelessBluetoothMode.WIFI_ONLY_NO_BLUETOOTH
        }
        hasZlinkZbt() || dataSockets.isNotEmpty() || serialNodes.isNotEmpty() || hasGocControlSocket() || hasGocDataSocket() ->
            WirelessBluetoothMode.KSW_AUTO
        androidBtEnabled == true -> WirelessBluetoothMode.ANDROID_COMPAT_RFCOMM
        else -> WirelessBluetoothMode.WIFI_ONLY_NO_BLUETOOTH
    }
}

/** One framed message exchanged over ZLink6 / `libzbt-main` TCP port 3152. */
data class ZbtFrame(
    val msgType: Int,
    val payload: ByteArray,
)

/** Metadata parsed from ZLink6 `libzbt` greeting/state frames (`0x0102`, `0x0104`, `0x010C`). */
data class ZbtGreetingInfo(
    val localMac: String? = null,
    val remoteMac: String? = null,
    val remoteName: String? = null,
    val rfcommReady: Boolean = false,
    val busy: Boolean = false,
)

/**
 * Pure parsers, MAC helpers, and AT command builders for KSW / Witstek `gocsdk` Bluetooth stacks.
 *
 * Kept free of Android runtime APIs so every parser and protocol helper is covered by JVM unit tests.
 */
object KswBluetoothConfig {
    const val IAP2_IPHONE_UUID = "00000000-deca-fade-deca-deafdecacafe"
    const val IAP2_IPHONE_UUID_COMPACT = "00000000DECAFADEDECADEAFDECACAFE"

    /** Bridge sub-strategies tried in order when KSW Bluetooth rotates after a silent/0-byte close. */
    const val STRATEGY_ZLINK_ZBT = "zlink-zbt"
    const val STRATEGY_GOC_CTRL_DATA = "goc-ctrl-data"
    const val STRATEGY_GOC_CTRL_SPP = "goc-ctrl-spp"
    const val STRATEGY_GOC_DATA_INBAND = "goc-data-inband"
    const val STRATEGY_SOCKET_INBAND = "socket-inband"
    const val STRATEGY_ANDROID_COMPAT = "android-compat"
    const val STRATEGY_SOCKET_CTRL_BEFORE = "socket-ctrl-before"
    const val STRATEGY_SOCKET_CTRL_AFTER = "socket-ctrl-after"
    const val STRATEGY_SOCKET_PASSIVE = "socket-passive"
    const val STRATEGY_SERIAL = "serial"

    /** ZLink6 `libzbt-main` loopback TCP framing constants (16-byte big-endian header). */
    const val ZLINK_ZBT_PORT = 3152
    const val ZBT_MAGIC = 0x0000FFFF
    const val ZBT_VERSION = 0x00000101
    const val ZBT_HEADER_BYTES = 16
    const val ZBT_MAX_PAYLOAD_BYTES = 256 * 1024
    const val ZBT_MSG_INIT_REQUEST = 0x0101
    const val ZBT_MSG_INIT_INFO = 0x0102
    const val ZBT_MSG_LINK_INFO_REQUEST = 0x0103
    const val ZBT_MSG_PHONELINK_STATE = 0x0104
    const val ZBT_MSG_RFCOMM_DATA = 0x0105
    const val ZBT_MSG_DISCONNECT_CMD = 0x0106
    const val ZBT_MSG_HFP_LINK_STATE = 0x0109
    const val ZBT_MSG_PHONELINK_STATE2 = 0x010C
    const val ZBT_MSG_RECONN_HANDLE = 0x0114
    const val ZLINK_ZBT_FALLBACK_TARGET = "00:00:00:00:00:00"

    /** Write-only `/dev/goc_serial` recovery actions used when ZLink6 ZBT starts on a stale or idle RFCOMM channel. */
    const val CTRL_ACTION_REFRESH_SPP = "refresh-spp"
    const val CTRL_ACTION_CYCLE_HFP = "cycle-hfp"
    const val CTRL_ACTION_CONNECT_HFP = "connect-hfp"
    const val CTRL_ACTION_DISCONNECT_BT = "disconnect-bt"

    val SOCKET_ROTATION_ORDER = listOf(
        STRATEGY_ZLINK_ZBT,
        STRATEGY_GOC_CTRL_DATA,
        STRATEGY_GOC_CTRL_SPP,
        STRATEGY_GOC_DATA_INBAND,
        STRATEGY_SOCKET_INBAND,
        STRATEGY_SOCKET_CTRL_BEFORE,
        STRATEGY_SOCKET_CTRL_AFTER,
        STRATEGY_SOCKET_PASSIVE,
    )

    val AUTO_ROTATION_ORDER = listOf(
        STRATEGY_ZLINK_ZBT,
        STRATEGY_GOC_CTRL_DATA,
        STRATEGY_GOC_CTRL_SPP,
        STRATEGY_GOC_DATA_INBAND,
        STRATEGY_SOCKET_INBAND,
        STRATEGY_ANDROID_COMPAT,
        STRATEGY_SOCKET_CTRL_BEFORE,
        STRATEGY_SERIAL,
    )

    val DEFAULT_GOC_CONTROL_SOCKETS = listOf(
        "/dev/socket/goc_control",
        "@goc_control",
    )

    val DEFAULT_GOC_DATA_SOCKETS = listOf(
        "/dev/socket/goc_data",
        "@goc_data",
    )

    val DEFAULT_DATA_SOCKETS = listOf(
        "/dev/socket/goc_spp",
        "@goc_spp",
        "/dev/socket/goc_data",
        "@goc_data",
        "/dev/socket/goc_iap",
        "@goc_iap",
        "/dev/socket/goc_iap2",
        "@goc_iap2",
        "/dev/goc_spp",
    )

    val DEFAULT_SERIAL_NODES = listOf(
        "/dev/zj_bt_serial",
        "/dev/rf_serial",
        "/dev/goc_serial",
        "/dev/socket/goc_serial",
        "@goc_serial",
        "/dev/goc_stpbt",
        "/dev/bt_serial",
    )

    val DEFAULT_CONFIG_FILES = listOf(
        "/data/goc/bt_conf.ini",
        "/data/goc/bt_conf",
        "/data/misc/goc/bt_conf.ini",
        "/data/goc/config.ini",
    )

    private val PLACEHOLDER_MACS = setOf("00:00:00:00:00:00", "02:00:00:00:00:00", "FF:FF:FF:FF:FF:FF")
    private val HEX_ONLY = Regex("[^0-9A-Fa-f]")
    private val AT_OPCODE_REGEX = Regex("AT#[A-Za-z][A-Za-z0-9]")
    private val PROTOCOL_ASCII_RUN = Regex("[A-Za-z0-9_+#./:-]{3,40}")
    private val PROTOCOL_INTERESTING = Regex(
        "(?i)(^AT[#+][A-Za-z0-9_]+|goc_control|goc_data|goc_spp|goc_serial|blinkbt|spp_[a-z0-9_]+|iap2?[a-z0-9_]*|rfcomm[a-z0-9_]*|carplay[a-z0-9_]*|deca[-_]?fade)",
    )
    private val REDACTOR_UNSAFE = Regex("(?i)(pass|token|cert|ssid|name|key|hex|body|payload)")

    /**
     * Returns the ordered list of strategies applicable to this head unit's discovered sockets/nodes,
     * skipping strategies whose required sockets are absent so rotation does not waste retry cycles.
     */
    fun availableStrategies(
        mode: WirelessBluetoothMode,
        probe: KswBluetoothProbeResult?,
        androidCompatAvailable: Boolean = false,
    ): List<String> {
        if (mode == WirelessBluetoothMode.KSW_GOCSDK_SERIAL) return listOf(STRATEGY_SERIAL)
        if (probe == null) {
            return if (mode == WirelessBluetoothMode.KSW_GOCSDK_SOCKET) SOCKET_ROTATION_ORDER else AUTO_ROTATION_ORDER
        }
        // When gocsdk runs ZLink6 (libzbt TCP 3152), iAP2 RFCOMM is exclusively routed through port 3152.
        if (probe.zlinkZbtPortOpen) return listOf(STRATEGY_ZLINK_ZBT)
        val hasCtrl = probe.hasGocControlSocket()
        val hasData = probe.hasGocDataSocket()
        val hasSpp = probe.hasGocSppSocket()
        val hasSerial = probe.serialNodes.isNotEmpty()
        val list = mutableListOf<String>()
        if (probe.hasZlinkZbt()) list.add(STRATEGY_ZLINK_ZBT)
        if (hasCtrl && hasData) list.add(STRATEGY_GOC_CTRL_DATA)
        if (hasCtrl && hasSpp) list.add(STRATEGY_GOC_CTRL_SPP)
        if (hasData) list.add(STRATEGY_GOC_DATA_INBAND)
        if (hasSpp) list.add(STRATEGY_SOCKET_INBAND)
        if (mode == WirelessBluetoothMode.KSW_AUTO && androidCompatAvailable) list.add(STRATEGY_ANDROID_COMPAT)
        if (hasSpp && hasSerial) list.add(STRATEGY_SOCKET_CTRL_BEFORE)
        if (mode == WirelessBluetoothMode.KSW_GOCSDK_SOCKET && hasSpp) {
            list.add(STRATEGY_SOCKET_CTRL_AFTER)
            list.add(STRATEGY_SOCKET_PASSIVE)
        }
        if (mode == WirelessBluetoothMode.KSW_AUTO && hasSerial) list.add(STRATEGY_SERIAL)
        if (list.isEmpty()) {
            return if (mode == WirelessBluetoothMode.KSW_GOCSDK_SOCKET) SOCKET_ROTATION_ORDER else AUTO_ROTATION_ORDER
        }
        return list.distinct()
    }

    /** Encodes a ZLink6 `libzbt` frame (16-byte big-endian header followed by raw payload). */
    fun buildZbtFrame(msgType: Int, payload: ByteArray): ByteArray {
        val out = ByteArray(ZBT_HEADER_BYTES + payload.size)
        writeBigEndianInt(out, 0, ZBT_MAGIC)
        writeBigEndianInt(out, 4, ZBT_VERSION)
        writeBigEndianInt(out, 8, msgType)
        writeBigEndianInt(out, 12, payload.size)
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, out, ZBT_HEADER_BYTES, payload.size)
        }
        return out
    }

    /** Protobuf `zj.zbt.request_init` with `id = 1` and `enable_type = 1` (CarPlay). */
    fun buildZbtCarPlayInitPayload(): ByteArray = byteArrayOf(0x08, 0x01, 0x10, 0x01)

    /**
     * Builds `MESSAGE_ZBT_DISCONNECT_CMD` (`0x0106`, empty payload), which triggers `gocsdk`'s
     * `zbt_request_bt_enabled(0, 0)`: `a2dp_Disconnect()` followed by `hfp_disconnect()`.
     */
    fun buildZbtDisconnectFrame(): ByteArray = buildZbtFrame(ZBT_MSG_DISCONNECT_CMD, ByteArray(0))

    /** Protobuf `zj.zbt.request_reconn { id = 1, is_bt_enable = 1, enable_type = [enableType] }`. */
    fun buildZbtReconnectPayload(enableType: Int = 8): ByteArray =
        byteArrayOf(0x08, 0x01, 0x10, 0x01, 0x18, (enableType and 0x7F).toByte())

    /**
     * Builds `MESSAGE_ZBT_RECONN_HANDLE` (`0x0114`), which triggers `gocsdk`'s
     * `zbt_request_bt_enabled(1, enableType)` (`enable_type = 8` -> `hfp_connect_auto`).
     */
    fun buildZbtReconnectFrame(enableType: Int = 8): ByteArray =
        buildZbtFrame(ZBT_MSG_RECONN_HANDLE, buildZbtReconnectPayload(enableType))

    /** Reads one ZLink6 `libzbt` frame from [input], returning `null` on clean EOF before a header. */
    fun readZbtFrame(input: InputStream): ZbtFrame? {
        val header = ByteArray(ZBT_HEADER_BYTES)
        val first = input.read()
        if (first < 0) return null
        header[0] = first.toByte()
        readFully(input, header, 1, ZBT_HEADER_BYTES - 1)
        val magic = readBigEndianInt(header, 0)
        if (magic != ZBT_MAGIC) {
            throw IOException("Unexpected ZBT magic 0x${magic.toUInt().toString(16)}")
        }
        val msgType = readBigEndianInt(header, 8)
        val length = readBigEndianInt(header, 12)
        if (length < 0 || length > ZBT_MAX_PAYLOAD_BYTES) {
            throw IOException("Invalid ZBT frame length $length")
        }
        val payload = ByteArray(length)
        if (length > 0) readFully(input, payload, 0, length)
        return ZbtFrame(msgType, payload)
    }

    /** Merges local/remote Bluetooth metadata from a `0x0102`, `0x0104`, or `0x010C` ZBT frame into [current]. */
    fun mergeZbtGreetingFrame(current: ZbtGreetingInfo, frame: ZbtFrame): ZbtGreetingInfo {
        val fields = parseProtobufLite(frame.payload)
        return when (frame.msgType) {
            ZBT_MSG_INIT_INFO -> {
                val localMac = fields.string(4)?.let(::normalizeColonMac) ?: current.localMac
                current.copy(localMac = localMac)
            }
            ZBT_MSG_PHONELINK_STATE -> {
                // Protobuf zj.zbt.phone_link_state: field #2 is phone_type (0=CarPlay), field #3 is is_connected (0/1).
                val ready = (fields.varint(3) ?: 0L) != 0L
                val localMac = fields.string(5)?.let(::normalizeColonMac) ?: current.localMac
                current.copy(localMac = localMac, rfcommReady = ready || current.rfcommReady)
            }
            ZBT_MSG_PHONELINK_STATE2 -> {
                val ready = (fields.varint(3) ?: 0L) != 0L
                val localMac = fields.string(5)?.let(::normalizeColonMac) ?: current.localMac
                val remoteMac = fields.string(7)?.let(::normalizeColonMac) ?: current.remoteMac
                val remoteName = fields.string(8)?.trim()?.takeIf { it.isNotEmpty() } ?: current.remoteName
                current.copy(
                    localMac = localMac,
                    remoteMac = remoteMac,
                    remoteName = remoteName,
                    rfcommReady = ready || current.rfcommReady,
                )
            }
            else -> current
        }
    }

    private class ProtoFields(
        val varints: Map<Int, Long>,
        val bytes: Map<Int, ByteArray>,
    ) {
        fun varint(field: Int): Long? = varints[field]
        fun string(field: Int): String? = bytes[field]?.toString(Charsets.UTF_8)
    }

    private fun parseProtobufLite(data: ByteArray): ProtoFields {
        val varints = HashMap<Int, Long>()
        val bytes = HashMap<Int, ByteArray>()
        var pos = 0
        fun readVarint(): Long? {
            var result = 0L
            var shift = 0
            while (pos < data.size && shift < 64) {
                val b = data[pos++].toInt() and 0xFF
                result = result or ((b and 0x7F).toLong() shl shift)
                if ((b and 0x80) == 0) return result
                shift += 7
            }
            return null
        }
        while (pos < data.size) {
            val tag = readVarint() ?: break
            val fieldNum = (tag ushr 3).toInt()
            val wireType = (tag and 0x7).toInt()
            when (wireType) {
                0 -> {
                    val value = readVarint() ?: break
                    varints[fieldNum] = value
                }
                1 -> {
                    if (pos + 8 > data.size) break
                    pos += 8
                }
                2 -> {
                    val len = (readVarint() ?: break).toInt()
                    if (len < 0 || pos + len > data.size) break
                    bytes[fieldNum] = data.copyOfRange(pos, pos + len)
                    pos += len
                }
                5 -> {
                    if (pos + 4 > data.size) break
                    pos += 4
                }
                else -> break
            }
        }
        return ProtoFields(varints, bytes)
    }

    private fun readFully(input: InputStream, buffer: ByteArray, offset: Int, length: Int) {
        var pos = offset
        val end = offset + length
        while (pos < end) {
            val read = input.read(buffer, pos, end - pos)
            if (read < 0) throw EOFException("Unexpected EOF reading ZBT frame")
            pos += read
        }
    }

    private fun writeBigEndianInt(out: ByteArray, offset: Int, value: Int) {
        out[offset] = (value ushr 24).toByte()
        out[offset + 1] = (value ushr 16).toByte()
        out[offset + 2] = (value ushr 8).toByte()
        out[offset + 3] = value.toByte()
    }

    private fun readBigEndianInt(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)

    /** Selects the bridge sub-strategy for a given [WirelessBluetoothMode] and 0-based retry [attemptIndex]. */
    fun strategyForAttempt(
        mode: WirelessBluetoothMode,
        attemptIndex: Int,
        probe: KswBluetoothProbeResult? = null,
        androidCompatAvailable: Boolean = false,
    ): String {
        val idx = attemptIndex.coerceAtLeast(0)
        val candidates = availableStrategies(mode, probe, androidCompatAvailable)
        return candidates[idx % candidates.size]
    }

    /**
     * Normalizes any common Bluetooth MAC representation (`AA:BB:CC:DD:EE:FF`, `AABBCCDDEEFF`,
     * `AA-BB-CC-DD-EE-FF`, or KSW's malformed `B4AE:C1:BE4C19`) into uppercase colon form,
     * rejecting null/zero/placeholder addresses.
     */
    fun normalizeColonMac(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim()
        // Reject arbitrary text containing stray hex digits; allow only hex and common MAC separators.
        if (!trimmed.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '-' || it == ' ' }) {
            return null
        }
        val hex = HEX_ONLY.replace(trimmed, "").uppercase(Locale.US)
        if (hex.length != 12) return null
        val colon = (0 until 12 step 2).joinToString(":") { hex.substring(it, it + 2) }
        return colon.takeUnless { it in PLACEHOLDER_MACS }
    }

    /** Formats a validated MAC address as the 12-char uppercase hex string `gocsdk` expects. */
    fun toCompactMac12(raw: String?): String? = normalizeColonMac(raw)?.replace(":", "")

    /**
     * Builds the ordered `AT#` commands used by KSW/Goodocom/nFore `gocsdk` variants to open an
     * RFCOMM channel to Apple's 128-bit iAP2 service UUID.
     *
     * Intentionally omits bare `AT#SP<MAC>` (16-bit SPP `0x1101`) because dialing `0x1101` on an
     * iPhone clobbers any in-flight 128-bit iAP2 connection attempt and triggers a ~2 s disconnect.
     */
    fun buildSppConnectCommands(
        targetMac: String,
        uuid: String = IAP2_IPHONE_UUID,
    ): List<String> {
        val colonMac = normalizeColonMac(targetMac)
            ?: throw IllegalArgumentException("Invalid Bluetooth MAC address: $targetMac")
        val compactMac = colonMac.replace(":", "")
        val compactUuid = uuid.replace("-", "").uppercase(Locale.US)
        val lowerUuid = uuid.lowercase(Locale.US)
        return listOf(
            "AT#SR$compactUuid\r\n",
            "AT#SP$compactMac$compactUuid\r\n",
            "AT#SP$compactMac,$lowerUuid\r\n",
            "AT#SP $colonMac $lowerUuid\r\n",
        )
    }

    /** Clean teardown commands sent when closing an actively dialed `gocsdk` RFCOMM/SPP link. */
    fun disconnectCommands(): List<String> = listOf("AT#SH\r\n", "AT#DR\r\n")

    /** Disconnects only `gocsdk`'s active CarPlay iAP2 SPP slot (`g_carplayindex`) without dropping HFP/A2DP. */
    fun buildGocSerialSppDisconnectCommand(): String = "AT#SH\r\n"

    /** Dials Apple's 128-bit iAP2 UUID on `gocsdk` (`ON_BLINK_CONNECT_SPP_ADDRESS`), or `null` if [targetMac] is invalid. */
    fun buildGocSerialIap2ConnectCommand(targetMac: String?): String? {
        val compactMac = toCompactMac12(targetMac) ?: return null
        return "AT#SP$compactMac$IAP2_IPHONE_UUID_COMPACT\r\n"
    }

    /** Disconnects the current HFP/A2DP Bluetooth device in `gocsdk` (`ON_BLINK_DISCONNECT_DEVICE`). */
    fun buildGocSerialDeviceDisconnectCommand(): String = "AT#CD\r\n"

    /** Reconnects HFP in `gocsdk` (`ON_BLINK_CONNECT_HFP`), targeting [targetMac] when valid or last device otherwise. */
    fun buildGocSerialHfpConnectCommand(targetMac: String?): String {
        val compactMac = toCompactMac12(targetMac)
        return if (compactMac != null) "AT#SC$compactMac\r\n" else "AT#SC\r\n"
    }

    /** Encodes a binary chunk as Goodocom's `AT#SG<UPPERCASE_HEX>\r\n` SPP send command(s). */
    fun buildAtSgSendCommands(bytes: ByteArray, maxBytesPerFrame: Int = 50): List<String> {
        if (bytes.isEmpty()) return emptyList()
        val step = maxBytesPerFrame.coerceAtLeast(1)
        val out = ArrayList<String>((bytes.size + step - 1) / step)
        var offset = 0
        while (offset < bytes.size) {
            val end = minOf(offset + step, bytes.size)
            val sb = StringBuilder(7 + (end - offset) * 2)
            sb.append("AT#SG")
            for (i in offset until end) {
                val v = bytes[i].toInt() and 0xFF
                sb.append(HEX_DIGITS[v ushr 4])
                sb.append(HEX_DIGITS[v and 0x0F])
            }
            sb.append("\r\n")
            out.add(sb.toString())
            offset = end
        }
        return out
    }

    /** Decodes a Goodocom `SG<HEX>` / `SP<HEX>` ASCII notification line into raw bytes, or null if not hex SPP data. */
    fun parseAtSgReceiveLine(line: String): ByteArray? {
        val trimmed = line.trim()
        if (trimmed.length < 4) return null
        val prefix = trimmed.substring(0, 2).uppercase(Locale.US)
        if (prefix != "SG") return null
        val body = trimmed.substring(2).trim()
        if (body.isEmpty() || body.length % 2 != 0) return null
        val out = ByteArray(body.length / 2)
        for (i in out.indices) {
            val hi = hexDigitValue(body[i * 2])
            val lo = hexDigitValue(body[i * 2 + 1])
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private const val HEX_DIGITS = "0123456789ABCDEF"

    private fun hexDigitValue(ch: Char): Int = when (ch) {
        in '0'..'9' -> ch - '0'
        in 'a'..'f' -> ch - 'a' + 10
        in 'A'..'F' -> ch - 'A' + 10
        else -> -1
    }

    /** Extracts local BT MAC and paired/last remote devices from KSW's `/data/goc/bt_conf.ini`. */
    fun parseBtConf(content: String, source: String = "goc_conf"): Pair<String?, List<KswBluetoothDevice>> {
        var localMac: String? = null
        val devices = LinkedHashMap<String, KswBluetoothDevice>()
        val indexedAddresses = mutableMapOf<Int, String>()
        val indexedNames = mutableMapOf<Int, String>()

        fun addDevice(mac: String, name: String?, connected: Boolean = false) {
            val normalized = normalizeColonMac(mac) ?: return
            if (normalized == localMac) return
            val existing = devices[normalized]
            val mergedName = name?.trim()?.takeIf { it.isNotEmpty() } ?: existing?.name
            devices[normalized] = KswBluetoothDevice(
                address = normalized,
                name = mergedName,
                source = source,
                connected = connected || (existing?.connected == true),
            )
        }

        for (rawLine in content.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";") || line.startsWith("[")) continue
            val sep = line.indexOf('=')
            if (sep <= 0) continue
            val key = line.substring(0, sep).trim().lowercase(Locale.US)
            val value = line.substring(sep + 1).trim().trim('"')
            if (value.isEmpty()) continue

            when {
                key in setOf("localaddr", "local_addr", "bt_addr", "localmac", "local_mac", "hostaddr") -> {
                    normalizeColonMac(value)?.let { localMac = it }
                }
                key in setOf("lastaddr", "last_addr", "lastmac", "last_mac", "connectaddr", "curaddr") -> {
                    normalizeColonMac(value)?.let { addDevice(it, null, connected = true) }
                }
                else -> {
                    val addrIndex = Regex("^(?:pair_?)?(?:addr|mac|bdaddr|dev_?addr)(\\d+)$").matchEntire(key)
                        ?.groupValues?.get(1)?.toIntOrNull()
                    if (addrIndex != null) {
                        normalizeColonMac(value)?.let { indexedAddresses[addrIndex] = it }
                        continue
                    }
                    val nameIndex = Regex("^(?:pair_?)?(?:name|dev_?name)(\\d+)$").matchEntire(key)
                        ?.groupValues?.get(1)?.toIntOrNull()
                    if (nameIndex != null) {
                        indexedNames[nameIndex] = value
                        continue
                    }
                    // Entries like `dev0=B4AEC1BE4C19,My iPhone` or `pair0=AA:BB:CC:DD:EE:FF|iPhone`
                    val parts = value.split(',', '|', ';', '\t')
                    if (parts.isNotEmpty()) {
                        val mac = normalizeColonMac(parts[0])
                        if (mac != null) {
                            val name = parts.getOrNull(1)?.trim()?.takeIf { it.isNotEmpty() }
                            addDevice(mac, name)
                        }
                    }
                }
            }
        }

        for ((index, mac) in indexedAddresses.toSortedMap()) {
            addDevice(mac, indexedNames[index])
        }

        // Remove localMac if it was parsed after an earlier entry.
        localMac?.let { devices.remove(it) }
        return localMac to devices.values.toList()
    }

    /** Extracts connected/local KSW Bluetooth info from `settings list system/global/secure` output. */
    fun parseKswSettingsDump(dump: String): Pair<String?, List<KswBluetoothDevice>> {
        var localMac: String? = null
        var connectedAddr: String? = null
        var connectedName: String? = null
        val devices = LinkedHashMap<String, KswBluetoothDevice>()

        for (rawLine in dump.lineSequence()) {
            val sep = rawLine.indexOf('=')
            if (sep <= 0) continue
            val key = rawLine.substring(0, sep).trim().lowercase(Locale.US)
            val value = rawLine.substring(sep + 1).trim()
            if (value.isEmpty() || value == "null") continue

            when {
                key in setOf("bluetooth_address", "ksw_bt_local_addr", "bt_local_addr", "local_bt_addr") -> {
                    normalizeColonMac(value)?.let { localMac = it }
                }
                key in setOf(
                    "ksw_bt_connected_addr",
                    "ksw_bt_mac",
                    "bt_connect_mac",
                    "bt_connected_addr",
                    "last_bt_addr",
                ) -> {
                    normalizeColonMac(value)?.let {
                        connectedAddr = it
                        devices[it] = KswBluetoothDevice(it, connectedName, "ksw_settings", connected = true)
                    }
                }
                key in setOf("ksw_bt_connected_name", "bt_connect_name", "bt_connected_name") -> {
                    connectedName = value
                    connectedAddr?.let { addr ->
                        devices[addr] = KswBluetoothDevice(addr, value, "ksw_settings", connected = true)
                    }
                }
            }
        }

        localMac?.let { devices.remove(it) }
        return localMac to devices.values.toList()
    }

    /**
     * Parses `/proc/net/unix` lines to discover vendor Bluetooth Unix domain sockets
     * (both filesystem paths like `/dev/socket/goc_spp` and abstract sockets like `@goc_spp`).
     */
    fun parseProcNetUnixForBtSockets(procNetUnix: String): Pair<List<String>, List<String>> {
        val (data, ctrl, _) = parseProcNetUnixDetailed(procNetUnix)
        return data to ctrl
    }

    /**
     * Like [parseProcNetUnixForBtSockets], also collecting any other BT/GOC/CarPlay/ZLink sockets
     * into the third list for diagnostics.
     */
    fun parseProcNetUnixDetailed(procNetUnix: String): Triple<List<String>, List<String>, List<String>> {
        val dataSockets = LinkedHashSet<String>()
        val controlSockets = LinkedHashSet<String>()
        val otherSockets = LinkedHashSet<String>()
        for (line in procNetUnix.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("Num")) continue
            val tokens = trimmed.split(Regex("\\s+"))
            val path = tokens.lastOrNull() ?: continue
            if (!path.startsWith("/") && !path.startsWith("@")) continue
            val lower = path.lowercase(Locale.US)
            when {
                "goc_spp" in lower || "goc_data" in lower || "goc_iap" in lower || "bt_spp" in lower || "iap2" in lower ->
                    dataSockets.add(path)
                "goc_serial" in lower || "zj_bt" in lower || "rf_serial" in lower || "gocsdk" in lower ->
                    controlSockets.add(path)
                "goc" in lower || "carplay" in lower || "zlink" in lower || "carlink" in lower ||
                    "nfore" in lower || "rfcomm" in lower || "bt_" in lower || "_bt" in lower || "blinkbt" in lower ->
                    otherSockets.add(path)
            }
        }
        return Triple(dataSockets.toList(), controlSockets.toList(), otherSockets.toList())
    }

    /**
     * Extracts unique `AT#XX` opcodes (such as `AT#SP`, `AT#SR`, `AT#SG`, `AT#SH`) from raw binary
     * or ASCII bytes of a `gocsdk` binary/library, purely for privacy-safe capability diagnostics.
     */
    fun extractAtCommandsFromBytes(bytes: ByteArray, limit: Int = 32): List<String> {
        if (bytes.isEmpty()) return emptyList()
        val found = LinkedHashSet<String>()
        val text = String(bytes, Charsets.ISO_8859_1)
        for (match in AT_OPCODE_REGEX.findAll(text)) {
            found.add(match.value.uppercase(Locale.US))
            if (found.size >= limit) break
        }
        return found.sorted()
    }

    /**
     * Extracts short, privacy-safe, DiagnosticRedactor-safe technical protocol tokens (`AT#`, `AT+`,
     * `goc_control`, `goc_data`, `goc_spp`, `iap2`, `spp_`, `rfcomm`, `carplay`) from a `gocsdk`
     * binary/library chunk so diagnostic logs reveal how a firmware's BT daemon expects SPP/iAP2 setup.
     */
    fun extractProtocolTokensFromBytes(bytes: ByteArray, limit: Int = 28): List<String> {
        if (bytes.isEmpty() || limit <= 0) return emptyList()
        val found = LinkedHashSet<String>()
        val text = String(bytes, Charsets.ISO_8859_1)
        for (run in PROTOCOL_ASCII_RUN.findAll(text)) {
            val token = run.value.trim('/', ':', '.', '-')
            if (token.length < 4 || token.length > 36) continue
            if (!PROTOCOL_INTERESTING.containsMatchIn(token)) continue
            if (REDACTOR_UNSAFE.containsMatchIn(token)) continue
            if (normalizeColonMac(token) != null) continue
            found.add(token)
            if (found.size >= limit) break
        }
        return found.sorted()
    }

    /**
     * Finds the byte offset of the first Apple iAP2 frame header (`0xFF 0x55` Detect or `0xFF 0x5A` Link)
     * inside [bytes], or `-1` if none is present. Used to strip leading ASCII AT noise (`ER`/`OK`) before
     * forwarding to `Iap2LinkEngine`.
     */
    fun findIap2StartOffset(bytes: ByteArray, length: Int = bytes.size): Int {
        val end = minOf(bytes.size, length) - 1
        for (i in 0 until end) {
            val b0 = bytes[i].toInt() and 0xFF
            if (b0 == 0xFF) {
                val b1 = bytes[i + 1].toInt() and 0xFF
                if (b1 == 0x55 || b1 == 0x5A) return i
            }
        }
        return -1
    }

    /** True when all bytes in [bytes] look like printable ASCII / CR / LF / TAB control output (not binary iAP2). */
    fun looksLikeAsciiControlOutput(bytes: ByteArray, length: Int = bytes.size): Boolean {
        val end = minOf(bytes.size, length)
        if (end <= 0) return false
        for (i in 0 until end) {
            val b = bytes[i].toInt() and 0xFF
            val ok = b == 0x09 || b == 0x0A || b == 0x0D || (b in 0x20..0x7E)
            if (!ok) return false
        }
        return true
    }

    /**
     * Produces a short, privacy-safe summary of bytes received during AT handshake (no MACs, no
     * device names, no raw payloads), safe for DiPlay's diagnostic log redactor.
     */
    fun sanitizeAtReplySummary(bytes: ByteArray): String {
        if (bytes.isEmpty()) return "none"
        if (startsWithIap2Frame(bytes)) {
            val b1 = bytes[1].toInt() and 0xFF
            return if (b1 == 0x55) "iap2_detect(${bytes.size}B)" else "iap2_link(${bytes.size}B)"
        }
        val ascii = String(bytes, Charsets.ISO_8859_1)
        val tokens = ascii.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { line ->
                val upper = line.uppercase(Locale.US)
                when {
                    "THE CMD IS NOT FIND" in upper || "NOT FIND" in upper -> "CMD_NOT_FOUND"
                    upper.startsWith("ERROR") -> "ERROR"
                    upper.startsWith("OK") -> "OK"
                    "CONNECT" in upper -> "CONNECTED"
                    "FAIL" in upper -> "FAIL"
                    line.length >= 2 && line[0].isLetter() && line[1].isLetterOrDigit() -> {
                        // Keep only the 2-char GOCSDK indication opcode (e.g. SP, SU, SH, SG, IS, IB)
                        val op = line.take(2).uppercase(Locale.US)
                        if (op == "IS" && line.length >= 3 && line[2].isDigit()) line.take(3).uppercase(Locale.US) else op
                    }
                    else -> "BIN"
                }
            }
            .distinct()
            .take(6)
            .toList()
        return if (tokens.isEmpty()) "non_ascii(${bytes.size}B)" else tokens.joinToString(",") + "(${bytes.size}B)"
    }

    /** Classifies an ASCII indication line returned by `gocsdk` during `AT#SP` setup. */
    enum class AtReplyKind { CONNECTED, REJECTED, IGNORED }

    fun classifyAtReply(line: String): AtReplyKind {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return AtReplyKind.IGNORED
        val upper = trimmed.uppercase(Locale.US)
        return when {
            upper.startsWith("ERROR") ||
                upper == "ER" ||
                upper.startsWith("ER ") ||
                "NOT FIND" in upper ||
                "FAIL" in upper ||
                upper == "SH" ||
                upper.startsWith("SF") -> AtReplyKind.REJECTED
            upper.startsWith("SP") ||
                upper.startsWith("SU") ||
                upper == "OK" ||
                "CONNECT" in upper -> AtReplyKind.CONNECTED
            else -> AtReplyKind.IGNORED
        }
    }

    /**
     * True when the leading bytes of a read buffer look like an Apple iAP2 packet header
     * (`0xFF 0x5A` Link packet or `0xFF 0x55` iAP2 Detect sequence).
     */
    fun startsWithIap2Frame(bytes: ByteArray, length: Int = bytes.size): Boolean {
        if (length < 2) return false
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        return b0 == 0xFF && (b1 == 0x5A || b1 == 0x55)
    }

    /** Selects the best remote iPhone MAC from discovered KSW devices and an optional saved preference. */
    fun selectTargetDevice(
        devices: List<KswBluetoothDevice>,
        savedAddress: String?,
    ): KswBluetoothDevice? {
        val normalizedSaved = normalizeColonMac(savedAddress)
        if (normalizedSaved != null) {
            return devices.firstOrNull { it.address.equals(normalizedSaved, ignoreCase = true) }
                ?: KswBluetoothDevice(normalizedSaved, null, "saved")
        }
        val connectedIphones = devices.filter { it.connected && it.name?.contains("iPhone", ignoreCase = true) == true }
        if (connectedIphones.isNotEmpty()) return connectedIphones.first()
        val iphones = devices.filter { it.name?.contains("iPhone", ignoreCase = true) == true }
        if (iphones.isNotEmpty()) return iphones.first()
        val connected = devices.filter { it.connected }
        if (connected.isNotEmpty()) return connected.first()
        return devices.firstOrNull()
    }
}
