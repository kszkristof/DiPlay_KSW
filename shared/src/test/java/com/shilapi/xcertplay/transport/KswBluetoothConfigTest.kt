package com.shilapi.xcertplay.transport

import com.shilapi.xcertplay.adb.LocalAdb
import java.io.ByteArrayInputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KswBluetoothConfigTest {
    @Test fun normalizesStandardCompactAndMalformedKswMacAddresses() {
        assertEquals("B4:AE:C1:BE:4C:19", KswBluetoothConfig.normalizeColonMac("b4:ae:c1:be:4c:19"))
        assertEquals("B4:AE:C1:BE:4C:19", KswBluetoothConfig.normalizeColonMac("B4AEC1BE4C19"))
        assertEquals("B4:AE:C1:BE:4C:19", KswBluetoothConfig.normalizeColonMac("B4-AE-C1-BE-4C-19"))
        // Older KSW gocsdk builds wrote misplaced colons into /data/goc/bt_conf.ini.
        assertEquals("B4:AE:C1:BE:4C:19", KswBluetoothConfig.normalizeColonMac("B4AE:C1:BE4C19"))
        assertEquals("B4AEC1BE4C19", KswBluetoothConfig.toCompactMac12("b4:ae:c1:be:4c:19"))
        assertNull(KswBluetoothConfig.normalizeColonMac("00:00:00:00:00:00"))
        assertNull(KswBluetoothConfig.normalizeColonMac("02:00:00:00:00:00"))
        assertNull(KswBluetoothConfig.normalizeColonMac("FF:FF:FF:FF:FF:FF"))
        assertNull(KswBluetoothConfig.normalizeColonMac("not-a-mac"))
        assertNull(KswBluetoothConfig.normalizeColonMac("AABBCCDD"))
    }

    @Test fun parsesKswBtConfIniIncludingMalformedLastAddrAndIndexedPairs() {
        val conf = """
            [bt]
            localaddr=112233445566
            lastaddr=B4AE:C1:BE4C19
            addr0=B4AEC1BE4C19
            name0=Driver iPhone
            addr1=AA:BB:CC:DD:EE:FF
            name1=OBDLink
            dev2=1234567890AB,Passenger iPhone
        """.trimIndent()

        val (localMac, devices) = KswBluetoothConfig.parseBtConf(conf)
        assertEquals("11:22:33:44:55:66", localMac)
        assertEquals(3, devices.size)

        val first = devices.first { it.address == "B4:AE:C1:BE:4C:19" }
        assertEquals("Driver iPhone", first.name)
        assertTrue(first.connected)

        val second = devices.first { it.address == "AA:BB:CC:DD:EE:FF" }
        assertEquals("OBDLink", second.name)
        assertFalse(second.connected)

        val third = devices.first { it.address == "12:34:56:78:90:AB" }
        assertEquals("Passenger iPhone", third.name)
    }

    @Test fun parsesKswSettingsDump() {
        val dump = """
            ksw_bt_local_addr=10:20:30:40:50:60
            ksw_bt_connected_addr=AA:BB:CC:DD:EE:01
            ksw_bt_connected_name=Kristof iPhone
            unrelated_key=hello
        """.trimIndent()

        val (localMac, devices) = KswBluetoothConfig.parseKswSettingsDump(dump)
        assertEquals("10:20:30:40:50:60", localMac)
        assertEquals(1, devices.size)
        assertEquals("AA:BB:CC:DD:EE:01", devices[0].address)
        assertEquals("Kristof iPhone", devices[0].name)
        assertTrue(devices[0].connected)
    }

    @Test fun parsesProcNetUnixForGocsdkSockets() {
        val proc = """
            Num       RefCount Protocol Flags    Type St Inode Path
            00000000: 00000002 00000000 00010000 0001 01 12345 /dev/socket/goc_spp
            00000000: 00000002 00000000 00010000 0001 01 12346 @goc_serial
            00000000: 00000002 00000000 00010000 0001 01 12347 /dev/socket/property_service
            00000000: 00000002 00000000 00010000 0001 01 12348 /dev/zj_bt_serial
        """.trimIndent()

        val (data, ctrl) = KswBluetoothConfig.parseProcNetUnixForBtSockets(proc)
        assertEquals(listOf("/dev/socket/goc_spp"), data)
        assertEquals(listOf("@goc_serial", "/dev/zj_bt_serial"), ctrl)
    }

    @Test fun buildsOrderedIap2SppConnectCommandsWithout16BitFallback() {
        val cmds = KswBluetoothConfig.buildSppConnectCommands("aa:bb:cc:dd:ee:ff")
        assertTrue(cmds[0].startsWith("AT#SR${KswBluetoothConfig.IAP2_IPHONE_UUID_COMPACT}"))
        assertEquals("AT#SPAABBCCDDEEFF${KswBluetoothConfig.IAP2_IPHONE_UUID_COMPACT}\r\n", cmds[1])
        assertTrue(cmds.any { it == "AT#SPAABBCCDDEEFF,${KswBluetoothConfig.IAP2_IPHONE_UUID}\r\n" })
        assertTrue(cmds.any { it == "AT#SP AA:BB:CC:DD:EE:FF ${KswBluetoothConfig.IAP2_IPHONE_UUID}\r\n" })
        assertFalse(cmds.any { it == "AT#SPAABBCCDDEEFF\r\n" })
    }

    @Test fun encodesAndDecodesAtSgHexSppFrames() {
        val marker = byteArrayOf(0xFF.toByte(), 0x55, 0x02, 0x00, 0xEE.toByte(), 0x10)
        val cmds = KswBluetoothConfig.buildAtSgSendCommands(marker)
        assertEquals(listOf("AT#SGFF550200EE10\r\n"), cmds)
        assertTrue(marker.contentEquals(KswBluetoothConfig.parseAtSgReceiveLine("SGFF550200EE10\r\n")))
        assertNull(KswBluetoothConfig.parseAtSgReceiveLine("OK"))
        assertNull(KswBluetoothConfig.parseAtSgReceiveLine("SGZZ"))
    }

    @Test fun extractsAtCommandsAndSanitizesRepliesWithoutLeakingPii() {
        val blob = "foo\u0000AT#SP%s\u0000AT#SR%s\u0000AT#SG\u0000AT#SH\u0000notAT#1".toByteArray(Charsets.ISO_8859_1)
        assertEquals(listOf("AT#SG", "AT#SH", "AT#SP", "AT#SR"), KswBluetoothConfig.extractAtCommandsFromBytes(blob))

        assertEquals("none", KswBluetoothConfig.sanitizeAtReplySummary(ByteArray(0)))
        assertEquals(
            "iap2_detect(6B)",
            KswBluetoothConfig.sanitizeAtReplySummary(byteArrayOf(0xFF.toByte(), 0x55, 0x02, 0x00, 0xEE.toByte(), 0x10)),
        )
        assertEquals(
            "CMD_NOT_FOUND(23B)",
            KswBluetoothConfig.sanitizeAtReplySummary("The CMD Is Not Find\r\nOK".toByteArray()).substringBefore(',') + "(23B)",
        )
        val sanitized = KswBluetoothConfig.sanitizeAtReplySummary("IS1\r\nSPAA:BB:CC:DD:EE:FF MyPhone\r\n".toByteArray())
        assertFalse(sanitized.contains("AA:BB"))
        assertFalse(sanitized.contains("MyPhone"))
        assertTrue(sanitized.startsWith("IS1,SP"))
    }

    @Test fun rotatesBridgeStrategiesAcrossSilentRetriesAndFiltersByProbe() {
        val nwdProbe = KswBluetoothProbeResult(
            adbAccess = LocalAdb.Access.READY,
            dataSockets = listOf("/dev/socket/goc_spp"),
            serialNodes = listOf("/dev/goc_serial"),
            otherBtSockets = listOf("/dev/socket/goc_control", "/dev/socket/goc_data", "/dev/socket/blinkbt_aec_socket"),
            androidBtEnabled = true,
        )
        assertEquals(
            listOf(
                KswBluetoothConfig.STRATEGY_GOC_CTRL_DATA,
                KswBluetoothConfig.STRATEGY_GOC_CTRL_SPP,
                KswBluetoothConfig.STRATEGY_GOC_DATA_INBAND,
                KswBluetoothConfig.STRATEGY_SOCKET_INBAND,
                KswBluetoothConfig.STRATEGY_ANDROID_COMPAT,
                KswBluetoothConfig.STRATEGY_SOCKET_CTRL_BEFORE,
                KswBluetoothConfig.STRATEGY_SERIAL,
            ),
            KswBluetoothConfig.availableStrategies(WirelessBluetoothMode.KSW_AUTO, nwdProbe, androidCompatAvailable = true),
        )

        val classicProbe = KswBluetoothProbeResult(
            adbAccess = LocalAdb.Access.READY,
            dataSockets = listOf("/dev/socket/goc_spp"),
            serialNodes = listOf("/dev/goc_serial"),
        )
        assertEquals(
            listOf(
                KswBluetoothConfig.STRATEGY_SOCKET_INBAND,
                KswBluetoothConfig.STRATEGY_SOCKET_CTRL_BEFORE,
                KswBluetoothConfig.STRATEGY_SERIAL,
            ),
            KswBluetoothConfig.availableStrategies(WirelessBluetoothMode.KSW_AUTO, classicProbe, androidCompatAvailable = false),
        )

        val zlink6Probe = nwdProbe.copy(zlinkZbtPortOpen = true)
        assertEquals(
            listOf(KswBluetoothConfig.STRATEGY_ZLINK_ZBT),
            KswBluetoothConfig.availableStrategies(WirelessBluetoothMode.KSW_AUTO, zlink6Probe, androidCompatAvailable = true),
        )
        assertEquals(
            WirelessBluetoothMode.KSW_AUTO,
            KswBluetoothProbeResult(adbAccess = LocalAdb.Access.UNREACHABLE, zlinkZbtPortOpen = true).recommendedMode(),
        )

        assertEquals(
            KswBluetoothConfig.STRATEGY_ZLINK_ZBT,
            KswBluetoothConfig.strategyForAttempt(WirelessBluetoothMode.KSW_GOCSDK_SOCKET, 0),
        )
        assertEquals(
            KswBluetoothConfig.STRATEGY_GOC_CTRL_DATA,
            KswBluetoothConfig.strategyForAttempt(WirelessBluetoothMode.KSW_GOCSDK_SOCKET, 1),
        )
        assertEquals(
            KswBluetoothConfig.STRATEGY_SERIAL,
            KswBluetoothConfig.strategyForAttempt(WirelessBluetoothMode.KSW_GOCSDK_SERIAL, 3),
        )
    }

    @Test fun encodesDecodesAndParsesZlinkZbtFrames() {
        val initPayload = KswBluetoothConfig.buildZbtCarPlayInitPayload()
        assertArrayEquals(byteArrayOf(0x08, 0x01, 0x10, 0x01), initPayload)

        val iap2Detect = byteArrayOf(0xFF.toByte(), 0x55, 0x02, 0x00, 0xEE.toByte(), 0x10)
        val wire = KswBluetoothConfig.buildZbtFrame(KswBluetoothConfig.ZBT_MSG_INIT_REQUEST, initPayload) +
            KswBluetoothConfig.buildZbtFrame(KswBluetoothConfig.ZBT_MSG_RFCOMM_DATA, iap2Detect)
        val input = ByteArrayInputStream(wire)
        val f1 = KswBluetoothConfig.readZbtFrame(input)!!
        assertEquals(KswBluetoothConfig.ZBT_MSG_INIT_REQUEST, f1.msgType)
        assertArrayEquals(initPayload, f1.payload)
        val f2 = KswBluetoothConfig.readZbtFrame(input)!!
        assertEquals(KswBluetoothConfig.ZBT_MSG_RFCOMM_DATA, f2.msgType)
        assertArrayEquals(iap2Detect, f2.payload)
        assertNull(KswBluetoothConfig.readZbtFrame(input))

        // Real greeting frames captured from NWD G5 gocsdk (libzbt-main-64.so)
        val initInfoPayload = hexBytes(
            "088202122464666a6a637364642d736461612d343330352d393834622d616461733637376131303032" +
                "1a07466c75656e6365220c313839454144313635373334",
        )
        var info = KswBluetoothConfig.mergeZbtGreetingFrame(
            ZbtGreetingInfo(),
            ZbtFrame(KswBluetoothConfig.ZBT_MSG_INIT_INFO, initInfoPayload),
        )
        assertEquals("18:9E:AD:16:57:34", info.localMac)
        assertFalse(info.rfcommReady)

        // Connected phonelink_state2 with remote MAC 30D7A16C1366
        val connectedPayload = hexBytes(
            "088c021001180120012a0c3138394541443136353733343207466c75656e6365" +
                "3a0c33304437413136433133363642066950686f6e65",
        )
        info = KswBluetoothConfig.mergeZbtGreetingFrame(
            info,
            ZbtFrame(KswBluetoothConfig.ZBT_MSG_PHONELINK_STATE2, connectedPayload),
        )
        assertEquals("18:9E:AD:16:57:34", info.localMac)
        assertEquals("30:D7:A1:6C:13:66", info.remoteMac)
        assertEquals("iPhone", info.remoteName)
        assertTrue(info.rfcommReady)

        // Field #2 is phone_type (e.g. 1=Android Auto), field #3 is is_connected (0/1).
        // Non-zero phone_type with is_connected=0 must NOT be treated as ready.
        val disconnectedOtherType = hexBytes("088402100118002001")
        val idleInfo = KswBluetoothConfig.mergeZbtGreetingFrame(
            ZbtGreetingInfo(),
            ZbtFrame(KswBluetoothConfig.ZBT_MSG_PHONELINK_STATE, disconnectedOtherType),
        )
        assertFalse(idleInfo.rfcommReady)

        // CarPlay (phone_type=0) with is_connected=1 must be treated as ready.
        val connectedCarPlay = hexBytes("088402100018012001")
        val readyInfo = KswBluetoothConfig.mergeZbtGreetingFrame(
            ZbtGreetingInfo(),
            ZbtFrame(KswBluetoothConfig.ZBT_MSG_PHONELINK_STATE, connectedCarPlay),
        )
        assertTrue(readyInfo.rfcommReady)
    }

    @Test fun buildsWriteOnlyGocSerialRecoveryCommands() {
        assertEquals("AT#SH\r\n", KswBluetoothConfig.buildGocSerialSppDisconnectCommand())
        assertEquals("AT#CD\r\n", KswBluetoothConfig.buildGocSerialDeviceDisconnectCommand())
        assertEquals(
            "AT#SP30D7A16C1366${KswBluetoothConfig.IAP2_IPHONE_UUID_COMPACT}\r\n",
            KswBluetoothConfig.buildGocSerialIap2ConnectCommand("30:d7:a1:6c:13:66"),
        )
        assertNull(KswBluetoothConfig.buildGocSerialIap2ConnectCommand("00:00:00:00:00:00"))
        assertNull(KswBluetoothConfig.buildGocSerialIap2ConnectCommand(null))
        assertEquals(
            "AT#SC30D7A16C1366\r\n",
            KswBluetoothConfig.buildGocSerialHfpConnectCommand("30:d7:a1:6c:13:66"),
        )
        assertEquals("AT#SC\r\n", KswBluetoothConfig.buildGocSerialHfpConnectCommand(null))
        assertEquals("AT#SC\r\n", KswBluetoothConfig.buildGocSerialHfpConnectCommand("00:00:00:00:00:00"))
    }

    @Test fun buildsZbtDisconnectAndReconnectFrames() {
        val disconnect = KswBluetoothConfig.buildZbtDisconnectFrame()
        assertEquals(KswBluetoothConfig.ZBT_HEADER_BYTES, disconnect.size)
        val parsedDisconnect = KswBluetoothConfig.readZbtFrame(disconnect.inputStream())!!
        assertEquals(KswBluetoothConfig.ZBT_MSG_DISCONNECT_CMD, parsedDisconnect.msgType)
        assertEquals(0, parsedDisconnect.payload.size)

        val reconnect = KswBluetoothConfig.buildZbtReconnectFrame()
        val parsedReconnect = KswBluetoothConfig.readZbtFrame(reconnect.inputStream())!!
        assertEquals(KswBluetoothConfig.ZBT_MSG_RECONN_HANDLE, parsedReconnect.msgType)
        assertEquals(
            hexBytes("080110011808").toList(),
            parsedReconnect.payload.toList(),
        )

        val busyProbe = KswBluetoothProbeResult(
            adbAccess = LocalAdb.Access.UNREACHABLE,
            zlinkZbtPortOpen = true,
            zlinkZbtBusy = true,
        )
        assertTrue(busyProbe.zlinkZbtBusy)
        assertEquals(WirelessBluetoothMode.KSW_AUTO, busyProbe.recommendedMode())
    }

    private fun hexBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    @Test fun classifiesGocsdkAtRepliesAndDetectsEmbeddedIap2Frames() {
        assertEquals(KswBluetoothConfig.AtReplyKind.CONNECTED, KswBluetoothConfig.classifyAtReply("SP1"))
        assertEquals(KswBluetoothConfig.AtReplyKind.CONNECTED, KswBluetoothConfig.classifyAtReply("OK"))
        assertEquals(KswBluetoothConfig.AtReplyKind.REJECTED, KswBluetoothConfig.classifyAtReply("The CMD Is Not Find"))
        assertEquals(KswBluetoothConfig.AtReplyKind.REJECTED, KswBluetoothConfig.classifyAtReply("ERROR"))
        assertEquals(KswBluetoothConfig.AtReplyKind.REJECTED, KswBluetoothConfig.classifyAtReply("ER"))
        assertEquals(KswBluetoothConfig.AtReplyKind.IGNORED, KswBluetoothConfig.classifyAtReply("MF0"))

        assertTrue(KswBluetoothConfig.startsWithIap2Frame(byteArrayOf(0xFF.toByte(), 0x5A, 0x00, 0x09)))
        assertTrue(KswBluetoothConfig.startsWithIap2Frame(byteArrayOf(0xFF.toByte(), 0x55, 0x02, 0x00, 0xEE.toByte(), 0x10)))
        assertFalse(KswBluetoothConfig.startsWithIap2Frame("OK\r\n".toByteArray()))

        val withPrefix = "ER\r\n".toByteArray() + byteArrayOf(0xFF.toByte(), 0x55, 0x02, 0x00, 0xEE.toByte(), 0x10)
        assertEquals(4, KswBluetoothConfig.findIap2StartOffset(withPrefix))
        assertEquals(-1, KswBluetoothConfig.findIap2StartOffset("ER\r\nOK\r\n".toByteArray()))
        assertTrue(KswBluetoothConfig.looksLikeAsciiControlOutput("ER\r\nOK\r\n".toByteArray()))
        assertFalse(KswBluetoothConfig.looksLikeAsciiControlOutput(withPrefix))
    }

    @Test fun extractsRedactorSafeProtocolTokensFromBinaryBytes() {
        val blob = (
            "\u0000/dev/socket/goc_control\u0000/dev/socket/goc_data\u0000blinkbt_aec_socket\u0000" +
                "spp_connect_by_uuid\u0000iap2_rfcomm_open\u0000carplay_token_pass\u0000" +
                "iap2_name_key\u0000AT+BTDATA\u0000"
            ).toByteArray(Charsets.ISO_8859_1)
        val tokens = KswBluetoothConfig.extractProtocolTokensFromBytes(blob)
        assertTrue("Expected goc_control in $tokens", tokens.any { "goc_control" in it })
        assertTrue("Expected goc_data in $tokens", tokens.any { "goc_data" in it })
        assertTrue("Expected spp_connect_by_uuid in $tokens", "spp_connect_by_uuid" in tokens)
        assertTrue("Expected iap2_rfcomm_open in $tokens", "iap2_rfcomm_open" in tokens)
        assertTrue("Expected AT+BTDATA in $tokens", "AT+BTDATA" in tokens)
        assertFalse("Must drop token/pass words: $tokens", tokens.any { "token" in it || "pass" in it })
        assertFalse("Must drop name/key words: $tokens", tokens.any { "name" in it || "key" in it })
    }

    @Test fun selectsBestTargetDeviceAndRecommendedMode() {
        val obd = KswBluetoothDevice("AA:BB:CC:DD:EE:01", "OBD2", "bt_conf", connected = true)
        val iphone = KswBluetoothDevice("AA:BB:CC:DD:EE:02", "Kristof's iPhone", "bt_conf", connected = false)
        assertEquals(iphone, KswBluetoothConfig.selectTargetDevice(listOf(obd, iphone), null))
        assertEquals("11:22:33:44:55:66", KswBluetoothConfig.selectTargetDevice(listOf(obd, iphone), "112233445566")?.address)

        assertEquals(
            WirelessBluetoothMode.KSW_AUTO,
            KswBluetoothProbeResult(adbAccess = LocalAdb.Access.READY, dataSockets = listOf("/dev/socket/goc_spp")).recommendedMode(),
        )
        assertEquals(
            WirelessBluetoothMode.KSW_AUTO,
            KswBluetoothProbeResult(adbAccess = LocalAdb.Access.READY, serialNodes = listOf("/dev/zj_bt_serial")).recommendedMode(),
        )
        assertEquals(
            WirelessBluetoothMode.ANDROID_COMPAT_RFCOMM,
            KswBluetoothProbeResult(adbAccess = LocalAdb.Access.READY, androidBtEnabled = true).recommendedMode(),
        )
        assertEquals(
            WirelessBluetoothMode.WIFI_ONLY_NO_BLUETOOTH,
            KswBluetoothProbeResult(adbAccess = LocalAdb.Access.UNREACHABLE, androidBtEnabled = false).recommendedMode(),
        )
    }

    @Test fun wirelessBluetoothModeFlagsAndPersistenceRoundTrip() {
        for (mode in WirelessBluetoothMode.entries) {
            assertEquals(mode, WirelessBluetoothMode.fromPersisted(mode.persistedValue))
        }
        assertEquals(WirelessBluetoothMode.ANDROID_SYSTEM, WirelessBluetoothMode.fromPersisted("unknown"))
        assertTrue(WirelessBluetoothMode.ANDROID_SYSTEM.usesAndroidBluetoothPermissions)
        assertTrue(WirelessBluetoothMode.ANDROID_COMPAT_RFCOMM.usesAndroidBluetoothPermissions)
        assertFalse(WirelessBluetoothMode.KSW_AUTO.usesAndroidBluetoothPermissions)
        assertFalse(WirelessBluetoothMode.KSW_GOCSDK_SOCKET.usesAndroidBluetoothPermissions)
        assertFalse(WirelessBluetoothMode.KSW_GOCSDK_SERIAL.usesAndroidBluetoothPermissions)
        assertFalse(WirelessBluetoothMode.WIFI_ONLY_NO_BLUETOOTH.usesAndroidBluetoothPermissions)
        assertFalse(WirelessBluetoothMode.WIFI_ONLY_NO_BLUETOOTH.requiresPairedPhoneSelection)
        assertTrue(WirelessBluetoothMode.KSW_AUTO.requiresPairedPhoneSelection)
    }
}
