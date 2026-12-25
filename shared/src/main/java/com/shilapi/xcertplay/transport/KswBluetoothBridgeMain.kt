package com.shilapi.xcertplay.transport

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Process
import android.util.Base64
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.system.exitProcess

/**
 * Privileged helper run through `LocalAdb` (`app_process /system/bin`), mirroring
 * [com.shilapi.xcertplay.network.CarHotspotStartMain].
 *
 * On KSW / Witstek / NWD head units, `/dev/socket/goc_spp`, `/dev/zj_bt_serial`, `/dev/rf_serial`,
 * `/dev/goc_serial`, and `/data/goc/bt_conf.ini` are owned by root/bluetooth and inaccessible
 * from an ordinary app UID. Running this helper under ADB root/shell lets DiPlay:
 * - `probe [customPath]`: inspect KSW's Bluetooth daemon, binaries, sockets, serial nodes, and paired MACs
 * - `bridge <strategy> <targetMac> [customPath]`: open the iAP2 RFCOMM channel through `gocsdk`
 *   using the requested sub-strategy and forward raw binary bytes over an authenticated loopback TCP socket
 * - `enable-bt`: enable Android's built-in Bluetooth stack (`svc bluetooth enable`)
 */
object KswBluetoothBridgeMain {
    internal const val PROBE_HEADER = "DIPLAY_KSW_BT_PROBE_V1"
    internal const val BRIDGE_HEADER = "DIPLAY_KSW_BT_BRIDGE_V1"
    internal const val EVENT_HEADER = "DIPLAY_KSW_BT_EVENT_V1"
    internal const val ENABLE_HEADER = "DIPLAY_KSW_BT_ENABLE_V1"
    internal const val CTRL_HEADER = "DIPLAY_KSW_BT_CTRL_V1"

    private const val CMD_PROBE = "probe"
    private const val CMD_BRIDGE = "bridge"
    private const val CMD_ENABLE_BT = "enable-bt"
    private const val CMD_CTRL = "ctrl"

    private const val PROBE_DEADLINE_MS = 12_000L
    private const val ENABLE_DEADLINE_MS = 10_000L
    private const val CTRL_DEADLINE_MS = 12_000L
    private const val CTRL_SPP_REFRESH_GAP_MS = 1_500L
    private const val CTRL_HFP_CYCLE_GAP_MS = 2_500L
    private const val BRIDGE_HANDSHAKE_TIMEOUT_MS = 15_000
    private const val BRIDGE_MAX_LIFETIME_MS = 15 * 60 * 1_000L
    private const val FIRST_IAP2_TIMEOUT_MS = 8_000L
    private const val FIRST_IAP2_INBAND_TIMEOUT_MS = 10_000L
    private const val BINARY_SCAN_MAX_BYTES = 8 * 1024 * 1024
    private const val BINARY_SCAN_CHUNK_BYTES = 64 * 1024

    @JvmStatic
    fun main(args: Array<String>) {
        when (args.firstOrNull()) {
            CMD_PROBE -> {
                armDeadline(PROBE_DEADLINE_MS)
                val customPath = args.getOrNull(1)?.trim()?.takeIf { it.isNotEmpty() }
                val payload = runCatching { runProbe(customPath) }
                    .getOrElse { "error|${b64(it.javaClass.simpleName + ":" + it.message.orEmpty())}" }
                println("$PROBE_HEADER|$payload")
                System.out.flush()
                exitProcess(0)
            }
            CMD_ENABLE_BT -> {
                armDeadline(ENABLE_DEADLINE_MS)
                val payload = runCatching { runEnableBt() }
                    .getOrElse { "error|${b64(it.javaClass.simpleName + ":" + it.message.orEmpty())}" }
                println("$ENABLE_HEADER|$payload")
                System.out.flush()
                exitProcess(0)
            }
            CMD_CTRL -> {
                armDeadline(CTRL_DEADLINE_MS)
                val action = args.getOrNull(1)?.lowercase(Locale.US).orEmpty()
                val targetMac = args.getOrNull(2)?.trim()?.takeUnless { it.isEmpty() || it == "-" }
                val customPath = args.getOrNull(3)?.trim()?.takeIf { it.isNotEmpty() }
                val payload = runCatching { runControl(action, targetMac, customPath) }
                    .getOrElse { "error|${b64(it.javaClass.simpleName + ":" + it.message.orEmpty())}" }
                println("$CTRL_HEADER|$payload")
                System.out.flush()
                exitProcess(0)
            }
            CMD_BRIDGE -> {
                armDeadline(BRIDGE_MAX_LIFETIME_MS)
                val strategy = args.getOrNull(1)?.lowercase(Locale.US) ?: "auto"
                val targetMac = args.getOrNull(2).orEmpty()
                val customPath = args.getOrNull(3)?.trim()?.takeIf { it.isNotEmpty() }
                try {
                    runBridge(strategy, targetMac, customPath)
                } catch (error: Throwable) {
                    val detail = "${error.javaClass.simpleName}: ${error.message.orEmpty()}"
                    println("$BRIDGE_HEADER|error|${b64(detail)}")
                    System.out.flush()
                    exitProcess(1)
                }
                exitProcess(0)
            }
            else -> {
                println("$PROBE_HEADER|error|${b64("usage")}")
                System.out.flush()
                exitProcess(2)
            }
        }
    }

    private fun armDeadline(millis: Long) {
        Thread({
            Thread.sleep(millis)
            exitProcess(2)
        }, "ksw-bt-helper-deadline").apply {
            isDaemon = true
            start()
        }
    }

    private fun runProbe(customPath: String?): String {
        val uid = runCatching { Process.myUid() }.getOrDefault(-1)
        val (gocsdkPids, btProcesses) = inspectBtProcesses()
        val gocsdkRunning = gocsdkPids.isNotEmpty()
        val binaryInfo = inspectGocsdkBinaries(gocsdkPids)
        val (unixData, unixCtrl, unixOther) = readProcNetUnix()
        val devSocketOther = scanDevSocketDirectory()

        val dataSockets = LinkedHashSet<String>()
        val serialNodes = LinkedHashSet<String>()
        val otherSockets = LinkedHashSet<String>()
        if (customPath != null) {
            if (isSocketPath(customPath)) dataSockets.add(customPath)
            if (pathExistsOrAbstract(customPath, unixData + unixCtrl)) serialNodes.add(customPath)
        }
        for (path in KswBluetoothConfig.DEFAULT_DATA_SOCKETS) {
            if (pathExistsOrAbstract(path, unixData)) dataSockets.add(path)
        }
        dataSockets.addAll(unixData)
        for (path in KswBluetoothConfig.DEFAULT_SERIAL_NODES) {
            if (pathExistsOrAbstract(path, unixCtrl)) serialNodes.add(path)
        }
        serialNodes.addAll(unixCtrl)
        otherSockets.addAll(unixOther)
        otherSockets.addAll(devSocketOther)
        otherSockets.removeAll(dataSockets)
        otherSockets.removeAll(serialNodes)

        var localMac: String? = null
        val devices = LinkedHashMap<String, KswBluetoothDevice>()
        fun merge(foundLocal: String?, foundDevices: List<KswBluetoothDevice>) {
            if (localMac == null && foundLocal != null) localMac = foundLocal
            for (d in foundDevices) {
                val existing = devices[d.address]
                devices[d.address] = KswBluetoothDevice(
                    address = d.address,
                    name = d.name?.takeIf { it.isNotBlank() } ?: existing?.name,
                    source = existing?.source ?: d.source,
                    connected = d.connected || (existing?.connected == true),
                )
            }
        }

        for (confPath in KswBluetoothConfig.DEFAULT_CONFIG_FILES) {
            val text = readFileBounded(confPath, 65_536) ?: continue
            val (loc, devs) = KswBluetoothConfig.parseBtConf(text, File(confPath).name)
            merge(loc, devs)
        }

        val settingsDump = buildString {
            for (ns in listOf("system", "global", "secure")) {
                execShellOutput(listOf("settings", "list", ns), 2_000)?.let {
                    append(it)
                    append('\n')
                }
            }
        }
        if (settingsDump.isNotEmpty()) {
            val (loc, devs) = KswBluetoothConfig.parseKswSettingsDump(settingsDump)
            merge(loc, devs)
        }
        localMac?.let { devices.remove(it) }

        val androidBt = execShellOutput(listOf("settings", "get", "global", "bluetooth_on"), 1_500)
            ?.trim()?.let { it == "1" }

        val devicesField = devices.values.joinToString("\n") { d ->
            "${d.address}\t${d.name.orEmpty().replace('\t', ' ').replace('\n', ' ')}\t${d.source}\t${if (d.connected) "1" else "0"}"
        }
        return listOf(
            "ok",
            uid.toString(),
            if (gocsdkRunning) "1" else "0",
            when (binaryInfo.sppByUuid) { true -> "1"; false -> "0"; null -> "?" },
            b64(dataSockets.joinToString(",")),
            b64(serialNodes.joinToString(",")),
            b64(localMac.orEmpty()),
            b64(devicesField),
            when (androidBt) { true -> "1"; false -> "0"; null -> "?" },
            b64(binaryInfo.primaryBinary.orEmpty()),
            b64(binaryInfo.atCommands.joinToString(",")),
            b64(btProcesses.joinToString(",")),
            b64(otherSockets.take(12).joinToString(",")),
            binaryInfo.primaryBinaryBytes?.toString().orEmpty(),
            b64(binaryInfo.libs.take(8).joinToString(",")),
            b64(binaryInfo.protocolTokens.take(28).joinToString(",")),
        ).joinToString("|")
    }

    private fun runEnableBt(): String {
        val cmd1 = execShellExit(listOf("svc", "bluetooth", "enable"), 4_000)
        val cmd2 = if (cmd1 == 0) 0 else execShellExit(listOf("cmd", "bluetooth_manager", "enable"), 4_000)
        return if (cmd1 == 0 || cmd2 == 0) "ok|enabled" else "error|${b64("exit=$cmd1,$cmd2")}"
    }

    /**
     * Issues write-only `AT#` commands to `gocsdk`'s serial control node (e.g. `/dev/goc_serial`)
     * without opening the node for reading, so the head unit's stock Bluetooth app never loses
     * responses. Used to refresh a stale CarPlay iAP2 RFCOMM channel or reconnect HFP when ZBT
     * port 3152 starts silently.
     */
    private fun runControl(action: String, targetMacRaw: String?, customPath: String?): String {
        val candidates = LinkedHashSet<String>()
        if (customPath != null && !isSocketPath(customPath) && File(customPath).exists()) {
            candidates.add(customPath)
        }
        for (p in KswBluetoothConfig.DEFAULT_SERIAL_NODES) {
            if (!isSocketPath(p) && File(p).exists()) candidates.add(p)
        }
        val node = candidates.firstOrNull()
            ?: return "error|${b64("no_serial_node")}"

        fun writeCmd(cmd: String) {
            FileOutputStream(node).use { out ->
                out.write(cmd.toByteArray(Charsets.US_ASCII))
                out.flush()
            }
        }

        return when (action) {
            KswBluetoothConfig.CTRL_ACTION_REFRESH_SPP -> {
                val connectCmd = KswBluetoothConfig.buildGocSerialIap2ConnectCommand(targetMacRaw)
                    ?: return "error|${b64("missing_target_mac")}"
                writeCmd(KswBluetoothConfig.buildGocSerialSppDisconnectCommand())
                Thread.sleep(CTRL_SPP_REFRESH_GAP_MS)
                writeCmd(connectCmd)
                "ok|$action|${b64(node)}"
            }
            KswBluetoothConfig.CTRL_ACTION_CYCLE_HFP -> {
                writeCmd(KswBluetoothConfig.buildGocSerialDeviceDisconnectCommand())
                Thread.sleep(CTRL_HFP_CYCLE_GAP_MS)
                writeCmd(KswBluetoothConfig.buildGocSerialHfpConnectCommand(targetMacRaw))
                "ok|$action|${b64(node)}"
            }
            KswBluetoothConfig.CTRL_ACTION_CONNECT_HFP -> {
                writeCmd(KswBluetoothConfig.buildGocSerialHfpConnectCommand(targetMacRaw))
                "ok|$action|${b64(node)}"
            }
            KswBluetoothConfig.CTRL_ACTION_DISCONNECT_BT -> {
                writeCmd(KswBluetoothConfig.buildGocSerialDeviceDisconnectCommand())
                "ok|$action|${b64(node)}"
            }
            else -> "error|${b64("unknown_action:$action")}"
        }
    }

    private fun runBridge(strategy: String, targetMacRaw: String, customPath: String?) {
        val targetMac = KswBluetoothConfig.normalizeColonMac(targetMacRaw)
            ?: throw IOException("Invalid target Bluetooth MAC")
        val (unixData, unixCtrl, unixOther) = readProcNetUnix()
        val allUnix = (unixData + unixCtrl + unixOther).distinct()

        val opened = when (strategy) {
            KswBluetoothConfig.STRATEGY_GOC_CTRL_DATA ->
                openGocControlWithDataSocket(
                    strategy = KswBluetoothConfig.STRATEGY_GOC_CTRL_DATA,
                    targetMac = targetMac,
                    customPath = customPath,
                    preferredDataSockets = KswBluetoothConfig.DEFAULT_GOC_DATA_SOCKETS,
                    allUnix = allUnix,
                )
            KswBluetoothConfig.STRATEGY_GOC_CTRL_SPP ->
                openGocControlWithDataSocket(
                    strategy = KswBluetoothConfig.STRATEGY_GOC_CTRL_SPP,
                    targetMac = targetMac,
                    customPath = customPath,
                    preferredDataSockets = listOf("/dev/socket/goc_spp", "@goc_spp"),
                    allUnix = allUnix,
                )
            KswBluetoothConfig.STRATEGY_GOC_DATA_INBAND ->
                openSocketInbandAt(
                    targetMac = targetMac,
                    customPath = customPath,
                    unixData = allUnix,
                    preferredDataSockets = KswBluetoothConfig.DEFAULT_GOC_DATA_SOCKETS,
                    strategyName = KswBluetoothConfig.STRATEGY_GOC_DATA_INBAND,
                )
            KswBluetoothConfig.STRATEGY_SOCKET_CTRL_AFTER, "socket" ->
                openSocketCtrlAfter(targetMac, customPath, unixData, unixCtrl)
            KswBluetoothConfig.STRATEGY_SOCKET_INBAND ->
                openSocketInbandAt(
                    targetMac = targetMac,
                    customPath = customPath,
                    unixData = unixData,
                    preferredDataSockets = listOf("/dev/socket/goc_spp", "@goc_spp"),
                    strategyName = KswBluetoothConfig.STRATEGY_SOCKET_INBAND,
                )
            KswBluetoothConfig.STRATEGY_SOCKET_PASSIVE ->
                openSocketPassive(customPath, unixData)
            KswBluetoothConfig.STRATEGY_SOCKET_CTRL_BEFORE ->
                openSocketCtrlBefore(targetMac, customPath, unixData, unixCtrl)
            KswBluetoothConfig.STRATEGY_SERIAL ->
                openGocsdkSerialLink(targetMac, customPath, unixCtrl)
            else -> {
                var lastError: Throwable? = null
                runCatching {
                    openGocControlWithDataSocket(
                        strategy = KswBluetoothConfig.STRATEGY_GOC_CTRL_DATA,
                        targetMac = targetMac,
                        customPath = customPath,
                        preferredDataSockets = KswBluetoothConfig.DEFAULT_GOC_DATA_SOCKETS,
                        allUnix = allUnix,
                    )
                }.onFailure { lastError = it }.getOrNull()
                    ?: runCatching { openSocketCtrlAfter(targetMac, customPath, unixData, unixCtrl) }
                        .onFailure { lastError = it }
                        .getOrNull()
                    ?: runCatching { openGocsdkSerialLink(targetMac, customPath, unixCtrl) }
                        .onFailure { lastError = it }
                        .getOrNull()
                    ?: throw IOException(
                        "No KSW GOCSDK socket or serial link succeeded (${lastError?.message ?: "unavailable"})",
                        lastError,
                    )
            }
        }

        val token = randomToken()
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        try {
            server.soTimeout = BRIDGE_HANDSHAKE_TIMEOUT_MS
            val port = server.localPort
            println(
                "$BRIDGE_HEADER|ok|$port|$token|${opened.strategy}|${b64(opened.path)}|${b64(opened.diag)}",
            )
            System.out.flush()

            val client = server.accept()
            server.close()
            try {
                client.tcpNoDelay = true
                client.soTimeout = BRIDGE_HANDSHAKE_TIMEOUT_MS
                val clientIn = BufferedInputStream(client.getInputStream())
                val clientOut = client.getOutputStream()
                val receivedToken = readAsciiLine(clientIn, 128)
                if (receivedToken != token) {
                    throw IOException("Loopback bridge authentication failed")
                }
                client.soTimeout = 0
                clientOut.write("OK\n".toByteArray(Charsets.US_ASCII))
                clientOut.flush()

                pumpFullDuplex(opened, client, clientIn, clientOut)
            } finally {
                runCatching { client.close() }
            }
        } finally {
            runCatching { server.close() }
            runCatching { opened.close() }
        }
    }

    /**
     * Dedicated daemon reader around an [InputStream] that never relies on [InputStream.available]
     * (which frequently returns 0 on Linux PTY/char devices and Unix sockets).
     */
    private class AsyncStreamReader(
        private val stream: InputStream,
        threadName: String,
    ) : Closeable {
        private sealed class Chunk {
            class Data(val bytes: ByteArray) : Chunk()
            class Eof(val error: Throwable? = null) : Chunk()
        }

        private val queue = LinkedBlockingQueue<Chunk>(128)
        private val closed = AtomicBoolean(false)
        private val buffered = ByteArrayOutputStream()

        private val thread = Thread({
            val buf = ByteArray(4_096)
            try {
                while (!closed.get()) {
                    val n = stream.read(buf)
                    if (n < 0) {
                        queue.offer(Chunk.Eof(null))
                        break
                    }
                    if (n > 0) {
                        queue.offer(Chunk.Data(buf.copyOf(n)), 2, TimeUnit.SECONDS)
                    }
                }
            } catch (error: Throwable) {
                queue.offer(Chunk.Eof(error))
            }
        }, threadName).apply {
            isDaemon = true
            start()
        }

        /** Drains bytes arriving within [waitMillis]; returns (bytes, eofReached). */
        fun drainFor(waitMillis: Long, stopWhen: (ByteArray) -> Boolean = { false }): Pair<ByteArray, Boolean> {
            val out = ByteArrayOutputStream()
            if (buffered.size() > 0) {
                out.write(buffered.toByteArray())
                buffered.reset()
            }
            val deadline = System.nanoTime() + waitMillis * 1_000_000L
            while (true) {
                val remainingMs = (deadline - System.nanoTime()) / 1_000_000L
                if (remainingMs <= 0) return out.toByteArray() to false
                val item = queue.poll(minOf(remainingMs, 50L), TimeUnit.MILLISECONDS) ?: continue
                when (item) {
                    is Chunk.Eof -> return out.toByteArray() to true
                    is Chunk.Data -> {
                        out.write(item.bytes)
                        val snapshot = out.toByteArray()
                        if (stopWhen(snapshot)) return snapshot to false
                    }
                }
            }
        }

        /** Puts back bytes that belong to the upcoming binary iAP2 stream. */
        fun pushBack(bytes: ByteArray) {
            if (bytes.isNotEmpty()) buffered.write(bytes)
        }

        /** Blocking read of the next chunk with optional timeout; returns (null, null) on EOF, (ByteArray(0), null) on timeout. */
        fun takeNext(timeoutMillis: Long = 0L): Pair<ByteArray?, Throwable?> {
            if (buffered.size() > 0) {
                val bytes = buffered.toByteArray()
                buffered.reset()
                return bytes to null
            }
            val item = if (timeoutMillis > 0L) {
                queue.poll(timeoutMillis, TimeUnit.MILLISECONDS) ?: return ByteArray(0) to null
            } else {
                queue.take()
            }
            return when (item) {
                is Chunk.Data -> item.bytes to null
                is Chunk.Eof -> null to item.error
            }
        }

        override fun close() {
            closed.set(true)
            runCatching { stream.close() }
            thread.interrupt()
        }
    }

    private class OpenedBtLink(
        val strategy: String,
        val path: String,
        val diag: String,
        val reader: AsyncStreamReader,
        val output: OutputStream,
        private val controlOutput: OutputStream? = null,
        val controlReader: AsyncStreamReader? = null,
        private val sendDisconnectOnClose: Boolean = false,
        private val closeables: List<Closeable>,
        val initialBytes: ByteArray = ByteArray(0),
        val atSgHexMode: Boolean = false,
        val firstIap2TimeoutMs: Long = FIRST_IAP2_TIMEOUT_MS,
    ) : Closeable {
        override fun close() {
            if (sendDisconnectOnClose) {
                controlOutput?.let { ctrl ->
                    for (cmd in KswBluetoothConfig.disconnectCommands()) {
                        runCatching {
                            ctrl.write(cmd.toByteArray(Charsets.US_ASCII))
                            ctrl.flush()
                        }
                    }
                }
            }
            runCatching { reader.close() }
            runCatching { controlReader?.close() }
            for (c in closeables) runCatching { c.close() }
        }
    }

    /**
     * Connects to the dedicated Unix control socket (`/dev/socket/goc_control`) — which gives us a
     * private fd that does NOT race with `GocsdkService` on `/dev/goc_serial` — sends 128-bit iAP2
     * `AT#SR` / `AT#SP`, and pairs it with `/dev/socket/goc_data` (or `/dev/socket/goc_spp`).
     */
    private fun openGocControlWithDataSocket(
        strategy: String,
        targetMac: String,
        customPath: String?,
        preferredDataSockets: List<String>,
        allUnix: List<String>,
    ): OpenedBtLink {
        val ctrlCandidates = LinkedHashSet<String>()
        for (p in KswBluetoothConfig.DEFAULT_GOC_CONTROL_SOCKETS) {
            if (pathExistsOrAbstract(p, allUnix)) ctrlCandidates.add(p)
        }
        allUnix.filter { "goc_control" in it.lowercase(Locale.US) }.forEach { ctrlCandidates.add(it) }
        if (ctrlCandidates.isEmpty()) {
            throw IOException("No /dev/socket/goc_control socket found")
        }

        val dataCandidates = LinkedHashSet<String>()
        if (customPath != null && isSocketPath(customPath)) dataCandidates.add(customPath)
        for (p in preferredDataSockets) {
            if (pathExistsOrAbstract(p, allUnix)) dataCandidates.add(p)
        }
        for (p in KswBluetoothConfig.DEFAULT_DATA_SOCKETS) {
            if (pathExistsOrAbstract(p, allUnix)) dataCandidates.add(p)
        }
        if (dataCandidates.isEmpty()) {
            throw IOException("No GOCSDK data socket found (${preferredDataSockets.joinToString(",")})")
        }

        val closeables = mutableListOf<Closeable>()
        val (ctrlSocket, ctrlPath) = connectDataSocketWithRetry(ctrlCandidates, 2_000L)
            ?: throw IOException("Could not connect to GOCSDK control socket (${ctrlCandidates.joinToString(",")})")
        closeables.add(ctrlSocket)
        val ctrlReader = AsyncStreamReader(ctrlSocket.inputStream, "ksw-goc-ctrl-reader")
        val ctrlOut = ctrlSocket.outputStream

        val (dataSocket, dataPath) = connectDataSocketWithRetry(dataCandidates, 2_500L)
            ?: run {
                runCatching { ctrlReader.close() }
                closeables.forEach { runCatching { it.close() } }
                throw IOException("Could not connect to GOCSDK data socket (${dataCandidates.joinToString(",")})")
            }
        closeables.add(dataSocket)
        val dataReader = AsyncStreamReader(dataSocket.inputStream, "ksw-goc-data-reader")

        val ctrlRes = issueSppConnectSequence(ctrlOut, ctrlReader, targetMac, preserveIap2Bytes = false)
        val (dataPeek, _) = dataReader.drainFor(250L) { KswBluetoothConfig.findIap2StartOffset(it) >= 0 }
        val iap2Offset = KswBluetoothConfig.findIap2StartOffset(dataPeek)
        val initial = if (iap2Offset >= 0) dataPeek.copyOfRange(iap2Offset, dataPeek.size) else ByteArray(0)
        val dataPeekDiag = if (dataPeek.isEmpty()) "" else " dataPeek=${KswBluetoothConfig.sanitizeAtReplySummary(dataPeek)}"
        return OpenedBtLink(
            strategy = strategy,
            path = "$dataPath ctrl=$ctrlPath",
            diag = "gocCtrl=${ctrlRes.diag}$dataPeekDiag",
            reader = dataReader,
            output = dataSocket.outputStream,
            controlOutput = ctrlOut,
            controlReader = ctrlReader,
            sendDisconnectOnClose = true,
            closeables = closeables,
            initialBytes = initial,
            firstIap2TimeoutMs = FIRST_IAP2_TIMEOUT_MS,
        )
    }

    /** Sub-strategy: send 128-bit iAP2 AT#SR/AT#SP on `/dev/goc_serial`, THEN connect `/dev/socket/goc_spp`. */
    private fun openSocketCtrlAfter(
        targetMac: String,
        customPath: String?,
        unixData: List<String>,
        unixCtrl: List<String>,
    ): OpenedBtLink {
        val dataCandidates = resolveDataSocketCandidates(customPath, unixData)
        val ctrlCandidates = resolveControlCandidates(customPath, unixCtrl)
        val closeables = mutableListOf<Closeable>()
        var ctrlOut: OutputStream? = null
        var ctrlReader: AsyncStreamReader? = null
        var ctrlPath: String? = null
        var ctrlSummary = "no_ctrl"

        for (candidate in ctrlCandidates) {
            val openedCtrl = runCatching { openEndpoint(candidate, configureRaw = false) }.getOrNull() ?: continue
            val reader = AsyncStreamReader(openedCtrl.first, "ksw-ctrl-reader")
            ctrlReader = reader
            ctrlOut = openedCtrl.second
            closeables.addAll(openedCtrl.third)
            ctrlPath = candidate
            val res = issueSppConnectSequence(ctrlOut, reader, targetMac, preserveIap2Bytes = false)
            ctrlSummary = res.diag
            break
        }

        val (finalSocket, connectedDataPath) = connectDataSocketWithRetry(dataCandidates, 3_500L)
            ?: run {
                runCatching { ctrlReader?.close() }
                closeables.forEach { runCatching { it.close() } }
                throw IOException("Could not connect to GOCSDK data socket (${dataCandidates.joinToString(",")})")
            }
        closeables.add(finalSocket)
        val dataReader = AsyncStreamReader(finalSocket.inputStream, "ksw-data-reader")
        val desc = listOfNotNull(connectedDataPath, ctrlPath?.let { "ctrl=$it" }).joinToString(" ")
        return OpenedBtLink(
            strategy = KswBluetoothConfig.STRATEGY_SOCKET_CTRL_AFTER,
            path = desc,
            diag = "ctrl=$ctrlSummary",
            reader = dataReader,
            output = finalSocket.outputStream,
            controlOutput = ctrlOut,
            controlReader = ctrlReader,
            sendDisconnectOnClose = ctrlOut != null,
            closeables = closeables,
        )
    }

    /** Sub-strategy: connect a data socket (`goc_spp` or `goc_data`) and send 128-bit iAP2 AT#SR/AT#SP IN-BAND. */
    private fun openSocketInbandAt(
        targetMac: String,
        customPath: String?,
        unixData: List<String>,
        preferredDataSockets: List<String> = emptyList(),
        strategyName: String = KswBluetoothConfig.STRATEGY_SOCKET_INBAND,
    ): OpenedBtLink {
        val dataCandidates = LinkedHashSet<String>()
        if (customPath != null && isSocketPath(customPath)) dataCandidates.add(customPath)
        for (p in preferredDataSockets) {
            if (pathExistsOrAbstract(p, unixData)) dataCandidates.add(p)
        }
        dataCandidates.addAll(resolveDataSocketCandidates(customPath, unixData))
        val (finalSocket, connectedDataPath) = connectDataSocketWithRetry(dataCandidates, 2_000L)
            ?: throw IOException("Could not connect to GOCSDK data socket (${dataCandidates.joinToString(",")})")
        val dataReader = AsyncStreamReader(finalSocket.inputStream, "ksw-inband-reader")
        val out = finalSocket.outputStream
        val res = issueSppConnectSequence(out, dataReader, targetMac, preserveIap2Bytes = true)
        if (res.eofReached) {
            runCatching { dataReader.close() }
            runCatching { finalSocket.close() }
            throw IOException("GOCSDK socket closed during in-band AT setup (${res.diag})")
        }
        return OpenedBtLink(
            strategy = strategyName,
            path = connectedDataPath,
            diag = "inband=${res.diag} sgMode=${res.atSgDetected}",
            reader = dataReader,
            output = out,
            controlOutput = out,
            sendDisconnectOnClose = true,
            closeables = listOf(finalSocket),
            initialBytes = res.initialIap2Bytes,
            atSgHexMode = res.atSgDetected,
            firstIap2TimeoutMs = FIRST_IAP2_INBAND_TIMEOUT_MS,
        )
    }

    /** Sub-strategy: connect `/dev/socket/goc_spp` passively without touching `/dev/goc_serial` or sending AT#. */
    private fun openSocketPassive(
        customPath: String?,
        unixData: List<String>,
    ): OpenedBtLink {
        val dataCandidates = resolveDataSocketCandidates(customPath, unixData)
        val (finalSocket, connectedDataPath) = connectDataSocketWithRetry(dataCandidates, 2_000L)
            ?: throw IOException("Could not connect to GOCSDK data socket (${dataCandidates.joinToString(",")})")
        val dataReader = AsyncStreamReader(finalSocket.inputStream, "ksw-passive-reader")
        val (peek, eof) = dataReader.drainFor(250L) { KswBluetoothConfig.findIap2StartOffset(it) >= 0 }
        if (eof && peek.isEmpty()) {
            runCatching { dataReader.close() }
            runCatching { finalSocket.close() }
            throw IOException("GOCSDK socket closed immediately in passive mode")
        }
        val iap2Offset = KswBluetoothConfig.findIap2StartOffset(peek)
        val initial = if (iap2Offset >= 0) peek.copyOfRange(iap2Offset, peek.size) else ByteArray(0)
        val diag = "passivePeek=${KswBluetoothConfig.sanitizeAtReplySummary(peek)}"
        return OpenedBtLink(
            strategy = KswBluetoothConfig.STRATEGY_SOCKET_PASSIVE,
            path = connectedDataPath,
            diag = diag,
            reader = dataReader,
            output = finalSocket.outputStream,
            controlOutput = null,
            sendDisconnectOnClose = false,
            closeables = listOf(finalSocket),
            initialBytes = initial,
        )
    }

    /** Sub-strategy: connect `/dev/socket/goc_spp` BEFORE sending 128-bit iAP2 AT#SR/AT#SP on `/dev/goc_serial`. */
    private fun openSocketCtrlBefore(
        targetMac: String,
        customPath: String?,
        unixData: List<String>,
        unixCtrl: List<String>,
    ): OpenedBtLink {
        val dataCandidates = resolveDataSocketCandidates(customPath, unixData)
        val ctrlCandidates = resolveControlCandidates(customPath, unixCtrl)
        val closeables = mutableListOf<Closeable>()

        val (finalSocket, connectedDataPath) = connectDataSocketWithRetry(dataCandidates, 2_000L)
            ?: throw IOException("Could not connect to GOCSDK data socket (${dataCandidates.joinToString(",")})")
        closeables.add(finalSocket)
        val dataReader = AsyncStreamReader(finalSocket.inputStream, "ksw-data-reader")

        var ctrlOut: OutputStream? = null
        var ctrlReader: AsyncStreamReader? = null
        var ctrlPath: String? = null
        var ctrlSummary = "no_ctrl"
        for (candidate in ctrlCandidates) {
            val openedCtrl = runCatching { openEndpoint(candidate, configureRaw = false) }.getOrNull() ?: continue
            val reader = AsyncStreamReader(openedCtrl.first, "ksw-ctrl-reader")
            ctrlReader = reader
            ctrlOut = openedCtrl.second
            closeables.addAll(openedCtrl.third)
            ctrlPath = candidate
            val res = issueSppConnectSequence(ctrlOut, reader, targetMac, preserveIap2Bytes = false)
            ctrlSummary = res.diag
            break
        }
        val desc = listOfNotNull(connectedDataPath, ctrlPath?.let { "ctrl=$it" }).joinToString(" ")
        return OpenedBtLink(
            strategy = KswBluetoothConfig.STRATEGY_SOCKET_CTRL_BEFORE,
            path = desc,
            diag = "ctrlBefore=$ctrlSummary",
            reader = dataReader,
            output = finalSocket.outputStream,
            controlOutput = ctrlOut,
            controlReader = ctrlReader,
            sendDisconnectOnClose = ctrlOut != null,
            closeables = closeables,
        )
    }

    /** Sub-strategy 5: raw `/dev/goc_serial` (or `/dev/zj_bt_serial` / `/dev/rf_serial`). */
    private fun openGocsdkSerialLink(
        targetMac: String,
        customPath: String?,
        unixCtrl: List<String>,
    ): OpenedBtLink {
        val candidates = resolveControlCandidates(customPath, unixCtrl)
        if (candidates.isEmpty()) {
            throw IOException("No KSW serial node found (/dev/zj_bt_serial, /dev/rf_serial, /dev/goc_serial)")
        }

        var lastError: Throwable? = null
        for (candidate in candidates) {
            try {
                val (input, output, closeables) = openEndpoint(candidate, configureRaw = true)
                val reader = AsyncStreamReader(input, "ksw-serial-reader")
                val res = issueSppConnectSequence(output, reader, targetMac, preserveIap2Bytes = true)
                if (res.eofReached) {
                    runCatching { reader.close() }
                    closeables.forEach { runCatching { it.close() } }
                    throw IOException("Serial node closed during AT setup (${res.diag})")
                }
                return OpenedBtLink(
                    strategy = KswBluetoothConfig.STRATEGY_SERIAL,
                    path = candidate,
                    diag = "serial=${res.diag} sgMode=${res.atSgDetected}",
                    reader = reader,
                    output = output,
                    controlOutput = output,
                    sendDisconnectOnClose = true,
                    closeables = closeables,
                    initialBytes = res.initialIap2Bytes,
                    atSgHexMode = res.atSgDetected,
                )
            } catch (error: Throwable) {
                lastError = error
            }
        }
        throw IOException(
            "Could not open KSW serial node (${candidates.joinToString(",")}): ${lastError?.message}",
            lastError,
        )
    }

    private fun resolveDataSocketCandidates(customPath: String?, unixData: List<String>): LinkedHashSet<String> {
        val dataCandidates = LinkedHashSet<String>()
        if (customPath != null && isSocketPath(customPath)) dataCandidates.add(customPath)
        for (p in KswBluetoothConfig.DEFAULT_DATA_SOCKETS) {
            if (pathExistsOrAbstract(p, unixData)) dataCandidates.add(p)
        }
        dataCandidates.addAll(unixData)
        if (dataCandidates.isEmpty()) {
            throw IOException("No GOCSDK SPP socket found (/dev/socket/goc_spp or @goc_spp)")
        }
        return dataCandidates
    }

    private fun resolveControlCandidates(customPath: String?, unixCtrl: List<String>): LinkedHashSet<String> {
        val ctrlCandidates = LinkedHashSet<String>()
        if (customPath != null && !isSocketPath(customPath)) ctrlCandidates.add(customPath)
        for (p in KswBluetoothConfig.DEFAULT_SERIAL_NODES) {
            if (pathExistsOrAbstract(p, unixCtrl)) ctrlCandidates.add(p)
        }
        ctrlCandidates.addAll(unixCtrl)
        return ctrlCandidates
    }

    private fun connectDataSocketWithRetry(
        candidates: Iterable<String>,
        timeoutMillis: Long,
    ): Pair<LocalSocket, String>? {
        val deadline = System.nanoTime() + timeoutMillis * 1_000_000L
        while (true) {
            for (candidate in candidates) {
                val s = runCatching { connectLocalSocket(candidate) }.getOrNull()
                if (s != null) return s to candidate
            }
            if (System.nanoTime() >= deadline) return null
            Thread.sleep(150)
        }
    }

    private data class AtSequenceResult(
        val initialIap2Bytes: ByteArray,
        val diag: String,
        val eofReached: Boolean,
        val atSgDetected: Boolean,
    )

    /**
     * Peeks briefly for an initial banner or already-active iAP2 stream, then sends the 128-bit iAP2
     * `AT#SR` / `AT#SP` sequence. Only tries alternate `AT#SP` syntax variants if the previous `AT#SP`
     * received an explicit rejection (`ER`/`ERROR`/`NOT FIND`/`FAIL`) — never clobbers a silent
     * in-progress dial or `OK` acknowledgement.
     */
    private fun issueSppConnectSequence(
        output: OutputStream,
        reader: AsyncStreamReader,
        targetMac: String,
        preserveIap2Bytes: Boolean,
    ): AtSequenceResult {
        val commands = KswBluetoothConfig.buildSppConnectCommands(targetMac)
        val diagParts = ArrayList<String>(commands.size + 1)
        val (initialPeek, peekEof) = reader.drainFor(250L) { bytes ->
            KswBluetoothConfig.findIap2StartOffset(bytes) >= 0
        }
        if (initialPeek.isNotEmpty() || peekEof) {
            diagParts.add("peek:${KswBluetoothConfig.sanitizeAtReplySummary(initialPeek)}" + if (peekEof) ":EOF" else "")
            val iap2Offset = KswBluetoothConfig.findIap2StartOffset(initialPeek)
            if (preserveIap2Bytes && iap2Offset >= 0) {
                return AtSequenceResult(
                    initialIap2Bytes = initialPeek.copyOfRange(iap2Offset, initialPeek.size),
                    diag = diagParts.joinToString(";"),
                    eofReached = peekEof,
                    atSgDetected = false,
                )
            }
            if (peekEof) {
                return AtSequenceResult(ByteArray(0), diagParts.joinToString(";"), eofReached = true, atSgDetected = false)
            }
        }

        var sgDetected = false
        for (index in commands.indices) {
            val cmd = commands[index]
            val tag = cmd.take(5).trim() + "#$index"
            try {
                output.write(cmd.toByteArray(Charsets.US_ASCII))
                output.flush()
            } catch (error: Throwable) {
                diagParts.add("$tag:writeErr(${error.javaClass.simpleName})")
                return AtSequenceResult(ByteArray(0), diagParts.joinToString(";"), eofReached = true, atSgDetected = false)
            }
            val isSpDial = cmd.startsWith("AT#SP")
            val waitMs = when {
                cmd.startsWith("AT#SR") -> 400L
                index == 1 -> 1_500L
                else -> 700L
            }
            val (probe, eof) = reader.drainFor(waitMs) { bytes ->
                KswBluetoothConfig.findIap2StartOffset(bytes) >= 0 ||
                    String(bytes, Charsets.ISO_8859_1).contains('\n')
            }
            val summary = KswBluetoothConfig.sanitizeAtReplySummary(probe)
            diagParts.add("$tag:$summary" + if (eof) ":EOF" else "")
            if (eof) {
                val iap2Offset = KswBluetoothConfig.findIap2StartOffset(probe)
                val initial = if (preserveIap2Bytes && iap2Offset >= 0) probe.copyOfRange(iap2Offset, probe.size) else ByteArray(0)
                return AtSequenceResult(initial, diagParts.joinToString(";"), eofReached = true, atSgDetected = false)
            }
            if (probe.isEmpty()) {
                // Silent reply after primary AT#SP#1 may mean SDP/RFCOMM dial is in progress; do not clobber it.
                if (isSpDial) {
                    return AtSequenceResult(ByteArray(0), diagParts.joinToString(";"), eofReached = false, atSgDetected = sgDetected)
                }
                continue
            }
            val iap2Offset = KswBluetoothConfig.findIap2StartOffset(probe)
            if (preserveIap2Bytes && iap2Offset >= 0) {
                return AtSequenceResult(
                    probe.copyOfRange(iap2Offset, probe.size),
                    diagParts.joinToString(";"),
                    eofReached = false,
                    atSgDetected = false,
                )
            }
            val text = String(probe, Charsets.ISO_8859_1)
            val lines = text.lineSequence().map(String::trim).filter(String::isNotEmpty).toList()
            val sgBytes = lines.mapNotNull(KswBluetoothConfig::parseAtSgReceiveLine)
            if (sgBytes.isNotEmpty()) {
                sgDetected = true
                val combined = ByteArrayOutputStream().apply { sgBytes.forEach { write(it) } }.toByteArray()
                return AtSequenceResult(
                    initialIap2Bytes = if (preserveIap2Bytes) combined else ByteArray(0),
                    diag = diagParts.joinToString(";"),
                    eofReached = false,
                    atSgDetected = true,
                )
            }
            val kinds = lines.map(KswBluetoothConfig::classifyAtReply)
            if (isSpDial && KswBluetoothConfig.AtReplyKind.CONNECTED in kinds) {
                return AtSequenceResult(ByteArray(0), diagParts.joinToString(";"), eofReached = false, atSgDetected = sgDetected)
            }
            if (isSpDial && KswBluetoothConfig.AtReplyKind.REJECTED !in kinds) {
                // Non-error indication (e.g. status line): don't clobber an active dial with alternate AT#SP formats.
                return AtSequenceResult(ByteArray(0), diagParts.joinToString(";"), eofReached = false, atSgDetected = sgDetected)
            }
        }
        return AtSequenceResult(ByteArray(0), diagParts.joinToString(";"), eofReached = false, atSgDetected = sgDetected)
    }

    private fun pumpFullDuplex(
        bt: OpenedBtLink,
        tcp: Socket,
        tcpIn: InputStream,
        tcpOut: OutputStream,
    ) {
        val startedAtNs = System.nanoTime()
        val txToBt = AtomicLong(0L)
        val rxFromBt = AtomicLong(0L)
        val iap2Synced = AtomicBoolean(bt.initialBytes.isNotEmpty())
        val closeReason = AtomicReference<String>("unknown")
        val sgHexActive = AtomicBoolean(bt.atSgHexMode)
        val droppedAsciiTokens = LinkedHashSet<String>()
        val ctrlEvents = LinkedHashSet<String>()

        if (bt.initialBytes.isNotEmpty()) {
            rxFromBt.addAndGet(bt.initialBytes.size.toLong())
            tcpOut.write(bt.initialBytes)
            tcpOut.flush()
        }
        val stopping = AtomicBoolean(false)
        val done = CountDownLatch(1)

        fun stopBoth(reason: String) {
            closeReason.compareAndSet("unknown", reason)
            if (stopping.compareAndSet(false, true)) {
                runCatching { tcp.close() }
                runCatching { bt.close() }
                done.countDown()
            }
        }

        // Capture any unsolicited indications on a separate control socket/serial node while bridging.
        val ctrlWatcher = bt.controlReader?.let { cReader ->
            Thread({
                while (!stopping.get()) {
                    val (chunk, _) = cReader.takeNext(500L)
                    if (chunk == null) {
                        synchronized(ctrlEvents) { if (ctrlEvents.size < 8) ctrlEvents.add("EOF") }
                        break
                    }
                    if (chunk.isNotEmpty()) {
                        val tag = KswBluetoothConfig.sanitizeAtReplySummary(chunk)
                        synchronized(ctrlEvents) { if (ctrlEvents.size < 8) ctrlEvents.add(tag) }
                    }
                }
            }, "ksw-ctrl-watch").apply {
                isDaemon = true
                start()
            }
        }

        // Silence watchdog: never stall forever on a silent serial/socket link with 0 real iAP2 bytes.
        val firstIap2Watchdog = Thread({
            val deadlineNs = startedAtNs + bt.firstIap2TimeoutMs * 1_000_000L
            while (!stopping.get() && !iap2Synced.get()) {
                val remMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                if (remMs <= 0L) {
                    if (!iap2Synced.get()) stopBoth("no_iap2_timeout")
                    break
                }
                try {
                    Thread.sleep(minOf(remMs, 250L))
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "ksw-iap2-watchdog").apply {
            isDaemon = true
            start()
        }

        val btToTcp = Thread({
            var asciiPending = StringBuilder()
            try {
                while (!stopping.get()) {
                    val (chunk, error) = bt.reader.takeNext()
                    if (chunk == null) {
                        val reason = if (error != null) "bt_err:${error.javaClass.simpleName}" else "bt_eof"
                        stopBoth(reason)
                        break
                    }
                    if (chunk.isEmpty()) continue
                    if (sgHexActive.get() || (!iap2Synced.get() && looksLikeSgLine(chunk))) {
                        asciiPending.append(String(chunk, Charsets.ISO_8859_1))
                        var nl = asciiPending.indexOf('\n')
                        while (nl >= 0) {
                            val line = asciiPending.substring(0, nl).trimEnd('\r')
                            asciiPending.delete(0, nl + 1)
                            val decoded = KswBluetoothConfig.parseAtSgReceiveLine(line)
                            if (decoded != null && decoded.isNotEmpty()) {
                                sgHexActive.set(true)
                                iap2Synced.set(true)
                                rxFromBt.addAndGet(decoded.size.toLong())
                                tcpOut.write(decoded)
                                tcpOut.flush()
                            } else if (line.isNotBlank()) {
                                synchronized(droppedAsciiTokens) {
                                    if (droppedAsciiTokens.size < 6) {
                                        droppedAsciiTokens.add(
                                            KswBluetoothConfig.sanitizeAtReplySummary(line.toByteArray(Charsets.ISO_8859_1)),
                                        )
                                    }
                                }
                            }
                            nl = asciiPending.indexOf('\n')
                        }
                        if (asciiPending.length > 8_192) asciiPending = StringBuilder()
                    } else if (!iap2Synced.get()) {
                        val iap2Offset = KswBluetoothConfig.findIap2StartOffset(chunk)
                        if (iap2Offset >= 0) {
                            iap2Synced.set(true)
                            val len = chunk.size - iap2Offset
                            rxFromBt.addAndGet(len.toLong())
                            tcpOut.write(chunk, iap2Offset, len)
                            tcpOut.flush()
                        } else if (KswBluetoothConfig.looksLikeAsciiControlOutput(chunk)) {
                            // Drop pre-sync ASCII AT noise (e.g. ER\r\n, OK\r\n) so we never falsely pin a dead link.
                            val summary = KswBluetoothConfig.sanitizeAtReplySummary(chunk)
                            synchronized(droppedAsciiTokens) {
                                if (droppedAsciiTokens.size < 6) droppedAsciiTokens.add(summary)
                            }
                        } else {
                            // Non-ASCII binary data (e.g. fragmented iAP2 header): forward and sync.
                            iap2Synced.set(true)
                            rxFromBt.addAndGet(chunk.size.toLong())
                            tcpOut.write(chunk)
                            tcpOut.flush()
                        }
                    } else {
                        rxFromBt.addAndGet(chunk.size.toLong())
                        tcpOut.write(chunk)
                        tcpOut.flush()
                    }
                }
            } catch (error: Throwable) {
                stopBoth("bt_to_tcp_err:${error.javaClass.simpleName}")
            } finally {
                stopBoth("bt_done")
            }
        }, "ksw-bt-to-tcp").apply { isDaemon = true }

        val tcpToBt = Thread({
            try {
                val buf = ByteArray(8_192)
                while (!stopping.get()) {
                    val count = tcpIn.read(buf)
                    if (count < 0) {
                        stopBoth("tcp_eof")
                        break
                    }
                    if (count > 0) {
                        txToBt.addAndGet(count.toLong())
                        if (sgHexActive.get()) {
                            val cmds = KswBluetoothConfig.buildAtSgSendCommands(buf.copyOf(count))
                            for (c in cmds) {
                                bt.output.write(c.toByteArray(Charsets.US_ASCII))
                            }
                        } else {
                            bt.output.write(buf, 0, count)
                        }
                        bt.output.flush()
                    }
                }
            } catch (error: Throwable) {
                stopBoth("tcp_to_bt_err:${error.javaClass.simpleName}")
            } finally {
                stopBoth("tcp_done")
            }
        }, "ksw-tcp-to-bt").apply { isDaemon = true }

        btToTcp.start()
        tcpToBt.start()
        done.await()
        firstIap2Watchdog.interrupt()
        ctrlWatcher?.interrupt()
        runCatching { btToTcp.join(500) }
        runCatching { tcpToBt.join(500) }

        val aliveMs = (System.nanoTime() - startedAtNs) / 1_000_000L
        val asciiPart = synchronized(droppedAsciiTokens) {
            if (droppedAsciiTokens.isEmpty()) "" else " ascii=${droppedAsciiTokens.joinToString(",")}"
        }
        val ctrlPart = synchronized(ctrlEvents) {
            if (ctrlEvents.isEmpty()) "" else " ctrlEv=${ctrlEvents.joinToString(",")}"
        }
        println(
            "$EVENT_HEADER|close|strategy=${bt.strategy} reason=${closeReason.get()} " +
                "tx=${txToBt.get()} rx=${rxFromBt.get()} aliveMs=$aliveMs sgMode=${sgHexActive.get()}$asciiPart$ctrlPart",
        )
        System.out.flush()
    }

    private fun looksLikeSgLine(bytes: ByteArray): Boolean {
        if (bytes.size < 4) return false
        val s = String(bytes, 0, minOf(bytes.size, 64), Charsets.ISO_8859_1).trimStart()
        return s.startsWith("SG", ignoreCase = true) && s.contains('\n')
    }

    private fun openEndpoint(
        path: String,
        configureRaw: Boolean,
    ): Triple<InputStream, OutputStream, List<Closeable>> {
        if (path.startsWith("@") || isSocketPath(path)) {
            val socket = connectLocalSocket(path)
            return Triple(socket.inputStream, socket.outputStream, listOf(socket))
        }
        if (configureRaw) {
            execShellExit(
                listOf("stty", "-F", path, "raw", "-echo", "-echoe", "-echok", "-icrnl", "-onlcr", "-isig", "-icanon", "-ixon", "-ixoff"),
                1_500,
            )
        }
        val file = File(path)
        val fis = FileInputStream(file)
        val fos = try {
            FileOutputStream(file)
        } catch (error: Throwable) {
            runCatching { fis.close() }
            throw error
        }
        return Triple(fis, fos, listOf(fis, fos))
    }

    private fun connectLocalSocket(path: String): LocalSocket {
        val socket = LocalSocket()
        try {
            val address = if (path.startsWith("@")) {
                LocalSocketAddress(path.removePrefix("@"), LocalSocketAddress.Namespace.ABSTRACT)
            } else {
                LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM)
            }
            socket.connect(address)
            return socket
        } catch (error: Throwable) {
            runCatching { socket.close() }
            throw error
        }
    }

    private fun isSocketPath(path: String): Boolean =
        path.startsWith("@") ||
            path.startsWith("/dev/socket/") ||
            "goc_spp" in path ||
            "goc_iap" in path ||
            "goc_data" in path ||
            "goc_control" in path

    private fun pathExistsOrAbstract(path: String, unixSockets: List<String>): Boolean =
        if (path.startsWith("@")) path in unixSockets else File(path).exists() || path in unixSockets

    /** Scans `/proc` for `gocsdk` PIDs and any BT/CarPlay/ZLink daemon process names. */
    private fun inspectBtProcesses(): Pair<List<Int>, List<String>> {
        val gocsdkPids = mutableListOf<Int>()
        val interesting = LinkedHashSet<String>()
        val proc = File("/proc")
        val entries = proc.listFiles() ?: return emptyList<Int>() to emptyList()
        for (entry in entries) {
            if (!entry.isDirectory || !entry.name.all { it.isDigit() }) continue
            val pid = entry.name.toIntOrNull() ?: continue
            val comm = readFileBounded("${entry.path}/comm", 64)?.trim().orEmpty()
            val lowerComm = comm.lowercase(Locale.US)
            val cmdline = readFileBounded("${entry.path}/cmdline", 256)?.replace('\u0000', ' ')?.trim().orEmpty()
            val lowerCmd = cmdline.lowercase(Locale.US)
            if ("gocsdk" in lowerComm || lowerComm == "goc_bt" || "gocsdk" in lowerCmd) {
                gocsdkPids.add(pid)
                interesting.add(comm.ifEmpty { "gocsdk" })
            } else if ("zlink" in lowerComm || "zlink" in lowerCmd ||
                "carlink" in lowerComm || "nfore" in lowerComm ||
                "goc" in lowerComm || "bluetooth" in lowerComm
            ) {
                val label = comm.ifEmpty { cmdline.substringBefore(' ').substringAfterLast('/') }
                if (label.isNotEmpty() && interesting.size < 10) interesting.add(label)
            }
        }
        return gocsdkPids to interesting.toList()
    }

    private data class GocsdkBinaryInspection(
        val sppByUuid: Boolean?,
        val primaryBinary: String?,
        val primaryBinaryBytes: Long?,
        val atCommands: List<String>,
        val libs: List<String>,
        val protocolTokens: List<String>,
    )

    /**
     * Locates the running `gocsdk` executable and its loaded BT/BlinkBT libraries (via `/proc/<pid>/exe`,
     * `/proc/<pid>/maps`, and common fallback paths) and streams up to 8 MB per binary to detect
     * `spp_connect_by_uuid`, `AT#XX` opcodes, and privacy-safe protocol tokens (`goc_control`,
     * `goc_data`, `goc_spp`, `iap2`, `spp_`, `rfcomm`, `carplay`).
     */
    private fun inspectGocsdkBinaries(gocsdkPids: List<Int>): GocsdkBinaryInspection {
        val candidates = LinkedHashSet<String>()
        val loadedLibs = LinkedHashSet<String>()
        var primaryBinary: String? = null
        var primaryBinaryBytes: Long? = null
        for (pid in gocsdkPids) {
            val exe = runCatching { File("/proc/$pid/exe").canonicalPath }.getOrNull()
            if (!exe.isNullOrBlank() && File(exe).exists()) {
                if (primaryBinary == null) {
                    primaryBinary = exe
                    primaryBinaryBytes = runCatching { File(exe).length() }.getOrNull()
                }
                candidates.add(exe)
            }
            val maps = readFileBounded("/proc/$pid/maps", 131_072)
            if (maps != null) {
                for (line in maps.lineSequence()) {
                    val path = line.substringAfter('/', "").takeIf { it.isNotEmpty() }?.let { "/$it" } ?: continue
                    val lower = path.lowercase(Locale.US)
                    if (lower.endsWith(".so") &&
                        ("gbts" in lower || "goc" in lower || "nfore" in lower || "bt" in lower ||
                            "blink" in lower || "nwd" in lower || "spp" in lower || "iap" in lower ||
                            "carplay" in lower || "rfcomm" in lower || "zlink" in lower ||
                            "bsa" in lower || "bta" in lower)
                    ) {
                        candidates.add(path)
                        loadedLibs.add(File(path).name)
                    }
                }
            }
        }
        candidates.addAll(
            listOf(
                "/system/lib/libGbtsTask.so",
                "/system/lib64/libGbtsTask.so",
                "/vendor/lib/libGbtsTask.so",
                "/vendor/lib64/libGbtsTask.so",
                "/system/bin/gocsdk",
                "/vendor/bin/gocsdk",
                "/system_ext/bin/gocsdk",
                "/product/bin/gocsdk",
            ),
        )

        val sppNeedle = "spp_connect_by_uuid".toByteArray(Charsets.US_ASCII)
        var anyReadable = false
        var sppFound = false
        val atCommands = LinkedHashSet<String>()
        val protocolTokens = LinkedHashSet<String>()

        for (path in candidates) {
            val file = File(path)
            if (!file.exists() || !file.canRead()) continue
            anyReadable = true
            if (primaryBinary == null) {
                primaryBinary = path
                primaryBinaryBytes = runCatching { file.length() }.getOrNull()
            }
            scanFileInChunks(file, BINARY_SCAN_MAX_BYTES) { chunk, len ->
                if (!sppFound && indexOfBytes(chunk, len, sppNeedle) >= 0) {
                    sppFound = true
                }
                val slice = if (len == chunk.size) chunk else chunk.copyOf(len)
                if (atCommands.size < 32) {
                    atCommands.addAll(KswBluetoothConfig.extractAtCommandsFromBytes(slice, 32 - atCommands.size))
                }
                if (protocolTokens.size < 28) {
                    protocolTokens.addAll(
                        KswBluetoothConfig.extractProtocolTokensFromBytes(slice, 28 - protocolTokens.size),
                    )
                }
            }
        }
        val sppByUuid = if (anyReadable) sppFound else null
        return GocsdkBinaryInspection(
            sppByUuid = sppByUuid,
            primaryBinary = primaryBinary,
            primaryBinaryBytes = primaryBinaryBytes,
            atCommands = atCommands.sorted(),
            libs = loadedLibs.sorted(),
            protocolTokens = protocolTokens.sorted(),
        )
    }

    private fun scanFileInChunks(
        file: File,
        maxBytes: Int,
        onChunk: (ByteArray, Int) -> Unit,
    ) {
        val overlap = 64
        try {
            FileInputStream(file).use { input ->
                val buf = ByteArray(BINARY_SCAN_CHUNK_BYTES + overlap)
                var carry = 0
                var totalRead = 0
                while (totalRead < maxBytes) {
                    val toRead = minOf(BINARY_SCAN_CHUNK_BYTES, maxBytes - totalRead)
                    val n = input.read(buf, carry, toRead)
                    if (n <= 0) break
                    totalRead += n
                    val validLen = carry + n
                    onChunk(buf, validLen)
                    carry = minOf(overlap, validLen)
                    System.arraycopy(buf, validLen - carry, buf, 0, carry)
                }
            }
        } catch (_: Throwable) {
            // Best-effort binary capability probe.
        }
    }

    private fun scanDevSocketDirectory(): List<String> {
        val dir = File("/dev/socket")
        val entries = runCatching { dir.listFiles() }.getOrNull() ?: return emptyList()
        val found = mutableListOf<String>()
        for (file in entries) {
            val lower = file.name.lowercase(Locale.US)
            if ("goc" in lower || "spp" in lower || "iap" in lower || "carplay" in lower ||
                "zlink" in lower || "nfore" in lower || "bt" in lower
            ) {
                found.add(file.absolutePath)
            }
        }
        return found.sorted()
    }

    private fun indexOfBytes(haystack: ByteArray, length: Int, needle: ByteArray): Int {
        val limit = length - needle.size
        outer@ for (i in 0..limit) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun readProcNetUnix(): Triple<List<String>, List<String>, List<String>> {
        val text = readFileBounded("/proc/net/unix", 262_144)
            ?: return Triple(emptyList(), emptyList(), emptyList())
        return KswBluetoothConfig.parseProcNetUnixDetailed(text)
    }

    private fun readFileBounded(path: String, maxBytes: Int): String? = try {
        val file = File(path)
        if (!file.exists() || !file.canRead()) null
        else FileInputStream(file).use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4_096)
            while (out.size() < maxBytes) {
                val n = input.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toString("UTF-8")
        }
    } catch (_: Throwable) {
        null
    }

    private fun execShellOutput(command: List<String>, timeoutMillis: Long): String? = try {
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        val output = StringBuilder()
        val reader = Thread({
            runCatching {
                process.inputStream.bufferedReader().useLines { lines ->
                    lines.take(400).forEach { output.append(it).append('\n') }
                }
            }
        }, "ksw-bt-exec-read").apply { isDaemon = true; start() }
        if (!process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)) {
            process.destroyForcibly()
            null
        } else {
            reader.join(500)
            output.toString()
        }
    } catch (_: Throwable) {
        null
    }

    private fun execShellExit(command: List<String>, timeoutMillis: Long): Int = try {
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        if (!process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)) {
            process.destroyForcibly()
            -1
        } else {
            process.exitValue()
        }
    } catch (_: Throwable) {
        -1
    }

    private fun readAsciiLine(input: InputStream, maxLength: Int): String {
        val sb = StringBuilder()
        while (sb.length < maxLength) {
            val ch = input.read()
            if (ch < 0 || ch == '\n'.code) break
            if (ch != '\r'.code) sb.append(ch.toChar())
        }
        return sb.toString()
    }

    private fun randomToken(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }

    private fun b64(value: String): String =
        Base64.encodeToString(value.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)

    /** Builds the ADB shell invocation that runs as root if `adbd` is root or `su` is available. */
    fun shellCommand(apk: String, vararg helperArgs: String): String {
        val quotedApk = singleQuote(apk)
        val argsPart = helperArgs.joinToString(" ") { singleQuote(it) }
        val inner = "CLASSPATH=$quotedApk app_process /system/bin ${KswBluetoothBridgeMain::class.java.name}" +
            if (argsPart.isNotEmpty()) " $argsPart" else ""
        val quotedInner = singleQuote(inner)
        return "if [ \"\$(id -u)\" = \"0\" ]; then $inner; " +
            "elif command -v su >/dev/null 2>&1; then su 0 sh -c $quotedInner 2>/dev/null || su -c $quotedInner 2>/dev/null || $inner; " +
            "else $inner; fi"
    }

    private fun singleQuote(value: String): String = "'" + value.replace("'", "'\"'\"'") + "'"

    /** Parses the protocol line emitted by `probe`. */
    fun parseProbeLine(output: String?): KswBluetoothProbeResult? {
        val prefix = "$PROBE_HEADER|"
        val line = output?.lineSequence()?.map(String::trim)?.lastOrNull { it.startsWith(prefix) }
            ?: return null
        val fields = line.removePrefix(prefix).split('|')
        if (fields.firstOrNull() != "ok" || fields.size < 9) {
            val err = fields.getOrNull(1)?.let(::decodeB64)
            return KswBluetoothProbeResult(
                adbAccess = com.shilapi.xcertplay.adb.LocalAdb.Access.READY,
                detail = err ?: "probe failed",
            )
        }
        val uid = fields[1].toIntOrNull()
        val gocsdkRunning = fields[2] == "1"
        val sppByUuid = when (fields[3]) { "1" -> true; "0" -> false; else -> null }
        val dataSockets = decodeB64(fields[4]).split(',').map(String::trim).filter(String::isNotEmpty)
        val serialNodes = decodeB64(fields[5]).split(',').map(String::trim).filter(String::isNotEmpty)
        val localMac = KswBluetoothConfig.normalizeColonMac(decodeB64(fields[6]))
        val devices = decodeB64(fields[7]).lineSequence().mapNotNull { row ->
            val cols = row.split('\t')
            val addr = KswBluetoothConfig.normalizeColonMac(cols.getOrNull(0)) ?: return@mapNotNull null
            KswBluetoothDevice(
                address = addr,
                name = cols.getOrNull(1)?.trim()?.takeIf { it.isNotEmpty() },
                source = cols.getOrNull(2)?.trim()?.takeIf { it.isNotEmpty() } ?: "ksw",
                connected = cols.getOrNull(3)?.trim() == "1",
            )
        }.toList()
        val androidBt = when (fields[8]) { "1" -> true; "0" -> false; else -> null }
        val binaryPath = fields.getOrNull(9)?.let(::decodeB64)?.takeIf { it.isNotBlank() }
        val atCommands = fields.getOrNull(10)?.let(::decodeB64)
            ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
        val btProcesses = fields.getOrNull(11)?.let(::decodeB64)
            ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
        val otherSockets = fields.getOrNull(12)?.let(::decodeB64)
            ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
        val binaryBytes = fields.getOrNull(13)?.trim()?.toLongOrNull()
        val gocsdkLibs = fields.getOrNull(14)?.let(::decodeB64)
            ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
        val protocolTokens = fields.getOrNull(15)?.let(::decodeB64)
            ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
        return KswBluetoothProbeResult(
            adbAccess = com.shilapi.xcertplay.adb.LocalAdb.Access.READY,
            uid = uid,
            gocsdkRunning = gocsdkRunning,
            sppByUuidSupported = sppByUuid,
            dataSockets = dataSockets,
            serialNodes = serialNodes,
            localMac = localMac,
            devices = devices,
            androidBtEnabled = androidBt,
            gocsdkBinaryPath = binaryPath,
            atCommands = atCommands,
            btProcesses = btProcesses,
            otherBtSockets = otherSockets,
            gocsdkBinaryBytes = binaryBytes,
            gocsdkLibs = gocsdkLibs,
            protocolTokens = protocolTokens,
        )
    }

    /** Parsed ready response from `bridge`: port, auth token, strategy used, path description, and setup diag. */
    data class BridgeReady(
        val port: Int,
        val token: String,
        val strategy: String,
        val path: String,
        val diag: String = "",
    )

    fun parseBridgeLine(line: String?): Pair<BridgeReady?, String?> {
        val prefix = "$BRIDGE_HEADER|"
        val trimmed = line?.trim()?.takeIf { it.startsWith(prefix) } ?: return null to "No reply from KSW Bluetooth helper"
        val fields = trimmed.removePrefix(prefix).split('|')
        if (fields.firstOrNull() == "ok" && fields.size >= 5) {
            val port = fields[1].toIntOrNull() ?: return null to "Invalid bridge port"
            val token = fields[2].takeIf { it.isNotEmpty() } ?: return null to "Missing bridge token"
            val strategy = fields[3]
            val path = decodeB64(fields[4])
            val diag = fields.getOrNull(5)?.let(::decodeB64).orEmpty()
            return BridgeReady(port, token, strategy, path, diag) to null
        }
        val err = fields.getOrNull(1)?.let(::decodeB64)?.takeIf { it.isNotBlank() } ?: trimmed
        return null to err
    }

    fun parseControlLine(output: String?): Pair<Boolean, String?> {
        val prefix = "$CTRL_HEADER|"
        val line = output?.lineSequence()?.map(String::trim)?.lastOrNull { it.startsWith(prefix) }
            ?: return false to "no_reply"
        val fields = line.removePrefix(prefix).split('|')
        if (fields.firstOrNull() == "ok") {
            val detail = fields.getOrNull(2)?.let(::decodeB64)?.takeIf { it.isNotBlank() }
                ?: fields.getOrNull(1)
            return true to detail
        }
        val err = fields.getOrNull(1)?.let(::decodeB64)?.takeIf { it.isNotBlank() } ?: "error"
        return false to err
    }

    private fun decodeB64(field: String): String {
        if (field.isEmpty()) return ""
        return runCatching {
            String(Base64.decode(field, Base64.NO_WRAP), Charsets.UTF_8)
        }.getOrDefault("")
    }
}
