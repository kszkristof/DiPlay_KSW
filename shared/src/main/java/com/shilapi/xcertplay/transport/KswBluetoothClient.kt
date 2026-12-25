package com.shilapi.xcertplay.transport

import android.content.Context
import android.net.LocalSocket
import android.net.LocalSocketAddress
import com.shilapi.xcertplay.adb.AdbKeys
import com.shilapi.xcertplay.adb.LocalAdb
import com.shilapi.xcertplay.network.CarHotspotAdbFallback
import java.io.BufferedInputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * An open full-duplex Bluetooth RFCOMM link established through KSW's `gocsdk` daemon,
 * exposing [BluetoothRfcommSocketAccess] so [BluetoothRfcommDuplexStream] and [com.shilapi.xcertplay.iap2.session.Iap2Session]
 * can use it directly without changing the iAP2 protocol layer.
 */
class KswBluetoothLink internal constructor(
    val strategy: String,
    val path: String,
    val targetAddress: String,
    val localBluetoothMac: String?,
    internal val socketAccess: BluetoothRfcommSocketAccess,
    internal val sendRawZbtFrame: ((ByteArray) -> Boolean)? = null,
) : Closeable {
    fun sendZbtFrame(frame: ByteArray): Boolean = sendRawZbtFrame?.invoke(frame) == true

    override fun close() = socketAccess.close()
}

/**
 * App-side client for KSW head unit Bluetooth backends.
 *
 * Reuses DiPlay's existing `LocalAdb` (`127.0.0.1:5555`) and `AdbKeys` backend (the same path used
 * to read and apply car hotspot settings) to run [KswBluetoothBridgeMain], with a direct
 * [LocalSocket] fallback when `/dev/socket/goc_spp` is world-accessible without ADB.
 */
object KswBluetoothClient {
    private const val PROBE_TIMEOUT_MS = 14_000L
    private const val BRIDGE_STARTUP_TIMEOUT_MS = 15_000
    private const val LOOPBACK_CONNECT_TIMEOUT_MS = 3_000
    private const val ZBT_CONNECT_TIMEOUT_MS = 800
    private const val ZBT_GREETING_FIRST_FRAME_TIMEOUT_MS = 2_500
    private const val ZBT_PROBE_FRAME_TIMEOUT_MS = 250
    private const val ZBT_PROBE_TOTAL_TIMEOUT_MS = 1_200L
    private const val ZBT_STALE_WAIT_MS = 1_500L
    private const val ZBT_SPP_REFRESH_WAIT_MS = 7_000L
    private const val ZBT_IDLE_CONNECT_WAIT_MS = 2_500L
    private const val ZBT_AFTER_CONNECT_WAIT_MS = 8_000L
    private const val ZBT_POST_READY_STALE_WAIT_MS = 3_000L
    private const val ZBT_SECOND_REPLAY_DELAY_MS = 600L
    private const val ZBT_EPHEMERAL_DISPATCH_DELAY_MS = 100L
    private const val CTRL_ADB_TIMEOUT_MS = 11_000

    private val activeZbtLinkRef = AtomicReference<KswBluetoothLink?>(null)
    private val rotationLock = Any()
    private var lastMode: WirelessBluetoothMode? = null
    private var nextAttemptIndex = 0
    private var lastWorkingAttemptIndex: Int? = null

    /** Returns the next strategy attempt index to try for [mode], preferring the last working one. */
    fun claimAttemptIndex(mode: WirelessBluetoothMode): Int = synchronized(rotationLock) {
        if (lastMode != mode) {
            lastMode = mode
            nextAttemptIndex = 0
            lastWorkingAttemptIndex = null
        }
        lastWorkingAttemptIndex ?: nextAttemptIndex++
    }

    /** Records that [attemptIndex] received its first iAP2 byte from the iPhone, pinning it for reconnects. */
    fun markAttemptSucceeded(mode: WirelessBluetoothMode, attemptIndex: Int) = synchronized(rotationLock) {
        if (lastMode == mode) lastWorkingAttemptIndex = attemptIndex
    }

    /** Clears any pinned strategy if it later failed before receiving a single byte. */
    fun markAttemptSilentFailure(mode: WirelessBluetoothMode, attemptIndex: Int) = synchronized(rotationLock) {
        if (lastMode == mode && lastWorkingAttemptIndex == attemptIndex) {
            lastWorkingAttemptIndex = null
            nextAttemptIndex = attemptIndex + 1
        }
    }

    /**
     * Probes `gocsdk`'s ZLink6 `libzbt-main` loopback server on TCP `127.0.0.1:3152` directly
     * without ADB. Returns `null` when port 3152 is not listening.
     */
    fun probeZlinkZbt(log: (String) -> Unit = {}): ZbtGreetingInfo? {
        val socket = Socket()
        return try {
            socket.connect(InetSocketAddress("127.0.0.1", KswBluetoothConfig.ZLINK_ZBT_PORT), ZBT_CONNECT_TIMEOUT_MS)
            socket.tcpNoDelay = true
            socket.soTimeout = ZBT_PROBE_FRAME_TIMEOUT_MS
            val input = BufferedInputStream(socket.getInputStream())
            var info = ZbtGreetingInfo()
            var frames = 0
            val deadline = System.nanoTime() + ZBT_PROBE_TOTAL_TIMEOUT_MS * 1_000_000L
            while (System.nanoTime() < deadline) {
                val frame = try {
                    KswBluetoothConfig.readZbtFrame(input)
                } catch (_: SocketTimeoutException) {
                    break
                } ?: break
                frames++
                info = KswBluetoothConfig.mergeZbtGreetingFrame(info, frame)
            }
            if (frames == 0) info = info.copy(busy = true)
            log(
                "ksw zbt probe: open=true frames=$frames ready=${info.rfcommReady} " +
                    "busy=${info.busy} hasLocalMac=${info.localMac != null} hasRemoteMac=${info.remoteMac != null}",
            )
            info
        } catch (_: IOException) {
            null
        } finally {
            runCatching { socket.close() }
        }
    }

    /** Probes the head unit's Bluetooth stack via direct ZLink6 ZBT check and `LocalAdb`. */
    fun probe(
        context: Context,
        customPath: String? = null,
        mayAsk: Boolean = false,
        preProbedZbt: ZbtGreetingInfo? = null,
        log: (String) -> Unit = {},
    ): KswBluetoothProbeResult {
        val zbtInfo = preProbedZbt ?: probeZlinkZbt(log)
        val adb = LocalAdb(AdbKeys.load(context.applicationContext))
        val apk = context.applicationInfo.sourceDir
        val outcome = AtomicReference<KswBluetoothProbeResult?>()
        val approval = if (mayAsk) LocalAdb.APPROVAL_TIMEOUT_MS * 1_000_000L else 0L
        val deadline = System.nanoTime() + PROBE_TIMEOUT_MS * 1_000_000L + approval
        CarHotspotAdbFallback.bounded(
            deadline = deadline,
            cancelled = { false },
            abort = { adb.cancelPendingOperations() },
        ) {
            adb.use {
                val access = if (System.nanoTime() >= deadline) LocalAdb.Access.UNREACHABLE else adb.connect(mayAsk = mayAsk)
                if (access != LocalAdb.Access.READY) {
                    log("ksw bt probe: ADB access=$access")
                    outcome.set(KswBluetoothProbeResult(adbAccess = access))
                    false
                } else {
                    val timeout = ((deadline - System.nanoTime()) / 1_000_000L).coerceIn(1_000, 30_000).toInt()
                    val args = if (!customPath.isNullOrBlank()) arrayOf("probe", customPath.trim()) else arrayOf("probe")
                    val output = adb.shell(KswBluetoothBridgeMain.shellCommand(apk, *args), timeout)
                    val parsed = KswBluetoothBridgeMain.parseProbeLine(output)
                        ?: KswBluetoothProbeResult(
                            adbAccess = LocalAdb.Access.READY,
                            detail = "No probe reply from KSW helper",
                        )
                    log(
                        "ksw bt probe: uid=${parsed.uid} gocsdk=${parsed.gocsdkRunning} " +
                            "sppByUuid=${parsed.sppByUuidSupported} sockets=${parsed.dataSockets} " +
                            "serial=${parsed.serialNodes} devices=${parsed.devices.size} " +
                            "androidBt=${parsed.androidBtEnabled} zbt=${zbtInfo != null}",
                    )
                    log(
                        "ksw bt probe detail: bin=${parsed.gocsdkBinaryPath ?: "none"} " +
                            "binBytes=${parsed.gocsdkBinaryBytes ?: -1} " +
                            "procs=${parsed.btProcesses} otherSockets=${parsed.otherBtSockets} " +
                            "libs=${parsed.gocsdkLibs}",
                    )
                    if (parsed.atCommands.isNotEmpty() || parsed.protocolTokens.isNotEmpty()) {
                        log(
                            "ksw bt probe proto: atCmds=${parsed.atCommands} " +
                                "symbols=${parsed.protocolTokens}",
                        )
                    }
                    outcome.set(parsed)
                    true
                }
            }
        }
        val base = outcome.get() ?: KswBluetoothProbeResult(
            adbAccess = LocalAdb.Access.UNREACHABLE,
            detail = "KSW Bluetooth probe timed out",
        )
        if (zbtInfo == null) return base
        val mergedDevices = mergeZbtRemoteDevice(base.devices, zbtInfo)
        return base.copy(
            gocsdkRunning = true,
            localMac = base.localMac ?: zbtInfo.localMac,
            devices = mergedDevices,
            zlinkZbtPortOpen = true,
            zlinkZbtRfcommReady = zbtInfo.rfcommReady,
            zlinkZbtBusy = zbtInfo.busy,
            detail = if (zbtInfo.busy) {
                "ZLink is using the head-unit Bluetooth bridge (port ${KswBluetoothConfig.ZLINK_ZBT_PORT}); close or disable ZLink."
            } else {
                base.detail
            },
        )
    }

    private fun mergeZbtRemoteDevice(
        existing: List<KswBluetoothDevice>,
        zbtInfo: ZbtGreetingInfo,
    ): List<KswBluetoothDevice> {
        val remoteMac = zbtInfo.remoteMac ?: return existing
        val out = LinkedHashMap<String, KswBluetoothDevice>()
        for (dev in existing) out[dev.address.uppercase()] = dev
        val key = remoteMac.uppercase()
        val prev = out[key]
        out[key] = KswBluetoothDevice(
            address = remoteMac,
            name = zbtInfo.remoteName ?: prev?.name,
            source = prev?.source ?: "zlink_zbt",
            connected = zbtInfo.rfcommReady || (prev?.connected == true),
        )
        return out.values.toList()
    }

    /** Attempts to enable Android's built-in Bluetooth adapter via LocalAdb (`svc bluetooth enable`). */
    fun enableAndroidBluetooth(
        context: Context,
        log: (String) -> Unit = {},
    ): Boolean {
        val adb = LocalAdb(AdbKeys.load(context.applicationContext))
        val apk = context.applicationInfo.sourceDir
        return try {
            adb.use {
                val access = adb.connect(mayAsk = false)
                if (access != LocalAdb.Access.READY) {
                    log("ksw bt enable-android: ADB access=$access")
                    return false
                }
                val reply = adb.shell(KswBluetoothBridgeMain.shellCommand(apk, "enable-bt"), 8_000)
                val ok = reply?.contains("${KswBluetoothBridgeMain.ENABLE_HEADER}|ok|") == true
                log("ksw bt enable-android: ok=$ok")
                ok
            }
        } catch (error: Throwable) {
            log("ksw bt enable-android failed: ${error.javaClass.simpleName}")
            false
        }
    }

    /**
     * Sends a raw ZBT control frame (such as `0x0106` disconnect or `0x0114` reconnect).
     *
     * Prefers the currently active ZBT link so we never contend with our own single-client
     * connection on TCP port 3152; falls back to a short-lived ephemeral TCP connection when
     * no ZBT link is currently open (e.g. during post-session restore or app-open recovery).
     */
    fun sendZbtControlFrame(
        frame: ByteArray,
        actionName: String,
        log: (String) -> Unit = {},
    ): Boolean {
        if (activeZbtLinkRef.get()?.sendZbtFrame(frame) == true) {
            log("headunit zbt ctrl action=$actionName via=active ok=true")
            return true
        }
        val socket = Socket()
        return try {
            socket.connect(
                InetSocketAddress("127.0.0.1", KswBluetoothConfig.ZLINK_ZBT_PORT),
                ZBT_CONNECT_TIMEOUT_MS,
            )
            socket.tcpNoDelay = true
            val out = socket.getOutputStream()
            out.write(frame)
            out.flush()
            runCatching { Thread.sleep(ZBT_EPHEMERAL_DISPATCH_DELAY_MS) }
            log("headunit zbt ctrl action=$actionName via=ephemeral ok=true")
            true
        } catch (error: IOException) {
            log("headunit zbt ctrl action=$actionName via=ephemeral ok=false error=${error.javaClass.simpleName}")
            false
        } finally {
            runCatching { socket.close() }
        }
    }

    /** Sends a write-only `gocsdk` serial control command (`refresh-spp`, `cycle-hfp`, `connect-hfp`, `disconnect-bt`) via LocalAdb. */
    fun sendGocSerialControl(
        context: Context,
        action: String,
        targetMac: String?,
        customPath: String? = null,
        activeAdb: AtomicReference<LocalAdb?>? = null,
        log: (String) -> Unit = {},
    ): Boolean {
        val adb = LocalAdb(AdbKeys.load(context.applicationContext))
        activeAdb?.set(adb)
        val apk = context.applicationInfo.sourceDir
        val macArg = KswBluetoothConfig.normalizeColonMac(targetMac) ?: "-"
        val args = buildList {
            add("ctrl")
            add(action)
            add(macArg)
            if (!customPath.isNullOrBlank()) add(customPath.trim())
        }.toTypedArray()
        return try {
            adb.use {
                val access = adb.connect(mayAsk = false)
                if (access != LocalAdb.Access.READY) {
                    log("ksw zbt ctrl action=$action adb=$access")
                    return false
                }
                val reply = adb.shell(KswBluetoothBridgeMain.shellCommand(apk, *args), CTRL_ADB_TIMEOUT_MS)
                val (ok, detail) = KswBluetoothBridgeMain.parseControlLine(reply)
                log("ksw zbt ctrl action=$action ok=$ok detail=${detail ?: "none"}")
                ok
            }
        } catch (error: Throwable) {
            log("ksw zbt ctrl action=$action failed=${error.javaClass.simpleName}")
            false
        } finally {
            activeAdb?.compareAndSet(adb, null)
        }
    }

    /**
     * Opens a full-duplex iAP2 RFCOMM link to [targetAddress] through KSW's `gocsdk` daemon.
     *
     * Tries the ADB `app_process` bridge first (rotating through [KswBluetoothConfig.strategyForAttempt]
     * across [attemptIndex] retries when a prior attempt closed with 0 bytes), and falls back to a
     * direct app-UID `LocalSocket` connect if ADB is unavailable and a socket is directly accessible.
     */
    fun openLink(
        context: Context,
        mode: WirelessBluetoothMode,
        targetAddress: String,
        localBluetoothMac: String?,
        customPath: String? = null,
        attemptIndex: Int = 0,
        strategyOverride: String? = null,
        log: (String) -> Unit = {},
    ): KswBluetoothLink {
        val strategy = strategyOverride ?: KswBluetoothConfig.strategyForAttempt(mode, attemptIndex)
        if (strategy == KswBluetoothConfig.STRATEGY_ZLINK_ZBT) {
            val targetOrFallback = KswBluetoothConfig.normalizeColonMac(targetAddress)
                ?: KswBluetoothConfig.ZLINK_ZBT_FALLBACK_TARGET
            return openZlinkZbtLink(context, targetOrFallback, localBluetoothMac, customPath, log)
        }
        val normalizedTarget = KswBluetoothConfig.normalizeColonMac(targetAddress)
            ?: throw IOException("Invalid target Bluetooth MAC address for KSW mode")

        var adbFailure: Throwable? = null
        try {
            return openViaAdbBridge(context, strategy, normalizedTarget, localBluetoothMac, customPath, log)
        } catch (error: Throwable) {
            adbFailure = error
            log("ksw bt ADB bridge failed strategy=$strategy: ${error.message}")
        }

        // Direct LocalSocket fallback when a ROM leaves /dev/socket/goc_spp world-accessible.
        if (strategy != KswBluetoothConfig.STRATEGY_SERIAL) {
            val direct = runCatching {
                openDirectLocalSocket(normalizedTarget, localBluetoothMac, customPath, log)
            }.getOrNull()
            if (direct != null) return direct
        }

        throw (adbFailure as? IOException)
            ?: IOException("Could not open KSW Bluetooth link: ${adbFailure?.message}", adbFailure)
    }

    /**
     * Connects directly to `gocsdk`'s ZLink6 `libzbt-main` TCP server on `127.0.0.1:3152`,
     * sends `MESSAGE_ZBT_INIT_REQUEST` (`0x0101`) enabling CarPlay (`enable_type = 1`),
     * and exposes `MESSAGE_ZBT_RFCOMM_DATA` (`0x0105`) as a raw full-duplex iAP2 stream.
     */
    private fun openZlinkZbtLink(
        context: Context,
        targetMac: String,
        localBluetoothMac: String?,
        customPath: String?,
        log: (String) -> Unit,
    ): KswBluetoothLink {
        val socket = Socket()
        try {
            socket.connect(
                InetSocketAddress("127.0.0.1", KswBluetoothConfig.ZLINK_ZBT_PORT),
                LOOPBACK_CONNECT_TIMEOUT_MS,
            )
            socket.tcpNoDelay = true
            socket.soTimeout = ZBT_GREETING_FIRST_FRAME_TIMEOUT_MS
            val socketIn = BufferedInputStream(socket.getInputStream())
            val socketOut = socket.getOutputStream()

            // Wait for the first greeting frame to confirm no other app (e.g. ZLink) holds port 3152.
            val firstFrame = try {
                KswBluetoothConfig.readZbtFrame(socketIn)
            } catch (timeout: SocketTimeoutException) {
                throw IOException(
                    "ZLink is currently using the head-unit Bluetooth bridge (port ${KswBluetoothConfig.ZLINK_ZBT_PORT}); close or disable ZLink and retry.",
                    timeout,
                )
            } ?: throw IOException("ZLink6 Bluetooth server closed before greeting")

            var greeting = KswBluetoothConfig.mergeZbtGreetingFrame(ZbtGreetingInfo(), firstFrame)
            // Drain any immediately queued greeting frames without blocking long.
            socket.soTimeout = 120
            while (true) {
                val next = try {
                    KswBluetoothConfig.readZbtFrame(socketIn)
                } catch (_: SocketTimeoutException) {
                    break
                } ?: throw IOException("ZLink6 Bluetooth server closed during greeting")
                greeting = KswBluetoothConfig.mergeZbtGreetingFrame(greeting, next)
            }
            socket.soTimeout = 0

            val writeLock = Any()
            val initFrame = KswBluetoothConfig.buildZbtFrame(
                KswBluetoothConfig.ZBT_MSG_INIT_REQUEST,
                KswBluetoothConfig.buildZbtCarPlayInitPayload(),
            )
            synchronized(writeLock) {
                socketOut.write(initFrame)
                socketOut.flush()
            }

            val rfcommReady = AtomicBoolean(greeting.rfcommReady)
            val closed = AtomicBoolean(false)
            val firstRxLogged = AtomicBoolean(false)
            val lastDetectTx = AtomicReference<ByteArray?>(null)
            val queueIn = QueueInputStream()

            val effectiveLocalMac = greeting.localMac ?: localBluetoothMac
            val effectiveTargetMac = greeting.remoteMac ?: targetMac
            val hasValidTargetMac = KswBluetoothConfig.normalizeColonMac(effectiveTargetMac) != null
            log(
                "ksw zbt connected port=${KswBluetoothConfig.ZLINK_ZBT_PORT} " +
                    "ready=${greeting.rfcommReady} hasLocalMac=${effectiveLocalMac != null} " +
                    "hasRemoteMac=${greeting.remoteMac != null} hasTargetMac=$hasValidTargetMac",
            )

            fun replayDetectFrame(reason: String) {
                if (closed.get() || firstRxLogged.get()) return
                val replay = lastDetectTx.get() ?: return
                if (replay.isEmpty()) return
                log("ksw zbt replaying queued iap2 frame reason=$reason len=${replay.size}")
                val replayFrame = KswBluetoothConfig.buildZbtFrame(
                    KswBluetoothConfig.ZBT_MSG_RFCOMM_DATA,
                    replay,
                )
                runCatching {
                    synchronized(writeLock) {
                        if (!closed.get()) {
                            socketOut.write(replayFrame)
                            socketOut.flush()
                        }
                    }
                }
            }

            Thread({
                var info = greeting
                try {
                    while (!closed.get()) {
                        val frame = KswBluetoothConfig.readZbtFrame(socketIn) ?: break
                        when (frame.msgType) {
                            KswBluetoothConfig.ZBT_MSG_RFCOMM_DATA -> {
                                if (frame.payload.isNotEmpty()) {
                                    rfcommReady.set(true)
                                    lastDetectTx.set(null)
                                    if (firstRxLogged.compareAndSet(false, true)) {
                                        log(
                                            "ksw zbt rx first rfcomm len=${frame.payload.size} " +
                                                "iap2=${KswBluetoothConfig.startsWithIap2Frame(frame.payload)}",
                                        )
                                    }
                                    queueIn.offer(frame.payload)
                                }
                            }
                            KswBluetoothConfig.ZBT_MSG_PHONELINK_STATE,
                            KswBluetoothConfig.ZBT_MSG_PHONELINK_STATE2 -> {
                                val prevReady = rfcommReady.get()
                                info = KswBluetoothConfig.mergeZbtGreetingFrame(info.copy(rfcommReady = false), frame)
                                val nowReady = info.rfcommReady
                                rfcommReady.set(nowReady)
                                if (nowReady != prevReady) {
                                    log("ksw zbt state msg=0x${frame.msgType.toString(16)} ready=$nowReady")
                                }
                                if (nowReady && !prevReady && !firstRxLogged.get()) {
                                    replayDetectFrame("ready")
                                    Thread({
                                        try {
                                            Thread.sleep(ZBT_SECOND_REPLAY_DELAY_MS)
                                            if (!closed.get() && !firstRxLogged.get() && rfcommReady.get()) {
                                                replayDetectFrame("ready-followup")
                                            }
                                        } catch (_: InterruptedException) {
                                            Thread.currentThread().interrupt()
                                        }
                                    }, "ksw-zbt-replay").apply {
                                        isDaemon = true
                                        start()
                                    }
                                }
                            }
                            else -> Unit
                        }
                    }
                } catch (error: IOException) {
                    if (!closed.get()) {
                        log("ksw zbt reader ended: ${error.javaClass.simpleName}: ${error.message}")
                    }
                } finally {
                    queueIn.markEof()
                }
            }, "ksw-zbt-reader").apply {
                isDaemon = true
                start()
            }

            // Automatic recovery for stale iAP2 RFCOMM channels (when the iPhone was already paired
            // and connected to gocsdk before DiPlay opened port 3152) or idle BT links.
            val recoveryAppContext = context.applicationContext
            val activeCtrlAdb = AtomicReference<LocalAdb?>(null)
            val recoveryThread = Thread({
                fun waitWhileSilent(waitMs: Long, stopWhen: () -> Boolean = { false }): Boolean {
                    val deadline = System.nanoTime() + waitMs * 1_000_000L
                    while (!closed.get() && !firstRxLogged.get() && !stopWhen()) {
                        val remainingMs = (deadline - System.nanoTime()) / 1_000_000L
                        if (remainingMs <= 0L) return false
                        try {
                            Thread.sleep(minOf(remainingMs, 100L))
                        } catch (_: InterruptedException) {
                            return true
                        }
                    }
                    return true
                }

                if (greeting.rfcommReady) {
                    if (waitWhileSilent(ZBT_STALE_WAIT_MS)) return@Thread
                    // Stage 1: refresh only the CarPlay iAP2 SPP slot (AT#SH + AT#SP) without dropping HFP.
                    if (hasValidTargetMac) {
                        log("ksw zbt stale rfcomm; refreshing iap2 spp via goc_serial")
                        sendGocSerialControl(
                            recoveryAppContext,
                            KswBluetoothConfig.CTRL_ACTION_REFRESH_SPP,
                            effectiveTargetMac,
                            customPath,
                            activeCtrlAdb,
                            log,
                        )
                        if (waitWhileSilent(ZBT_SPP_REFRESH_WAIT_MS)) return@Thread
                    }
                    // Stage 2: cycle the HFP link (AT#CD + AT#SC) so gocsdk auto-opens a fresh iAP2 channel.
                    log("ksw zbt still silent; cycling hfp link via goc_serial")
                    sendGocSerialControl(
                        recoveryAppContext,
                        KswBluetoothConfig.CTRL_ACTION_CYCLE_HFP,
                        effectiveTargetMac,
                        customPath,
                        activeCtrlAdb,
                        log,
                    )
                } else {
                    // Wait briefly in case the iPhone is already auto-reconnecting.
                    waitWhileSilent(ZBT_IDLE_CONNECT_WAIT_MS) { rfcommReady.get() }
                    if (closed.get() || firstRxLogged.get()) return@Thread
                    if (!rfcommReady.get()) {
                        log("ksw zbt idle; requesting hfp connect via goc_serial")
                        sendGocSerialControl(
                            recoveryAppContext,
                            KswBluetoothConfig.CTRL_ACTION_CONNECT_HFP,
                            effectiveTargetMac,
                            customPath,
                            activeCtrlAdb,
                            log,
                        )
                        waitWhileSilent(ZBT_AFTER_CONNECT_WAIT_MS) { rfcommReady.get() }
                    }
                    if (closed.get() || firstRxLogged.get()) return@Thread
                    if (rfcommReady.get()) {
                        if (waitWhileSilent(ZBT_POST_READY_STALE_WAIT_MS)) return@Thread
                        if (hasValidTargetMac) {
                            log("ksw zbt silent after ready; refreshing iap2 spp via goc_serial")
                            sendGocSerialControl(
                                recoveryAppContext,
                                KswBluetoothConfig.CTRL_ACTION_REFRESH_SPP,
                                effectiveTargetMac,
                                customPath,
                                activeCtrlAdb,
                                log,
                            )
                        }
                    }
                }
            }, "ksw-zbt-recovery").apply {
                isDaemon = true
                start()
            }

            val zbtOut = object : OutputStream() {
                override fun write(b: Int) {
                    write(byteArrayOf(b.toByte()), 0, 1)
                }

                override fun write(b: ByteArray, off: Int, len: Int) {
                    if (len <= 0) return
                    if (closed.get()) throw IOException("ZLink6 ZBT stream is closed")
                    val chunk = b.copyOfRange(off, off + len)
                    if (!firstRxLogged.get() && chunk.size <= 64 && KswBluetoothConfig.startsWithIap2Frame(chunk)) {
                        lastDetectTx.set(chunk)
                    }
                    val frame = KswBluetoothConfig.buildZbtFrame(KswBluetoothConfig.ZBT_MSG_RFCOMM_DATA, chunk)
                    synchronized(writeLock) {
                        socketOut.write(frame)
                        socketOut.flush()
                    }
                }

                override fun flush() {
                    synchronized(writeLock) {
                        socketOut.flush()
                    }
                }
            }

            val createdLinkRef = AtomicReference<KswBluetoothLink?>(null)
            val accessAdapter = object : BluetoothRfcommSocketAccess {
                override fun inputStream(): InputStream = queueIn
                override fun outputStream(): OutputStream = zbtOut
                override fun close() {
                    if (closed.compareAndSet(false, true)) {
                        // Close the TCP socket without sending 0x0106 so gocsdk does not trigger
                        // its 16-second CarPlay SPP teardown cooldown before a quick reconnect.
                        createdLinkRef.get()?.let { activeZbtLinkRef.compareAndSet(it, null) }
                        recoveryThread.interrupt()
                        activeCtrlAdb.get()?.cancelPendingOperations()
                        queueIn.markEof()
                        runCatching { socket.close() }
                    }
                }
            }

            val sendRawFrame: (ByteArray) -> Boolean = { frame ->
                runCatching {
                    synchronized(writeLock) {
                        if (closed.get()) return@synchronized false
                        socketOut.write(frame)
                        socketOut.flush()
                        true
                    }
                }.getOrDefault(false)
            }

            return KswBluetoothLink(
                strategy = KswBluetoothConfig.STRATEGY_ZLINK_ZBT,
                path = "tcp://127.0.0.1:${KswBluetoothConfig.ZLINK_ZBT_PORT}",
                targetAddress = effectiveTargetMac,
                localBluetoothMac = effectiveLocalMac,
                socketAccess = accessAdapter,
                sendRawZbtFrame = sendRawFrame,
            ).also { link ->
                createdLinkRef.set(link)
                activeZbtLinkRef.set(link)
            }
        } catch (error: Throwable) {
            runCatching { socket.close() }
            throw (error as? IOException) ?: IOException("ZLink6 ZBT connect failed: ${error.message}", error)
        }
    }

    /** Blocking [InputStream] fed by background ZBT `0x0105` RFCOMM frames without PipedInputStream thread-affinity issues. */
    private class QueueInputStream : InputStream() {
        private val queue = LinkedBlockingQueue<ByteArray>()
        private var current: ByteArray? = null
        private var offset = 0
        @Volatile private var eof = false

        fun offer(data: ByteArray) {
            if (data.isNotEmpty() && !eof) queue.offer(data)
        }

        fun markEof() {
            if (!eof) {
                eof = true
                queue.offer(ByteArray(0))
            }
        }

        override fun read(): Int {
            val one = ByteArray(1)
            val n = read(one, 0, 1)
            return if (n < 0) -1 else (one[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len <= 0) return 0
            while (true) {
                val buf = current
                if (buf != null && offset < buf.size) {
                    val count = minOf(len, buf.size - offset)
                    System.arraycopy(buf, offset, b, off, count)
                    offset += count
                    if (offset >= buf.size) {
                        current = null
                        offset = 0
                    }
                    return count
                }
                if (eof && queue.isEmpty()) return -1
                val next = try {
                    queue.take()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return -1
                }
                if (next.isEmpty()) return -1
                current = next
                offset = 0
            }
        }

        override fun close() {
            markEof()
        }
    }

    private fun openViaAdbBridge(
        context: Context,
        strategy: String,
        targetMac: String,
        localBluetoothMac: String?,
        customPath: String?,
        log: (String) -> Unit,
    ): KswBluetoothLink {
        val adb = LocalAdb(AdbKeys.load(context.applicationContext))
        val access = adb.connect(mayAsk = false)
        if (access != LocalAdb.Access.READY) {
            adb.close()
            throw IOException(
                "Local ADB is not ready ($access). Enable ADB over network (127.0.0.1:5555) " +
                    "and run Check head-unit Bluetooth in Settings → Connection.",
            )
        }

        val apk = context.applicationInfo.sourceDir
        val args = buildList {
            add("bridge")
            add(strategy)
            add(targetMac)
            if (!customPath.isNullOrBlank()) add(customPath.trim())
        }.toTypedArray()

        val shell = adb.openShell(KswBluetoothBridgeMain.shellCommand(apk, *args))
        if (shell == null) {
            adb.close()
            throw IOException("Could not open LocalAdb shell for KSW Bluetooth bridge")
        }

        val headerLine = shell.readUntilPrefix("${KswBluetoothBridgeMain.BRIDGE_HEADER}|", BRIDGE_STARTUP_TIMEOUT_MS)
        val (ready, errorMessage) = KswBluetoothBridgeMain.parseBridgeLine(headerLine)
        if (ready == null) {
            runCatching { shell.close() }
            runCatching { adb.close() }
            throw IOException("KSW Bluetooth bridge failed ($strategy): ${errorMessage ?: "timed out"}")
        }

        val tcp = Socket()
        try {
            tcp.connect(InetSocketAddress("127.0.0.1", ready.port), LOOPBACK_CONNECT_TIMEOUT_MS)
            tcp.tcpNoDelay = true
            tcp.soTimeout = LOOPBACK_CONNECT_TIMEOUT_MS
            val out = tcp.getOutputStream()
            out.write("${ready.token}\n".toByteArray(Charsets.US_ASCII))
            out.flush()
            val bufferedIn = BufferedInputStream(tcp.getInputStream())
            val ack = readAsciiLine(bufferedIn)
            if (ack != "OK") {
                throw IOException("KSW Bluetooth bridge rejected loopback handshake")
            }
            tcp.soTimeout = 0
            log(
                "ksw bt bridge connected strategy=${ready.strategy} path=${ready.path} " +
                    "port=${ready.port} diag=${ready.diag.ifEmpty { "none" }}",
            )

            val linkClosed = AtomicBoolean(false)
            Thread({
                val eventPrefix = "${KswBluetoothBridgeMain.EVENT_HEADER}|"
                while (!linkClosed.get()) {
                    val event = shell.readUntilPrefix(eventPrefix, 25_000)
                    if (event != null) {
                        log("ksw bt bridge event: ${event.removePrefix(eventPrefix)}")
                        break
                    }
                    if (linkClosed.get()) break
                }
            }, "ksw-bt-bridge-events").apply {
                isDaemon = true
                start()
            }

            val accessAdapter = object : BluetoothRfcommSocketAccess {
                override fun inputStream(): InputStream = bufferedIn
                override fun outputStream(): OutputStream = out
                override fun close() {
                    linkClosed.set(true)
                    runCatching { tcp.close() }
                    runCatching { shell.close() }
                    runCatching { adb.cancelPendingOperations() }
                    runCatching { adb.close() }
                }
            }
            return KswBluetoothLink(
                strategy = ready.strategy,
                path = ready.path,
                targetAddress = targetMac,
                localBluetoothMac = localBluetoothMac,
                socketAccess = accessAdapter,
            )
        } catch (error: Throwable) {
            runCatching { tcp.close() }
            runCatching { shell.close() }
            runCatching { adb.cancelPendingOperations() }
            runCatching { adb.close() }
            throw error
        }
    }

    private fun openDirectLocalSocket(
        targetMac: String,
        localBluetoothMac: String?,
        customPath: String?,
        log: (String) -> Unit,
    ): KswBluetoothLink {
        val candidates = buildList {
            if (!customPath.isNullOrBlank()) add(customPath.trim())
            addAll(KswBluetoothConfig.DEFAULT_DATA_SOCKETS)
        }.distinct()
        var lastError: Throwable? = null
        for (path in candidates) {
            val socket = LocalSocket()
            try {
                val address = if (path.startsWith("@")) {
                    LocalSocketAddress(path.removePrefix("@"), LocalSocketAddress.Namespace.ABSTRACT)
                } else {
                    LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM)
                }
                socket.connect(address)
                log("ksw bt direct LocalSocket connected path=$path")
                val accessAdapter = object : BluetoothRfcommSocketAccess {
                    override fun inputStream(): InputStream? = socket.inputStream
                    override fun outputStream(): OutputStream? = socket.outputStream
                    override fun close() = socket.close()
                }
                return KswBluetoothLink(
                    strategy = "direct-socket",
                    path = path,
                    targetAddress = targetMac,
                    localBluetoothMac = localBluetoothMac,
                    socketAccess = accessAdapter,
                )
            } catch (error: Throwable) {
                lastError = error
                runCatching { socket.close() }
            }
        }
        throw IOException("Direct GOCSDK LocalSocket unavailable", lastError)
    }

    private fun readAsciiLine(input: InputStream): String {
        val sb = StringBuilder()
        while (sb.length < 64) {
            val ch = input.read()
            if (ch < 0 || ch == '\n'.code) break
            if (ch != '\r'.code) sb.append(ch.toChar())
        }
        return sb.toString()
    }
}
