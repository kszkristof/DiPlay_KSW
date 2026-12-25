package com.shilapi.xcertplay.hud

import android.content.Context
import android.util.Log
import com.shilapi.xcertplay.transport.KswBluetoothClient
import com.shilapi.xcertplay.transport.KswBluetoothConfig
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/** Saved metadata for restoring a head-unit Bluetooth link disconnected during CarPlay. */
internal data class HeadUnitBtPauseState(
    val pending: Boolean,
    val useZbt: Boolean = false,
    val targetMac: String? = null,
    val customPath: String? = null,
)

/** Persistence boundary for crash-safe head-unit Bluetooth pause/restore. */
internal interface HeadUnitBtPauseJournal {
    fun load(): HeadUnitBtPauseState
    fun save(state: HeadUnitBtPauseState): Boolean
    fun clear(): Boolean = save(HeadUnitBtPauseState(pending = false))
}

/** Transport boundary for issuing disconnect/reconnect requests to `gocsdk` / `libzbt`. */
internal interface HeadUnitBtPauseTransport {
    fun disconnect(useZbt: Boolean, targetMac: String?, customPath: String?, log: (String) -> Unit): Boolean
    fun reconnect(useZbt: Boolean, targetMac: String?, customPath: String?, log: (String) -> Unit): Boolean
}

/**
 * Pure, JVM-testable controller that disconnects the head unit's external Bluetooth audio/HFP
 * profiles (`gocsdk` / `libzbt`) once wireless CarPlay is active, preventing the stock head-unit
 * music app from sending AVRCP Pause commands when playback starts in CarPlay, and reconnects
 * Bluetooth automatically when CarPlay ends (or on next app launch after an abrupt kill).
 */
internal class HeadUnitBluetoothPauseController(
    private val journal: HeadUnitBtPauseJournal,
    private val transport: HeadUnitBtPauseTransport,
    private val scheduleTask: (delayMillis: Long, action: () -> Unit) -> (() -> Unit),
    private val executeAsync: (action: () -> Unit) -> Unit,
) {
    private val gate = Any()
    private var activeOwner: Any? = null
    private var cancelPending: (() -> Unit)? = null

    fun onCarPlaySessionActive(
        owner: Any,
        usedHeadUnitBt: Boolean,
        usedZbt: Boolean,
        carBluetoothAudio: Boolean,
        targetMac: String?,
        customPath: String?,
        delayMillis: Long = DEFAULT_DELAY_MS,
        log: (String) -> Unit = {},
        stillActive: () -> Boolean = { true },
    ) {
        if (!usedHeadUnitBt || carBluetoothAudio) return
        val delay = delayMillis.coerceAtLeast(0L)
        synchronized(gate) {
            if (!stillActive()) return
            activeOwner = owner
            cancelPending?.invoke()
            cancelPending = scheduleTask(delay) {
                val shouldRun = synchronized(gate) {
                    if (activeOwner !== owner || !stillActive()) {
                        false
                    } else {
                        cancelPending = null
                        true
                    }
                }
                if (!shouldRun) return@scheduleTask
                val state = HeadUnitBtPauseState(
                    pending = true,
                    useZbt = usedZbt,
                    targetMac = targetMac,
                    customPath = customPath,
                )
                if (!runCatching { journal.save(state) }.getOrDefault(false)) {
                    log("head-unit Bluetooth pause skipped: restore note could not be saved")
                    return@scheduleTask
                }
                val ok = runCatching {
                    transport.disconnect(usedZbt, targetMac, customPath, log)
                }.getOrDefault(false)
                if (ok) {
                    log("head-unit Bluetooth paused for CarPlay (via=${if (usedZbt) "zbt" else "goc_serial"})")
                } else {
                    runCatching { journal.clear() }
                    log("head-unit Bluetooth pause failed (via=${if (usedZbt) "zbt" else "goc_serial"})")
                }
            }
        }
    }

    fun onCarPlaySessionEnded(owner: Any, log: (String) -> Unit = {}) {
        val shouldRestore = synchronized(gate) {
            if (activeOwner !== owner) {
                false
            } else {
                activeOwner = null
                cancelPending?.invoke()
                cancelPending = null
                runCatching { journal.load().pending }.getOrDefault(false)
            }
        }
        if (shouldRestore) {
            executeAsync { restorePending(log) }
        }
    }

    fun restoreIfNeeded(log: (String) -> Unit = {}) {
        val hasPending = synchronized(gate) {
            runCatching { journal.load().pending }.getOrDefault(false)
        }
        if (hasPending) {
            executeAsync { restorePending(log) }
        }
    }

    private fun restorePending(log: (String) -> Unit) {
        val saved = synchronized(gate) {
            runCatching { journal.load() }.getOrNull()
        } ?: return
        if (!saved.pending) return
        val ok = runCatching {
            transport.reconnect(saved.useZbt, saved.targetMac, saved.customPath, log)
        }.getOrDefault(false)
        runCatching { journal.clear() }
        if (ok) {
            log("head-unit Bluetooth reconnect requested after CarPlay")
        } else {
            log("head-unit Bluetooth reconnect could not be sent")
        }
    }

    companion object {
        const val DEFAULT_DELAY_MS = 1_500L
    }
}

/**
 * Automatic head-unit Bluetooth (`gocsdk` / `libzbt`) audio/HFP pause during wireless CarPlay.
 *
 * When wireless CarPlay runs over an external `gocsdk` / `libzbt` Bluetooth stack, the phone stays
 * linked to `gocsdk` over A2DP/AVRCP. Because the head unit's stock Bluetooth music app is not open,
 * it immediately sends AVRCP Pause whenever CarPlay starts music. Disconnecting via `libzbt`
 * `0x0106` (which calls `a2dp_Disconnect` + `hfp_disconnect` in `gocsdk`) on session active and
 * reconnecting via `0x0114` (`hfp_connect_auto`) on session end matches stock ZLink behavior and
 * requires no ADB when `libzbt` is active.
 */
object HeadUnitBluetoothSessionPause {
    private const val TAG = "DiPlay-HeadUnit-BT"
    private const val PREFS = "diplay_headunit_bt_pause"
    private const val KEY_PENDING = "pending"
    private const val KEY_USE_ZBT = "use_zbt"
    private const val KEY_TARGET_MAC = "target_mac"
    private const val KEY_CUSTOM_PATH = "custom_path"

    private val worker: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { task ->
        Thread(task, "diplay-headunit-bt-pause").apply { isDaemon = true }
    }
    private val controllerLock = Any()
    @Volatile private var cachedController: HeadUnitBluetoothPauseController? = null

    private fun controller(context: Context): HeadUnitBluetoothPauseController = synchronized(controllerLock) {
        cachedController ?: run {
            val app = context.applicationContext
            val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val journal = object : HeadUnitBtPauseJournal {
                override fun load(): HeadUnitBtPauseState = HeadUnitBtPauseState(
                    pending = prefs.getBoolean(KEY_PENDING, false),
                    useZbt = prefs.getBoolean(KEY_USE_ZBT, false),
                    targetMac = prefs.getString(KEY_TARGET_MAC, null),
                    customPath = prefs.getString(KEY_CUSTOM_PATH, null),
                )

                override fun save(state: HeadUnitBtPauseState): Boolean = prefs.edit()
                    .putBoolean(KEY_PENDING, state.pending)
                    .putBoolean(KEY_USE_ZBT, state.useZbt)
                    .putString(KEY_TARGET_MAC, state.targetMac)
                    .putString(KEY_CUSTOM_PATH, state.customPath)
                    .commit()

                override fun clear(): Boolean = prefs.edit().clear().commit()
            }
            val transport = object : HeadUnitBtPauseTransport {
                override fun disconnect(
                    useZbt: Boolean,
                    targetMac: String?,
                    customPath: String?,
                    log: (String) -> Unit,
                ): Boolean = if (useZbt) {
                    KswBluetoothClient.sendZbtControlFrame(
                        frame = KswBluetoothConfig.buildZbtDisconnectFrame(),
                        actionName = "disconnect",
                        log = log,
                    )
                } else {
                    KswBluetoothClient.sendGocSerialControl(
                        context = app,
                        action = KswBluetoothConfig.CTRL_ACTION_DISCONNECT_BT,
                        targetMac = targetMac,
                        customPath = customPath,
                        log = log,
                    )
                }

                override fun reconnect(
                    useZbt: Boolean,
                    targetMac: String?,
                    customPath: String?,
                    log: (String) -> Unit,
                ): Boolean {
                    val sentViaZbt = useZbt && KswBluetoothClient.sendZbtControlFrame(
                        frame = KswBluetoothConfig.buildZbtReconnectFrame(),
                        actionName = "reconnect",
                        log = log,
                    )
                    if (sentViaZbt) return true
                    return KswBluetoothClient.sendGocSerialControl(
                        context = app,
                        action = KswBluetoothConfig.CTRL_ACTION_CONNECT_HFP,
                        targetMac = targetMac,
                        customPath = customPath,
                        log = log,
                    )
                }
            }
            HeadUnitBluetoothPauseController(
                journal = journal,
                transport = transport,
                scheduleTask = { delayMs, action ->
                    val future: ScheduledFuture<*> = worker.schedule(action, delayMs, TimeUnit.MILLISECONDS)
                    ({ future.cancel(false); Unit })
                },
                executeAsync = { action -> worker.execute(action) },
            ).also { cachedController = it }
        }
    }

    fun onCarPlaySessionActive(
        context: Context,
        owner: Any,
        usedHeadUnitBt: Boolean,
        usedZbt: Boolean,
        carBluetoothAudio: Boolean,
        targetMac: String?,
        customPath: String?,
        delayMillis: Long = HeadUnitBluetoothPauseController.DEFAULT_DELAY_MS,
        log: (String) -> Unit = { Log.i(TAG, it) },
        stillActive: () -> Boolean = { true },
    ) {
        controller(context).onCarPlaySessionActive(
            owner = owner,
            usedHeadUnitBt = usedHeadUnitBt,
            usedZbt = usedZbt,
            carBluetoothAudio = carBluetoothAudio,
            targetMac = targetMac,
            customPath = customPath,
            delayMillis = delayMillis,
            log = log,
            stillActive = stillActive,
        )
    }

    fun onCarPlaySessionEnded(
        context: Context,
        owner: Any,
        log: (String) -> Unit = { Log.i(TAG, it) },
    ) {
        controller(context).onCarPlaySessionEnded(owner, log)
    }

    fun onAppOpened(
        context: Context,
        log: (String) -> Unit = { Log.i(TAG, it) },
    ) {
        controller(context).restoreIfNeeded(log)
    }
}
