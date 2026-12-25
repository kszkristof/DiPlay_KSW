package com.shilapi.xcertplay.transport

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothSocket
import java.io.IOException
import java.util.UUID

/**
 * Compatibility RFCOMM connector for head units where standard secure SDP UUID lookup fails
 * (e.g., KSW / Qualcomm builds whose Android Bluetooth stack rejects secure iAP2 SDP or needs
 * insecure / direct-channel RFCOMM sockets).
 */
internal object AndroidCompatRfcomm {
    private const val DEFAULT_TOTAL_BUDGET_MS = 18_000L

    /**
     * Connects to [device] for Apple's iAP2 service [uuid], trying:
     * 1. Secure RFCOMM by UUID (`createRfcommSocketToServiceRecord`)
     * 2. Insecure RFCOMM by UUID (`createInsecureRfcommSocketToServiceRecord`)
     * 3. Hidden reflection `createRfcommSocket(channel)` / `createInsecureRfcommSocket(channel)`
     *    on the common iOS iAP2 RFCOMM channels, bounded by [totalBudgetMs].
     */
    fun connectWithFallback(
        device: BluetoothDevice,
        uuid: UUID,
        connectSocket: (BluetoothSocket) -> Unit,
        onSocketCreated: (BluetoothSocket) -> Unit,
        log: (String) -> Unit,
        totalBudgetMs: Long = DEFAULT_TOTAL_BUDGET_MS,
    ): BluetoothSocket {
        val cachedUuids = runCatching { device.uuids?.map { it.uuid } }.getOrNull().orEmpty()
        log(
            "compat RFCOMM start address=${device.address} " +
                "cachedUuids=${cachedUuids.size} hasIap2=${uuid in cachedUuids}",
        )
        val attempts = mutableListOf<Pair<String, () -> BluetoothSocket>>()
        attempts.add("secure-uuid" to { device.createRfcommSocketToServiceRecord(uuid) })
        attempts.add("insecure-uuid" to { device.createInsecureRfcommSocketToServiceRecord(uuid) })
        // Common RFCOMM channels assigned to Apple iAP2 on iOS when SDP lookup is blocked.
        for (channel in listOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12)) {
            attempts.add("reflect-ch$channel" to { createReflectionSocket(device, channel, insecure = false) })
            attempts.add("reflect-insecure-ch$channel" to { createReflectionSocket(device, channel, insecure = true) })
        }

        val deadlineNs = System.nanoTime() + totalBudgetMs * 1_000_000L
        var lastError: Throwable? = null
        for ((index, entry) in attempts.withIndex()) {
            val (label, factory) = entry
            if (index >= 2 && System.nanoTime() >= deadlineNs) {
                log("compat RFCOMM budget exhausted after $index attempts")
                break
            }
            val socket = try {
                factory()
            } catch (error: Throwable) {
                lastError = error
                continue
            }
            onSocketCreated(socket)
            try {
                connectSocket(socket)
                log("compat RFCOMM connected via $label address=${device.address}")
                return socket
            } catch (error: Throwable) {
                lastError = error
                runCatching { socket.close() }
                if (BluetoothLinkCheck.socketServiceMissing(error)) {
                    throw BluetoothLinkCheck.connectFailure(error, device.address)
                }
                log("compat RFCOMM attempt=$label failed: ${error.javaClass.simpleName}")
            }
        }
        throw BluetoothLinkCheck.connectFailure(
            lastError ?: IOException("All RFCOMM compatibility attempts failed"),
            device.address,
        )
    }

    private fun createReflectionSocket(
        device: BluetoothDevice,
        channel: Int,
        insecure: Boolean,
    ): BluetoothSocket {
        val methodName = if (insecure) "createInsecureRfcommSocket" else "createRfcommSocket"
        val method = device.javaClass.getMethod(methodName, Int::class.javaPrimitiveType)
        return method.invoke(device, channel) as BluetoothSocket
    }
}
