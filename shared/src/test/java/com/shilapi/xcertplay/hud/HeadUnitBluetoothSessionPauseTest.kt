package com.shilapi.xcertplay.hud

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HeadUnitBluetoothSessionPauseTest {
    private class FakeJournal(initial: HeadUnitBtPauseState = HeadUnitBtPauseState(pending = false)) : HeadUnitBtPauseJournal {
        var state = initial
        var saves = 0
        var clears = 0

        override fun load(): HeadUnitBtPauseState = state
        override fun save(state: HeadUnitBtPauseState): Boolean {
            this.state = state
            saves++
            return true
        }

        override fun clear(): Boolean {
            state = HeadUnitBtPauseState(pending = false)
            clears++
            return true
        }
    }

    private class FakeTransport(
        var disconnectResult: Boolean = true,
        var reconnectResult: Boolean = true,
    ) : HeadUnitBtPauseTransport {
        val calls = mutableListOf<String>()

        override fun disconnect(useZbt: Boolean, targetMac: String?, customPath: String?, log: (String) -> Unit): Boolean {
            calls.add("disconnect:zbt=$useZbt:mac=$targetMac:path=$customPath")
            return disconnectResult
        }

        override fun reconnect(useZbt: Boolean, targetMac: String?, customPath: String?, log: (String) -> Unit): Boolean {
            calls.add("reconnect:zbt=$useZbt:mac=$targetMac:path=$customPath")
            return reconnectResult
        }
    }

    private class Fixture(
        initial: HeadUnitBtPauseState = HeadUnitBtPauseState(pending = false),
        disconnectResult: Boolean = true,
        reconnectResult: Boolean = true,
    ) {
        val journal = FakeJournal(initial)
        val transport = FakeTransport(disconnectResult, reconnectResult)
        val scheduled = mutableListOf<() -> Unit>()
        val cancelled = mutableListOf<Int>()
        val async = mutableListOf<() -> Unit>()
        val controller = HeadUnitBluetoothPauseController(
            journal = journal,
            transport = transport,
            scheduleTask = { _, action ->
                val idx = scheduled.size
                scheduled.add(action)
                ({ cancelled.add(idx); Unit })
            },
            executeAsync = { action -> async.add(action) },
        )

        fun runScheduled() {
            val copy = scheduled.toList()
            scheduled.clear()
            copy.forEach { it() }
        }

        fun runAsync() {
            val copy = async.toList()
            async.clear()
            copy.forEach { it() }
        }
    }

    @Test fun pausesZbtBluetoothOnActiveAndReconnectsOnEnd() {
        val fx = Fixture()
        val owner = Any()

        fx.controller.onCarPlaySessionActive(
            owner = owner,
            usedHeadUnitBt = true,
            usedZbt = true,
            carBluetoothAudio = false,
            targetMac = "30:D7:A1:6C:13:66",
            customPath = null,
        )
        assertEquals(1, fx.scheduled.size)
        assertFalse(fx.journal.state.pending)

        fx.runScheduled()
        assertTrue(fx.journal.state.pending)
        assertTrue(fx.journal.state.useZbt)
        assertEquals("30:D7:A1:6C:13:66", fx.journal.state.targetMac)
        assertEquals(listOf("disconnect:zbt=true:mac=30:D7:A1:6C:13:66:path=null"), fx.transport.calls)

        fx.controller.onCarPlaySessionEnded(owner)
        fx.runAsync()
        assertFalse(fx.journal.state.pending)
        assertEquals(
            listOf(
                "disconnect:zbt=true:mac=30:D7:A1:6C:13:66:path=null",
                "reconnect:zbt=true:mac=30:D7:A1:6C:13:66:path=null",
            ),
            fx.transport.calls,
        )
    }

    @Test fun skipsPauseWhenCarBluetoothAudioEnabledOrNotHeadUnitBt() {
        val fx = Fixture()
        val owner = Any()

        fx.controller.onCarPlaySessionActive(
            owner = owner,
            usedHeadUnitBt = true,
            usedZbt = true,
            carBluetoothAudio = true,
            targetMac = "AA:BB:CC:DD:EE:FF",
            customPath = null,
        )
        fx.controller.onCarPlaySessionActive(
            owner = owner,
            usedHeadUnitBt = false,
            usedZbt = false,
            carBluetoothAudio = false,
            targetMac = "AA:BB:CC:DD:EE:FF",
            customPath = null,
        )
        assertTrue(fx.scheduled.isEmpty())
        assertTrue(fx.transport.calls.isEmpty())
    }

    @Test fun cancelsPendingDisconnectWhenSessionClosesBeforeDelay() {
        val fx = Fixture()
        val owner = Any()
        var active = true

        fx.controller.onCarPlaySessionActive(
            owner = owner,
            usedHeadUnitBt = true,
            usedZbt = true,
            carBluetoothAudio = false,
            targetMac = "AA:BB:CC:DD:EE:FF",
            customPath = null,
            stillActive = { active },
        )
        active = false
        fx.controller.onCarPlaySessionEnded(owner)
        fx.runScheduled()
        fx.runAsync()

        assertEquals(listOf(0), fx.cancelled)
        assertTrue(fx.transport.calls.isEmpty())
        assertFalse(fx.journal.state.pending)
    }

    @Test fun clearsJournalWhenDisconnectFails() {
        val fx = Fixture(disconnectResult = false)
        val owner = Any()

        fx.controller.onCarPlaySessionActive(
            owner = owner,
            usedHeadUnitBt = true,
            usedZbt = false,
            carBluetoothAudio = false,
            targetMac = "AA:BB:CC:DD:EE:FF",
            customPath = "/dev/goc_serial",
        )
        fx.runScheduled()

        assertEquals(listOf("disconnect:zbt=false:mac=AA:BB:CC:DD:EE:FF:path=/dev/goc_serial"), fx.transport.calls)
        assertFalse(fx.journal.state.pending)
        assertEquals(1, fx.journal.clears)
    }

    @Test fun restoresPendingJournalOnAppOpen() {
        val fx = Fixture(
            initial = HeadUnitBtPauseState(
                pending = true,
                useZbt = true,
                targetMac = "11:22:33:44:55:66",
                customPath = "/dev/goc_serial",
            ),
        )

        fx.controller.restoreIfNeeded()
        fx.runAsync()

        assertEquals(listOf("reconnect:zbt=true:mac=11:22:33:44:55:66:path=/dev/goc_serial"), fx.transport.calls)
        assertFalse(fx.journal.state.pending)
    }
}
