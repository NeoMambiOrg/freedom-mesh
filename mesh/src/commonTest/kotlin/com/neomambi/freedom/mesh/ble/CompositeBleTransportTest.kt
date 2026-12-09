// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.ble

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class CompositeBleTransportTest {

    @Test
    fun backoff_grows_exponentially_and_caps_at_5s() {
        // The cap dropped from 30 s to 5 s so a Bluetooth toggle does not leave the
        // device waiting half a minute; the test still used the old cap.
        assertEquals(1_000L, CompositeBleTransport.backoffDelayMs(1))
        assertEquals(2_000L, CompositeBleTransport.backoffDelayMs(2))
        assertEquals(4_000L, CompositeBleTransport.backoffDelayMs(3))
        assertEquals(5_000L, CompositeBleTransport.backoffDelayMs(4))
        assertEquals(5_000L, CompositeBleTransport.backoffDelayMs(10))
    }

    @Test
    fun reconnect_on_error_status_after_backoff() = runTest(UnconfinedTestDispatcher()) {
        val central = FakeCentral()
        val peripheral = FakePeripheral()
        val scopeJob = SupervisorJob()
        val transport = CompositeBleTransport(central, peripheral, CoroutineScope(coroutineContext + scopeJob))

        transport.start()
        central.emit(BleCentralEvent.Connected("dev-1"))
        central.emit(BleCentralEvent.Disconnected("dev-1", reason = 133))

        assertEquals(0, central.connectCalls.size, "no reconnect before the back-off")
        advanceTimeBy(1_100L)
        assertEquals(listOf("dev-1"), central.connectCalls, "reconnect after the back-off")

        transport.stop()
        scopeJob.cancel()
    }

    /**
     * A "clean" disconnect (reason 0) also retries: on Android many real link
     * losses arrive that way without a reason, and skipping them left the client
     * connected in limbo. This test used to assert the opposite and, because the
     * assertion failed before the scope was cancelled, the transport's periodic
     * loops left `runTest` spinning forever.
     */
    @Test
    fun reconnect_also_on_clean_disconnect() = runTest(UnconfinedTestDispatcher()) {
        val central = FakeCentral()
        val peripheral = FakePeripheral()
        val scopeJob = SupervisorJob()
        val transport = CompositeBleTransport(central, peripheral, CoroutineScope(coroutineContext + scopeJob))
        try {
            transport.start()
            central.emit(BleCentralEvent.Connected("dev-1"))
            central.emit(BleCentralEvent.Disconnected("dev-1", reason = 0))

            advanceTimeBy(1_100L)
            assertEquals(listOf("dev-1"), central.connectCalls, "reconnect after the back-off")
        } finally {
            transport.stop()
            scopeJob.cancel()
        }
    }

    @Test
    fun stop_cancels_pending_reconnect() = runTest(UnconfinedTestDispatcher()) {
        val central = FakeCentral()
        val peripheral = FakePeripheral()
        val scopeJob = SupervisorJob()
        val transport = CompositeBleTransport(central, peripheral, CoroutineScope(coroutineContext + scopeJob))

        transport.start()
        central.emit(BleCentralEvent.Connected("dev-1"))
        central.emit(BleCentralEvent.Disconnected("dev-1", reason = 8))

        // The retry has not fired yet (1 s back-off)
        transport.stop()
        advanceTimeBy(5_000L)

        assertTrue(central.connectCalls.isEmpty(), "stop() cancels pending retries")
        scopeJob.cancel()
    }

    private class FakeCentral : BleCentralDriver {
        private val _events = MutableSharedFlow<BleCentralEvent>(extraBufferCapacity = 64)
        override val events: SharedFlow<BleCentralEvent> = _events.asSharedFlow()
        val connectCalls = mutableListOf<String>()
        suspend fun emit(e: BleCentralEvent) { _events.emit(e) }
        override suspend fun startScan() {}
        override suspend fun stopScan() {}
        override suspend fun connect(deviceId: String) { connectCalls += deviceId }
        override suspend fun disconnect(deviceId: String) {}
        override suspend fun requestMtu(deviceId: String, mtu: Int): Int = mtu
        override suspend fun subscribeTx(deviceId: String) {}
        override suspend fun writeRx(deviceId: String, payload: ByteArray, withResponse: Boolean) {}
        override fun isAvailable(): Boolean = true
    }

    private class FakePeripheral : BlePeripheralDriver {
        private val _events = MutableSharedFlow<BlePeripheralEvent>(extraBufferCapacity = 64)
        override val events: SharedFlow<BlePeripheralEvent> = _events.asSharedFlow()
        override suspend fun startAdvertising() {}
        override suspend fun stopAdvertising() {}
        override suspend fun notifyTx(centralId: String?, payload: ByteArray) {}
        override suspend fun isSubscribed(centralId: String): Boolean = false
        override fun isAvailable(): Boolean = true
    }
}
