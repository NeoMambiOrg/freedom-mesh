// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.ble

import kotlinx.coroutines.flow.SharedFlow

/**
 * Events emitted by [BleCentralDriver].
 */
sealed class BleCentralEvent {
    data class DeviceDiscovered(val deviceId: String, val rssi: Int, val advertisingData: ByteArray) : BleCentralEvent()
    data class Connected(val deviceId: String) : BleCentralEvent()
    data class Disconnected(val deviceId: String, val reason: Int) : BleCentralEvent()
    data class MtuChanged(val deviceId: String, val mtu: Int) : BleCentralEvent()
    data class TxNotification(val deviceId: String, val payload: ByteArray) : BleCentralEvent()
    data class Error(val deviceId: String?, val cause: Throwable) : BleCentralEvent()
}

/** BLE central (client) driver. Platform-specific implementation. */
interface BleCentralDriver {
    val events: SharedFlow<BleCentralEvent>

    suspend fun startScan()
    suspend fun stopScan()
    suspend fun connect(deviceId: String)
    suspend fun disconnect(deviceId: String)
    suspend fun requestMtu(deviceId: String, mtu: Int): Int
    suspend fun subscribeTx(deviceId: String)
    suspend fun writeRx(deviceId: String, payload: ByteArray, withResponse: Boolean = false)
    fun isAvailable(): Boolean
}

/**
 * Events emitted by [BlePeripheralDriver].
 */
sealed class BlePeripheralEvent {
    data class CentralSubscribed(val centralId: String) : BlePeripheralEvent()
    data class CentralUnsubscribed(val centralId: String) : BlePeripheralEvent()
    data class RxWriteReceived(val centralId: String, val payload: ByteArray) : BlePeripheralEvent()
    data class MtuChanged(val centralId: String, val mtu: Int) : BlePeripheralEvent()
    data class Error(val cause: Throwable) : BlePeripheralEvent()
}

/** BLE peripheral (server) driver. Platform-specific implementation. */
interface BlePeripheralDriver {
    val events: SharedFlow<BlePeripheralEvent>

    suspend fun startAdvertising()
    suspend fun stopAdvertising()
    suspend fun notifyTx(centralId: String?, payload: ByteArray)
    suspend fun isSubscribed(centralId: String): Boolean
    fun isAvailable(): Boolean
}

/** expect/actual factory that provides the concrete BLE drivers. */
expect class BleDriverFactory() {
    fun createCentral(): BleCentralDriver
    fun createPeripheral(): BlePeripheralDriver
}
