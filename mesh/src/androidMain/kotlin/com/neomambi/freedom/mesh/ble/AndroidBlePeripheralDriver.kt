// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.os.Build
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.ParcelUuid
import com.neomambi.freedom.mesh.platform.Logger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

private const val TAG = "AndroidBlePeripheral"

/**
 * Android implementation of `BlePeripheralDriver`.
 *
 *  - Advertises [BleConstants.SERVICE_UUID] with `BluetoothLeAdvertiser`.
 *  - Exposes a `BluetoothGattServer` with two characteristics:
 *      - TX (read + notify) — sends data to subscribed centrals.
 *      - RX (write + write-no-response) — receives data from centrals.
 *  - Keeps the set of centrals subscribed to TX (through CCCD writes) in
 *    `connectedLinks`. Only those are notified.
 *
 * Limitations:
 *  - No automatic reconnection.
 *  - Centrals' RSSI is not reported (not available to an Android GATT server).
 *  - No long writes: packets larger than the MTU must arrive already fragmented.
 */
class AndroidBlePeripheralDriver(private val context: Context) : BlePeripheralDriver {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _events = MutableSharedFlow<BlePeripheralEvent>(extraBufferCapacity = 256)
    override val events: SharedFlow<BlePeripheralEvent> = _events.asSharedFlow()

    private val _connectedLinks = MutableStateFlow<Set<String>>(emptySet())
    val connectedLinksFlow: StateFlow<Set<String>> = _connectedLinks.asStateFlow()

    private val btManager: BluetoothManager? =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter get() = btManager?.adapter
    private val advertiser get() = adapter?.bluetoothLeAdvertiser

    private var gattServer: BluetoothGattServer? = null
    private var advertising = false

    private val serviceUuid: UUID = UUID.fromString(BleConstants.SERVICE_UUID)
    private val txCharUuid: UUID = UUID.fromString(BleConstants.TX_CHARACTERISTIC)
    private val rxCharUuid: UUID = UUID.fromString(BleConstants.RX_CHARACTERISTIC)
    private val cccdUuid: UUID = UUID.fromString(BleConstants.CCCD_DESCRIPTOR)

    private lateinit var txCharacteristic: BluetoothGattCharacteristic
    private lateinit var rxCharacteristic: BluetoothGattCharacteristic

    /** Centrals that wrote ENABLE_NOTIFICATION to their CCCD. */
    private val subscribedCentrals = ConcurrentHashMap<String, BluetoothDevice>()

    override fun isAvailable(): Boolean = advertiser != null && adapter?.isEnabled == true

    /** Clears state when the user turns Bluetooth off from Quick Settings. */
    private val adapterStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
            if (state == BluetoothAdapter.STATE_TURNING_OFF || state == BluetoothAdapter.STATE_OFF) {
                Logger.info(TAG, "adapter going OFF — clearing peripheral state")
                val previous = subscribedCentrals.keys.toList()
                subscribedCentrals.clear()
                _connectedLinks.value = emptySet()
                scope.launch {
                    for (id in previous) {
                        _events.emit(BlePeripheralEvent.CentralUnsubscribed(id))
                    }
                }
                advertising = false
            }
        }
    }
    init {
        runCatching {
            context.registerReceiver(
                adapterStateReceiver,
                IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            )
        }.onFailure { Logger.warn(TAG, "registerReceiver failed: ${it.message}") }
    }

    @SuppressLint("MissingPermission")
    override suspend fun startAdvertising() = withContext(Dispatchers.IO) {
        if (advertising) return@withContext
        val manager = btManager ?: return@withContext

        // Build the GATT server and register the service.
        val service = BluetoothGattService(serviceUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        txCharacteristic = BluetoothGattCharacteristic(
            txCharUuid,
            BluetoothGattCharacteristic.PROPERTY_READ or BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        val cccd = BluetoothGattDescriptor(
            cccdUuid,
            BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
        )
        txCharacteristic.addDescriptor(cccd)
        service.addCharacteristic(txCharacteristic)

        rxCharacteristic = BluetoothGattCharacteristic(
            rxCharUuid,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        service.addCharacteristic(rxCharacteristic)

        try {
            val server = manager.openGattServer(context, serverCallback)
                ?: run {
                    Logger.error(TAG, "openGattServer returned null", null)
                    return@withContext
                }
            server.addService(service)
            gattServer = server
        } catch (e: SecurityException) {
            Logger.error(TAG, "Missing BLUETOOTH_CONNECT for openGattServer", e)
            return@withContext
        }

        // Start advertising with only the service UUID (no device name, to save payload).
        val advData = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(serviceUuid))
            .build()
        val settings = AdvertiseSettings.Builder()
            // LOW_LATENCY = ~100 ms between packets (vs ~250 ms in BALANCED). It noticeably
            // improves discovery latency from iOS at the cost of some battery. Acceptable
            // while the mesh is explicitly switched on by the user.
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(true)
            .build()
        try {
            advertiser?.startAdvertising(settings, advData, advertiseCallback)
            advertising = true
            Logger.info(TAG, "BLE advertising started")
        } catch (e: SecurityException) {
            Logger.error(TAG, "Missing BLUETOOTH_ADVERTISE", e)
        } catch (e: Throwable) {
            Logger.error(TAG, "startAdvertising failed", e)
        }
    }

    @SuppressLint("MissingPermission")
    override suspend fun stopAdvertising() = withContext(Dispatchers.IO) {
        if (!advertising) return@withContext
        try {
            advertiser?.stopAdvertising(advertiseCallback)
        } catch (e: Throwable) {
            Logger.warn(TAG, "stopAdvertising threw ${e.message}")
        }
        try {
            gattServer?.close()
        } catch (_: Throwable) { /* noop */ }
        gattServer = null
        subscribedCentrals.clear()
        _connectedLinks.value = emptySet()
        advertising = false
    }

    @SuppressLint("MissingPermission")
    override suspend fun notifyTx(centralId: String?, payload: ByteArray) = withContext(Dispatchers.IO) {
        val server = gattServer ?: return@withContext
        val targets = if (centralId == null) {
            subscribedCentrals.values.toList()
        } else {
            listOfNotNull(subscribedCentrals[centralId])
        }
        if (targets.isEmpty()) {
            Logger.warn(TAG, "notifyTx: no subscribed centrals (size=${payload.size})")
            return@withContext
        }
        for (central in targets) {
            try {
                val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    // API 33+: the new method takes the value explicitly and returns a status
                    // code (not a Boolean). The deprecated setValue +
                    // notifyCharacteristicChanged (legacy) path can fail silently on some vendors
                    // with SDK 33+.
                    val status = server.notifyCharacteristicChanged(central, txCharacteristic, false, payload)
                    status == BluetoothStatusCodes.SUCCESS
                } else {
                    @Suppress("DEPRECATION")
                    txCharacteristic.value = payload
                    @Suppress("DEPRECATION")
                    server.notifyCharacteristicChanged(central, txCharacteristic, false)
                }
                if (!ok) {
                    Logger.warn(TAG, "notifyTx returned !ok to ${central.address} size=${payload.size}")
                }
            } catch (e: SecurityException) {
                Logger.error(TAG, "notify: missing BLUETOOTH_CONNECT", e)
            } catch (e: Throwable) {
                Logger.warn(TAG, "notifyCharacteristicChanged failed to ${central.address}: ${e.message}")
            }
        }
    }

    override suspend fun isSubscribed(centralId: String): Boolean =
        subscribedCentrals.containsKey(centralId)

    // -------------------- Callbacks --------------------

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            scope.launch {
                _events.emit(BlePeripheralEvent.Error(RuntimeException("advertise start failed code=$errorCode")))
            }
        }
    }

    @SuppressLint("MissingPermission")
    private val serverCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            val id = device.address ?: return
            when (newState) {
                BluetoothProfile.STATE_DISCONNECTED -> {
                    subscribedCentrals.remove(id)
                    _connectedLinks.value = _connectedLinks.value - id
                    scope.launch { _events.emit(BlePeripheralEvent.CentralUnsubscribed(id)) }
                }
                BluetoothProfile.STATE_CONNECTED -> {
                    // No notification subscription yet — wait for the CCCD write.
                }
            }
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (descriptor.uuid == cccdUuid && descriptor.characteristic.uuid == txCharUuid) {
                val centralId = device.address ?: return
                val enabling = value != null && value.isNotEmpty() &&
                    value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                if (enabling) {
                    subscribedCentrals[centralId] = device
                    _connectedLinks.value = _connectedLinks.value + centralId
                    scope.launch { _events.emit(BlePeripheralEvent.CentralSubscribed(centralId)) }
                } else {
                    subscribedCentrals.remove(centralId)
                    _connectedLinks.value = _connectedLinks.value - centralId
                    scope.launch { _events.emit(BlePeripheralEvent.CentralUnsubscribed(centralId)) }
                }
            }
            if (responseNeeded) {
                try {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
                } catch (e: Throwable) {
                    Logger.warn(TAG, "sendResponse failed: ${e.message}")
                }
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (characteristic.uuid == rxCharUuid && value != null) {
                val centralId = device.address ?: return
                val payload = value.copyOf()
                scope.launch { _events.emit(BlePeripheralEvent.RxWriteReceived(centralId, payload)) }
            }
            if (responseNeeded) {
                try {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null)
                } catch (e: Throwable) {
                    Logger.warn(TAG, "sendResponse failed: ${e.message}")
                }
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            val id = device.address ?: return
            scope.launch { _events.emit(BlePeripheralEvent.MtuChanged(id, mtu)) }
        }
    }
}
