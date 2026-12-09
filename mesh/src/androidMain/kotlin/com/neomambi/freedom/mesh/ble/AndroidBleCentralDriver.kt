// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.ParcelUuid
import com.neomambi.freedom.mesh.platform.Logger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

private const val TAG = "AndroidBleCentral"
/** Maximum time we wait for `onCharacteristicWrite` before moving on to the next write. */
private const val WRITE_ACK_TIMEOUT_MS = 3_000L

/**
 * Android implementation of `BleCentralDriver`.
 *
 *  - Uses `BluetoothLeScanner` to discover peers advertising [BleConstants.SERVICE_UUID].
 *  - Keeps a `BluetoothGatt` per discovered device once `connect()` asks for it.
 *  - Negotiates MTU 512, discovers services, subscribes to TX (notify) and writes RX.
 *  - Serialises GATT operations per device with a `Mutex` to avoid the
 *    infamous "GATT 133 / failed to register".
 *
 * Limitations:
 *  - No automatic reconnection after `Disconnected` — `CompositeBleTransport` handles it.
 *  - RSSI is not tracked after the first scan reading.
 *  - Error 133 is reported as is.
 */
class AndroidBleCentralDriver(private val context: Context) : BleCentralDriver {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _events = MutableSharedFlow<BleCentralEvent>(extraBufferCapacity = 256)
    override val events: SharedFlow<BleCentralEvent> = _events.asSharedFlow()

    private val _connectedLinks = MutableStateFlow<Set<String>>(emptySet())
    val connectedLinksFlow: StateFlow<Set<String>> = _connectedLinks.asStateFlow()

    private val btManager: BluetoothManager? =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? get() = btManager?.adapter
    private val scanner get() = adapter?.bluetoothLeScanner

    private val connections = ConcurrentHashMap<String, GattLink>()
    private var scanning = false

    private val serviceUuid: UUID = UUID.fromString(BleConstants.SERVICE_UUID)
    private val txCharUuid: UUID = UUID.fromString(BleConstants.TX_CHARACTERISTIC)
    private val rxCharUuid: UUID = UUID.fromString(BleConstants.RX_CHARACTERISTIC)
    private val cccdUuid: UUID = UUID.fromString(BleConstants.CCCD_DESCRIPTOR)

    override fun isAvailable(): Boolean = adapter?.isEnabled == true && scanner != null

    /**
     * Receiver that detects Bluetooth ON/OFF at system level. When the user turns
     * Bluetooth off from Quick Settings we do NOT get
     * `onConnectionStateChange(STATE_DISCONNECTED)` for each active GATT — the
     * stack goes down without notice and our internal state stays "connected in
     * limbo" until the watchdog notices. Here we clean up as soon as the system
     * broadcast arrives.
     */
    private val adapterStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
            if (state == BluetoothAdapter.STATE_TURNING_OFF || state == BluetoothAdapter.STATE_OFF) {
                Logger.info(TAG, "adapter going OFF — clearing all GATT links")
                clearAllConnections()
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
    private fun clearAllConnections() {
        val devices = connections.keys.toList()
        for (devId in devices) {
            val link = connections.remove(devId) ?: continue
            runCatching { link.gatt?.disconnect() }
            runCatching { link.gatt?.close() }
            scope.launch {
                _events.emit(BleCentralEvent.Disconnected(devId, reason = -100 /* ADAPTER_OFF */))
                _connectedLinks.value = _connectedLinks.value - devId
            }
        }
    }

    // -------------------- Scan --------------------

    @SuppressLint("MissingPermission")
    override suspend fun startScan() = withContext(Dispatchers.IO) {
        val s = scanner ?: run {
            Logger.warn(TAG, "BluetoothLeScanner unavailable; ignore startScan()")
            return@withContext
        }
        if (scanning) return@withContext
        // Scan WITHOUT a service UUID filter. We filter in `onScanResult` by checking
        // `scanRecord.serviceUuids` by hand. Reason: iOS puts 128-bit service UUIDs
        // in the scan response (or in the overflow area when it is in the
        // background), and `ScanFilter.setServiceUuid()` only checks the primary
        // advertising data → it drops iOS advertisements that do not fit in 31
        // bytes. Scanning everything costs little while a foreground service runs,
        // and the callback match discards the rest.
        val filters = emptyList<ScanFilter>()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
            .build()
        try {
            loggedUnmatched.clear()
            s.startScan(filters, settings, scanCallback)
            scanning = true
            Logger.info(TAG, "BLE scan started (unfiltered, app-layer match) — looking for service ${serviceUuid}")
        } catch (e: SecurityException) {
            Logger.error(TAG, "Missing BLUETOOTH_SCAN permission", e)
        } catch (e: Throwable) {
            Logger.error(TAG, "startScan failed", e)
        }
    }

    @SuppressLint("MissingPermission")
    override suspend fun stopScan() = withContext(Dispatchers.IO) {
        if (!scanning) return@withContext
        try {
            scanner?.stopScan(scanCallback)
        } catch (e: Throwable) {
            Logger.warn(TAG, "stopScan threw ${e.message}")
        } finally {
            scanning = false
        }
    }

    private val ourParcelUuid = ParcelUuid(serviceUuid)
    // De-duplicate so logcat is not flooded: each device is logged once per session.
    private val loggedUnmatched = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val device = result.device ?: return
            val deviceId = device.address ?: return
            val record = result.scanRecord ?: return
            val matches = record.serviceUuids?.contains(ourParcelUuid) == true
            if (!matches) {
                // Diagnostics (once per device per scan session) — useful to see whether iOS
                // is advertising the UUID in the overflow area, in manufacturerData, or not
                // at all. Look for it with:
                // `adb logcat | grep -E "AndroidBleCentralDriver"`
                if (loggedUnmatched.add(deviceId)) {
                    val name = record.deviceName ?: "(no name)"
                    val uuids = record.serviceUuids?.joinToString(",") { it.toString().take(8) } ?: "none"
                    val mfgKeys = record.manufacturerSpecificData?.let { sa ->
                        (0 until sa.size()).joinToString(",") { i -> sa.keyAt(i).toString(16) }
                    } ?: "none"
                    val rawHex = record.bytes
                        ?.take(48)
                        ?.joinToString("") { "%02x".format(it.toInt() and 0xff) }
                        ?: ""
                    Logger.info(
                        TAG,
                        "scan: unmatched device=$deviceId rssi=${result.rssi} name='$name' " +
                            "serviceUuids=[$uuids] mfgKeys=[$mfgKeys] raw=${rawHex}…",
                    )
                }
                return
            }
            val bytes = record.bytes ?: ByteArray(0)
            // Log the first matching discovery to confirm visibility.
            if (loggedUnmatched.add("MATCH:$deviceId")) {
                val name = record.deviceName ?: "(no name)"
                Logger.info(TAG, "scan: MATCH device=$deviceId rssi=${result.rssi} name='$name' — will autoConnect")
            }
            scope.launch {
                _events.emit(BleCentralEvent.DeviceDiscovered(deviceId, result.rssi, bytes))
            }
        }

        override fun onScanFailed(errorCode: Int) {
            scope.launch {
                _events.emit(BleCentralEvent.Error(null, RuntimeException("scan failed code=$errorCode")))
            }
        }
    }

    // -------------------- Connect / GATT --------------------

    @SuppressLint("MissingPermission")
    override suspend fun connect(deviceId: String) {
        if (connections.containsKey(deviceId)) {
            Logger.info(TAG, "connect: $deviceId already in connections map — skipping")
            return
        }
        val adapter = adapter ?: run {
            Logger.warn(TAG, "connect: adapter null — skip $deviceId")
            return
        }
        val device = runCatching { adapter.getRemoteDevice(deviceId) }.getOrNull() ?: run {
            Logger.warn(TAG, "connect: invalid BLE address $deviceId — skip")
            return
        }
        val link = GattLink(deviceId)
        connections[deviceId] = link
        Logger.info(TAG, "connect: STARTING outgoing GATT to $deviceId (bondState=${device.bondState}, type=${device.type})")
        try {
            val transport = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                BluetoothDevice.TRANSPORT_LE else 0
            val gatt = device.connectGatt(context, /* autoConnect = */ false, link.callback, transport)
            link.gatt = gatt
            Logger.info(TAG, "connect: connectGatt issued for $deviceId (transport=LE, autoConnect=false)")
            // Connect timeout: if Android does not report `STATE_CONNECTED` within
            // CONNECT_TIMEOUT_MS, the stack is attempting a connection that will
            // probably fail with status=147 (LMP timeout, ~30 s) or hang forever. Close
            // it earlier so the composite transport's reconnect cycle speeds up.
            scope.launch {
                kotlinx.coroutines.delay(CONNECT_TIMEOUT_MS)
                val current = connections[deviceId]
                if (current === link && !link.emittedConnected) {
                    Logger.warn(TAG, "connect timeout for $deviceId after ${CONNECT_TIMEOUT_MS}ms — aborting")
                    runCatching { link.gatt?.disconnect() }
                    runCatching { link.gatt?.close() }
                    connections.remove(deviceId)
                    _events.emit(BleCentralEvent.Disconnected(deviceId, reason = -200 /* CONNECT_TIMEOUT */))
                    _connectedLinks.value = _connectedLinks.value - deviceId
                }
            }
        } catch (e: SecurityException) {
            Logger.error(TAG, "connect: missing BLUETOOTH_CONNECT", e)
            connections.remove(deviceId)
        } catch (e: Throwable) {
            Logger.error(TAG, "connect failed", e)
            connections.remove(deviceId)
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 8_000L
    }

    @SuppressLint("MissingPermission")
    override suspend fun disconnect(deviceId: String) {
        val link = connections.remove(deviceId) ?: return
        runCatching { link.gatt?.disconnect() }
        runCatching { link.gatt?.close() }
        _connectedLinks.value = _connectedLinks.value - deviceId
    }

    @SuppressLint("MissingPermission")
    override suspend fun requestMtu(deviceId: String, mtu: Int): Int {
        val link = connections[deviceId] ?: return mtu
        return link.mutex.withLock {
            link.gatt?.requestMtu(mtu)
            link.lastMtu
        }
    }

    @SuppressLint("MissingPermission")
    override suspend fun subscribeTx(deviceId: String) {
        val link = connections[deviceId] ?: return
        link.mutex.withLock {
            val gatt = link.gatt ?: return
            val tx = link.txCharacteristic ?: return
            gatt.setCharacteristicNotification(tx, true)
            val cccd = tx.getDescriptor(cccdUuid) ?: run {
                Logger.warn(TAG, "subscribeTx: CCCD not found on TX char for $deviceId")
                return
            }
            val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val status = gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                status == BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                @Suppress("DEPRECATION")
                gatt.writeDescriptor(cccd)
            }
            Logger.info(TAG, "subscribeTx for $deviceId enqueued=$ok")
        }
    }

    @SuppressLint("MissingPermission")
    override suspend fun writeRx(deviceId: String, payload: ByteArray, withResponse: Boolean) {
        val link = connections[deviceId] ?: run {
            Logger.warn(TAG, "writeRx: no GATT link for $deviceId (size=${payload.size})")
            return
        }
        link.mutex.withLock {
            val gatt = link.gatt ?: run {
                Logger.warn(TAG, "writeRx: gatt null for $deviceId")
                return
            }
            val rx = link.rxCharacteristic ?: run {
                Logger.warn(TAG, "writeRx: rx char not discovered yet for $deviceId")
                return
            }
            // Force WRITE_TYPE_DEFAULT (with response) regardless of `withResponse`.
            // Against iOS, WRITE_TYPE_NO_RESPONSE returns ERROR_GATT_WRITE_NOT_ALLOWED
            // (200) in some cases because iOS does not always publish
            // `CBCharacteristicPropertyWriteWithoutResponse` in a way Android discovery
            // recognises. WITH_RESPONSE works in both directions at the cost of about
            // one round trip per write.
            val writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            // Drain any pending ACK from earlier writes before starting — avoids "BUSY"
            // when two broadcasts arrive back to back.
            while (link.pendingCharacteristicWrites.tryReceive().isSuccess) { /* drain */ }

            val initStatus: Int = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                gatt.writeCharacteristic(rx, payload, writeType)
            } else {
                @Suppress("DEPRECATION")
                rx.writeType = writeType
                @Suppress("DEPRECATION")
                rx.value = payload
                @Suppress("DEPRECATION")
                if (gatt.writeCharacteristic(rx)) 0 else 1
            }
            if (initStatus != BluetoothStatusCodes.SUCCESS && initStatus != 0) {
                Logger.warn(
                    TAG,
                    "writeRx enqueue failed for $deviceId size=${payload.size} status=$initStatus",
                )
                return
            }
            // Wait for `onCharacteristicWrite` to serialise the next write — without it,
            // back-to-back broadcasts return ERROR_GATT_WRITE_REQUEST_BUSY (201) and
            // bytes are lost.
            val completionStatus = withTimeoutOrNull(WRITE_ACK_TIMEOUT_MS) {
                link.pendingCharacteristicWrites.receive()
            }
            if (completionStatus == null) {
                Logger.warn(TAG, "writeRx ACK timeout for $deviceId size=${payload.size}")
            } else if (completionStatus != BluetoothGatt.GATT_SUCCESS) {
                Logger.warn(
                    TAG,
                    "writeRx remote status=$completionStatus for $deviceId size=${payload.size}",
                )
            }
        }
    }

    // -------------------- Internal state --------------------

    private inner class GattLink(val deviceId: String) {
        var gatt: BluetoothGatt? = null
        var txCharacteristic: BluetoothGattCharacteristic? = null
        var rxCharacteristic: BluetoothGattCharacteristic? = null
        var lastMtu: Int = 23 // default ATT MTU
        /** Flag that emits `Connected` exactly ONCE, after the CCCD ACK. */
        var emittedConnected: Boolean = false
        val mutex = Mutex()
        val pendingDescriptorWrites: Channel<Unit> = Channel(Channel.UNLIMITED)
        /** Signals completed writes so back-to-back writes from MeshService are serialised. */
        val pendingCharacteristicWrites: Channel<Int> = Channel(Channel.UNLIMITED)

        @SuppressLint("MissingPermission")
        val callback = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                Logger.info(TAG, "onConnectionStateChange $deviceId status=$status newState=$newState")
                when (newState) {
                    BluetoothProfile.STATE_CONNECTED -> {
                        // ⚠ Do NOT emit `Connected` here. The GATT is connected but the link is not
                        // usable yet: the rx characteristic does not exist yet (about 3 s remain:
                        // discoverServices → requestMtu → setCharacteristicNotification → CCCD
                        // write). Emitting now made the outbox flusher send the Noise handshake to a
                        // null rx characteristic → `writeRx: rx char not discovered yet`, msg1 was
                        // lost and the Noise session hung until the next mesh toggle. `Connected`
                        // is emitted from `onDescriptorWrite` for the CCCD, when the read+write
                        // pipeline is really ready.
                        Logger.info(TAG, "STATE_CONNECTED $deviceId — issuing discoverServices()")
                        scope.launch { g.discoverServices() }
                    }
                    BluetoothProfile.STATE_DISCONNECTED -> {
                        Logger.warn(TAG, "STATE_DISCONNECTED $deviceId (status=$status, was emittedConnected=$emittedConnected)")
                        scope.launch {
                            _events.emit(BleCentralEvent.Disconnected(deviceId, status))
                            _connectedLinks.value = _connectedLinks.value - deviceId
                        }
                        connections.remove(deviceId)
                        runCatching { g.close() }
                    }
                }
            }

            override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    Logger.warn(TAG, "onServicesDiscovered FAILED $deviceId status=$status")
                    return
                }
                val allServices = g.services.joinToString(",") { it.uuid.toString().take(8) }
                Logger.info(TAG, "onServicesDiscovered $deviceId services=[$allServices]")
                val svc: BluetoothGattService? = g.getService(serviceUuid)
                if (svc == null) {
                    Logger.warn(TAG, "service UUID $serviceUuid NOT FOUND on $deviceId — disconnecting")
                    runCatching { g.disconnect() }
                    return
                }
                txCharacteristic = svc.getCharacteristic(txCharUuid)
                rxCharacteristic = svc.getCharacteristic(rxCharUuid)
                if (txCharacteristic == null || rxCharacteristic == null) {
                    Logger.warn(TAG, "TX($txCharUuid) or RX($rxCharUuid) char missing on $deviceId — tx=${txCharacteristic != null} rx=${rxCharacteristic != null}")
                    return
                }
                Logger.info(TAG, "service+chars found on $deviceId — requesting MTU=${BleConstants.DEFAULT_MTU}")
                g.requestMtu(BleConstants.DEFAULT_MTU)
            }

            override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
                lastMtu = mtu
                scope.launch { _events.emit(BleCentralEvent.MtuChanged(deviceId, mtu)) }
                // Subscribe to TX once the MTU is negotiated.
                scope.launch { subscribeTx(deviceId) }
            }

            override fun onCharacteristicChanged(g: BluetoothGatt, ch: BluetoothGattCharacteristic) {
                if (ch.uuid != txCharUuid) return
                val payload = ch.value?.copyOf() ?: return
                scope.launch { _events.emit(BleCentralEvent.TxNotification(deviceId, payload)) }
            }

            override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, status: Int) {
                pendingDescriptorWrites.trySend(Unit)
                // The first successful CCCD write means the pipeline (services + MTU +
                // notify) is ready. Only now do we emit `Connected` upstream so
                // MeshService and the outbox flusher can write without losing bytes.
                if (d.uuid == cccdUuid && status == BluetoothGatt.GATT_SUCCESS && !emittedConnected) {
                    emittedConnected = true
                    scope.launch {
                        _connectedLinks.value = _connectedLinks.value + deviceId
                        _events.emit(BleCentralEvent.Connected(deviceId))
                        Logger.info(TAG, "link ready for $deviceId (CCCD ACK)")
                    }
                }
            }

            override fun onCharacteristicWrite(
                g: BluetoothGatt,
                ch: BluetoothGattCharacteristic,
                status: Int,
            ) {
                pendingCharacteristicWrites.trySend(status)
            }
        }
    }
}
