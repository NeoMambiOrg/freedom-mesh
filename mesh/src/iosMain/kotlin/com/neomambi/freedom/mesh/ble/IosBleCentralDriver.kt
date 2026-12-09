// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

@file:OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)

package com.neomambi.freedom.mesh.ble

import com.neomambi.freedom.mesh.platform.Logger
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.ObjCSignatureOverride
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import platform.Foundation.NSData
import platform.CoreBluetooth.CBCentralManager
import platform.CoreBluetooth.CBCentralManagerDelegateProtocol
import platform.CoreBluetooth.CBCentralManagerOptionRestoreIdentifierKey
import platform.CoreBluetooth.CBCentralManagerOptionShowPowerAlertKey
import platform.CoreBluetooth.CBCentralManagerScanOptionAllowDuplicatesKey
import platform.CoreBluetooth.CBCentralManagerRestoredStatePeripheralsKey
import platform.CoreBluetooth.CBCharacteristic
import platform.CoreBluetooth.CBCharacteristicWriteWithResponse
import platform.CoreBluetooth.CBCharacteristicWriteWithoutResponse
import platform.CoreBluetooth.CBManagerStatePoweredOn
import platform.CoreBluetooth.CBPeripheral
import platform.CoreBluetooth.CBPeripheralDelegateProtocol
import platform.CoreBluetooth.CBService
import platform.CoreBluetooth.CBUUID
import platform.Foundation.NSError
import platform.Foundation.NSNumber
import platform.darwin.NSObject

private const val TAG = "IosBleCentral"
/** How often the scan is restarted to refresh the CoreBluetooth cache. */
private const val SCAN_REFRESH_INTERVAL_MS = 3_000L
/** Pause between stopScan and the next startScan; iOS needs it to clear its state. */
private const val SCAN_REFRESH_GAP_MS = 150L

/**
 * [BleCentralDriver] implementation on top of `CBCentralManager` + `CBPeripheral`.
 *
 * Kotlin/Native cannot mix Kotlin and Obj-C supertypes, so it is split into:
 *  - `IosBleCentralDriver` — the public Kotlin interface.
 *  - An anonymous inner `NSObject` that implements the Obj-C protocols.
 *
 *  - Scans for both `SERVICE_UUID`s (modern Nordic + legacy iOS).
 *  - Every discovered `CBPeripheral` is tracked by its `NSUUID` UUIDString.
 *  - iOS MTU: read from `maximumWriteValueLengthForType` (there is no negotiation).
 */
class IosBleCentralDriver : BleCentralDriver {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    private val _events = MutableSharedFlow<BleCentralEvent>(extraBufferCapacity = 256)
    override val events: SharedFlow<BleCentralEvent> = _events.asSharedFlow()

    private val _connectedLinks = MutableStateFlow<Set<String>>(emptySet())
    val connectedLinksFlow: StateFlow<Set<String>> = _connectedLinks

    private val peripherals = mutableMapOf<String, PeripheralLink>()

    private val serviceUuid: CBUUID = cbUuidOf(BleConstants.SERVICE_UUID)
    private val txUuid: CBUUID = cbUuidOf(BleConstants.TX_CHARACTERISTIC)
    private val rxUuid: CBUUID = cbUuidOf(BleConstants.RX_CHARACTERISTIC)

    private var poweredOn: Boolean = false
    private var scanning: Boolean = false

    private val cbDelegate = CbCentralDelegate()
    private val peripheralDelegate = CbPeripheralDelegate()

    /**
     * `CBCentralManagerOptionRestoreIdentifierKey` lets iOS preserve the
     * CBCentralManager state if the system suspends or relaunches the app in
     * the background. When iOS brings it back, `willRestoreState:` is called
     * with the peripherals we were handling, and the driver rebuilds its map so
     * MeshService does not lose the links.
     */
    private val central: CBCentralManager = CBCentralManager(
        delegate = cbDelegate,
        queue = null,
        options = mapOf<Any?, Any?>(
            CBCentralManagerOptionShowPowerAlertKey to false,
            CBCentralManagerOptionRestoreIdentifierKey to "com.neomambi.freedom.mesh.central",
        ),
    )

    override fun isAvailable(): Boolean = central.state == CBManagerStatePoweredOn

    // ---------------- Public API (BleCentralDriver) ----------------

    private var scanRefreshJob: Job? = null

    override suspend fun startScan() {
        scanning = true
        if (!poweredOn) {
            Logger.warn(TAG, "startScan: not powered on yet — will start when ready")
            return
        }
        doStartScan()
        startScanRefreshLoop()
    }

    private fun doStartScan() {
        // Pass `null` as the services filter instead of `listOf(serviceUuid)`.
        // CoreBluetooth has a known cross-platform issue: filtering by service UUID
        // in `scanForPeripheralsWithServices` sometimes does *not* return
        // advertisements that do carry it (especially from Android peripherals when
        // there is other BLE activity on the same radio).
        // Scanning without a filter returns every advertisement; we filter by hand
        // with `advertisesOurService(advertisementData)` in `didDiscoverPeripheral`,
        // which is cheap. Apple allows this in the foreground and blocks it in the
        // background (where we would not get a continuous scan anyway).
        //
        // AllowDuplicates=true: in the foreground iOS re-emits didDiscoverPeripheral
        // every time it sees the advertisement. Without it, after a disconnect the
        // central never rediscovers the peer and automatic reconnection never starts.
        val options = mapOf<Any?, Any?>(CBCentralManagerScanOptionAllowDuplicatesKey to true)
        central.scanForPeripheralsWithServices(null, options)
        Logger.info(TAG, "BLE iOS scan started (allowDuplicates=true, unfiltered)")
    }

    /**
     * CoreBluetooth sometimes stops emitting `didDiscoverPeripheral` for known
     * peers even though they keep advertising (internal cache). Stopping and
     * restarting the scan every few seconds forces a fresh discovery. The ~150 ms
     * pause between `stopScan` and `doStartScan` gives the BLE stack time to
     * actually clear its state; without it stop+start can collapse into a no-op
     * on some iPhone models.
     */
    private fun startScanRefreshLoop() {
        scanRefreshJob?.cancel()
        scanRefreshJob = scope.launch {
            while (isActive && scanning) {
                kotlinx.coroutines.delay(SCAN_REFRESH_INTERVAL_MS)
                if (!scanning || !poweredOn) continue
                central.stopScan()
                kotlinx.coroutines.delay(SCAN_REFRESH_GAP_MS)
                if (!scanning || !poweredOn) continue
                doStartScan()
            }
        }
    }

    override suspend fun stopScan() {
        if (!scanning) return
        scanning = false
        scanRefreshJob?.cancel()
        scanRefreshJob = null
        central.stopScan()
    }

    override suspend fun connect(deviceId: String) {
        val link = peripherals[deviceId] ?: run {
            Logger.warn(TAG, "connect: unknown deviceId=$deviceId")
            return
        }
        // With AllowDuplicates=true, didDiscoverPeripheral fires continuously, so
        // autoConnectIfNeeded would call connect() over and over. Skip it if we are
        // already connected or connecting — iOS would accept it, but it is noise.
        val state = link.peripheral.state
        if (state == platform.CoreBluetooth.CBPeripheralStateConnected ||
            state == platform.CoreBluetooth.CBPeripheralStateConnecting) return
        central.connectPeripheral(link.peripheral, options = null)
    }

    override suspend fun disconnect(deviceId: String) {
        val link = peripherals[deviceId] ?: return
        central.cancelPeripheralConnection(link.peripheral)
        _connectedLinks.value = _connectedLinks.value - deviceId
    }

    override suspend fun requestMtu(deviceId: String, mtu: Int): Int {
        val link = peripherals[deviceId] ?: return mtu
        return link.peripheral.maximumWriteValueLengthForType(CBCharacteristicWriteWithoutResponse).toInt() + 3
    }

    override suspend fun subscribeTx(deviceId: String) {
        val link = peripherals[deviceId] ?: return
        val tx = link.txCharacteristic ?: return
        link.peripheral.setNotifyValue(true, tx)
    }

    override suspend fun writeRx(deviceId: String, payload: ByteArray, withResponse: Boolean) {
        val link = peripherals[deviceId] ?: return
        val rx = link.rxCharacteristic ?: return
        if (withResponse) {
            // With-response: CoreBluetooth queues these correctly and reports back via
            // `didWriteValueForCharacteristic`. No risk of silent drops here.
            link.peripheral.writeValue(payload.toNSData(), rx, CBCharacteristicWriteWithResponse)
            return
        }
        // Without-response: `canSendWriteWithoutResponse` must be checked before
        // every write. If it is false, queue the write and wait for the
        // `peripheralIsReadyToSendWriteWithoutResponse:` callback to drain it.
        val done = CompletableDeferred<Unit>()
        withContext(Dispatchers.Main) {
            link.pendingWrites.addLast(PendingWrite(payload.toNSData(), rx, done))
            drainPendingWrites(link)
        }
        done.await()
    }

    /**
     * Drains writes-without-response while CoreBluetooth accepts them.
     * MUST run on Main — the thread where the CBPeripheral processes its
     * callbacks and where `canSendWriteWithoutResponse` is consistent.
     */
    private fun drainPendingWrites(link: PeripheralLink) {
        while (link.pendingWrites.isNotEmpty()) {
            if (!link.peripheral.canSendWriteWithoutResponse) return
            val head = link.pendingWrites.removeFirst()
            link.peripheral.writeValue(head.data, head.char, CBCharacteristicWriteWithoutResponse)
            head.done.complete(Unit)
        }
    }

    // ---------------- Delegate: CBCentralManager ----------------

    private inner class CbCentralDelegate : NSObject(), CBCentralManagerDelegateProtocol {

        override fun centralManagerDidUpdateState(central: CBCentralManager) {
            val wasPoweredOn = poweredOn
            poweredOn = central.state == CBManagerStatePoweredOn
            Logger.info(TAG, "centralManagerDidUpdateState: poweredOn=$poweredOn")
            if (poweredOn && scanning) doStartScan()
            // BT off / resetting / unauthorized → emit Disconnected for EVERY active
            // peripheral, so CompositeBleTransport clears `_connectedLinks` and the
            // sweep flusher does not try to send to a ghost link. Without this,
            // messages stay QUEUED forever because hasAnyMesh keeps reporting true.
            if (wasPoweredOn && !poweredOn) {
                val snapshot = peripherals.keys.toList()
                Logger.info(TAG, "BLE off — emitting Disconnected for ${snapshot.size} peripheral(s)")
                for (deviceId in snapshot) {
                    peripherals.remove(deviceId)
                    _connectedLinks.value = _connectedLinks.value - deviceId
                    scope.launch { _events.emit(BleCentralEvent.Disconnected(deviceId, 0)) }
                }
            }
        }

        @ObjCSignatureOverride
        override fun centralManager(central: CBCentralManager, willRestoreState: Map<Any?, *>) {
            // iOS relaunched the app: rebuild the peripheral map from
            // CBCentralManagerRestoredStatePeripheralsKey. Any connection that was
            // active before the suspension is still alive.
            val restored = (willRestoreState[CBCentralManagerRestoredStatePeripheralsKey] as? List<*>)
                ?.filterIsInstance<CBPeripheral>() ?: emptyList()
            Logger.info(TAG, "willRestoreState: restored ${restored.size} peripherals")
            for (p in restored) {
                val deviceId = p.identifier.UUIDString ?: continue
                p.delegate = peripheralDelegate
                peripherals[deviceId] = PeripheralLink(p)
                // If the connection is still alive, emit Connected; otherwise let the
                // scan / autoConnect rediscover it normally.
                if (p.state == platform.CoreBluetooth.CBPeripheralStateConnected) {
                    scope.launch {
                        _events.emit(BleCentralEvent.Connected(deviceId))
                        _connectedLinks.value = _connectedLinks.value + deviceId
                    }
                    p.discoverServices(listOf(serviceUuid))
                }
            }
        }

        @ObjCSignatureOverride
        override fun centralManager(
            central: CBCentralManager,
            didDiscoverPeripheral: CBPeripheral,
            advertisementData: Map<Any?, *>,
            RSSI: NSNumber,
        ) {
            val deviceId = didDiscoverPeripheral.identifier.UUIDString ?: return
            // Fine-grained filter: the CoreBluetooth scan filter sometimes hands us
            // peers that advertised our UUID the last time iOS saw them but no longer
            // do — they stay cached and, if we try to connect, we waste one of the
            // 5–10 available BLE slots. Check the current advertisement.
            if (!advertisesOurService(advertisementData)) return
            if (deviceId !in peripherals) {
                didDiscoverPeripheral.delegate = peripheralDelegate
                peripherals[deviceId] = PeripheralLink(didDiscoverPeripheral)
            }
            scope.launch {
                _events.emit(BleCentralEvent.DeviceDiscovered(deviceId, RSSI.intValue, ByteArray(0)))
            }
        }

        private fun advertisesOurService(advertisementData: Map<Any?, *>): Boolean {
            val list = advertisementData[platform.CoreBluetooth.CBAdvertisementDataServiceUUIDsKey]
                as? List<*> ?: return false
            for (item in list) {
                val uuid = item as? CBUUID ?: continue
                if (uuid.equalsString(BleConstants.SERVICE_UUID)) return true
            }
            return false
        }

        @ObjCSignatureOverride
        override fun centralManager(central: CBCentralManager, didConnectPeripheral: CBPeripheral) {
            val deviceId = didConnectPeripheral.identifier.UUIDString ?: return
            scope.launch {
                _events.emit(BleCentralEvent.Connected(deviceId))
                _connectedLinks.value = _connectedLinks.value + deviceId
            }
            didConnectPeripheral.discoverServices(listOf(serviceUuid))
        }

        @ObjCSignatureOverride
        override fun centralManager(
            central: CBCentralManager,
            didDisconnectPeripheral: CBPeripheral,
            error: NSError?,
        ) {
            val deviceId = didDisconnectPeripheral.identifier.UUIDString ?: return
            peripherals.remove(deviceId)
            scope.launch {
                _events.emit(BleCentralEvent.Disconnected(deviceId, error?.code?.toInt() ?: 0))
                _connectedLinks.value = _connectedLinks.value - deviceId
            }
        }

        @ObjCSignatureOverride
        override fun centralManager(
            central: CBCentralManager,
            didFailToConnectPeripheral: CBPeripheral,
            error: NSError?,
        ) {
            val deviceId = didFailToConnectPeripheral.identifier.UUIDString
            scope.launch {
                _events.emit(BleCentralEvent.Error(deviceId, RuntimeException("connect failed: ${error?.localizedDescription}")))
            }
        }
    }

    // ---------------- Delegate: CBPeripheral ----------------

    private inner class CbPeripheralDelegate : NSObject(), CBPeripheralDelegateProtocol {

        @ObjCSignatureOverride
        override fun peripheral(peripheral: CBPeripheral, didDiscoverServices: NSError?) {
            val deviceId = peripheral.identifier.UUIDString ?: return
            if (didDiscoverServices != null) {
                Logger.warn(TAG, "discoverServices error: ${didDiscoverServices.localizedDescription}")
                return
            }
            val services = peripheral.services?.filterIsInstance<CBService>() ?: emptyList()
            val target = services.firstOrNull { svc ->
                svc.UUID.equalsString(BleConstants.SERVICE_UUID)
            } ?: run {
                // The peer was discovered and connected but its GATT does not expose our
                // service UUID. This happens with unrelated peripherals that advertise a
                // similar service UUID, or with Android peripherals whose `addService` had
                // not finished when iOS read the list. iOS caps simultaneous BLE
                // connections at ~5–10; leaving this link open would exhaust the slots and
                // leave no room for real peers. Disconnect and clear the tracking so the
                // next discovery (with `allowDuplicates=true`) can retry cleanly.
                Logger.warn(TAG, "Service UUID not found on $deviceId; disconnecting")
                central.cancelPeripheralConnection(peripheral)
                peripherals.remove(deviceId)
                return
            }
            peripheral.discoverCharacteristics(listOf(txUuid, rxUuid), target)
        }

        @ObjCSignatureOverride
        override fun peripheral(
            peripheral: CBPeripheral,
            didDiscoverCharacteristicsForService: CBService,
            error: NSError?,
        ) {
            val deviceId = peripheral.identifier.UUIDString ?: return
            val link = peripherals[deviceId] ?: return
            if (error != null) {
                Logger.warn(TAG, "discoverChars error: ${error.localizedDescription}")
                return
            }
            val chars = didDiscoverCharacteristicsForService.characteristics
                ?.filterIsInstance<CBCharacteristic>() ?: emptyList()
            link.txCharacteristic = chars.firstOrNull { it.UUID.equalsString(BleConstants.TX_CHARACTERISTIC) }
            link.rxCharacteristic = chars.firstOrNull { it.UUID.equalsString(BleConstants.RX_CHARACTERISTIC) }
            link.txCharacteristic?.let { peripheral.setNotifyValue(true, it) }
            val mtu = peripheral.maximumWriteValueLengthForType(CBCharacteristicWriteWithoutResponse).toInt() + 3
            scope.launch { _events.emit(BleCentralEvent.MtuChanged(deviceId, mtu)) }
        }

        @ObjCSignatureOverride
        override fun peripheral(
            peripheral: CBPeripheral,
            didUpdateValueForCharacteristic: CBCharacteristic,
            error: NSError?,
        ) {
            if (error != null) {
                Logger.warn(TAG, "didUpdateValue error: ${error.localizedDescription}")
                return
            }
            if (!didUpdateValueForCharacteristic.UUID.equalsString(BleConstants.TX_CHARACTERISTIC)) return
            val deviceId = peripheral.identifier.UUIDString ?: return
            val payload = didUpdateValueForCharacteristic.value?.toByteArray() ?: return
            scope.launch { _events.emit(BleCentralEvent.TxNotification(deviceId, payload)) }
        }

        @ObjCSignatureOverride
        override fun peripheral(
            peripheral: CBPeripheral,
            didWriteValueForCharacteristic: CBCharacteristic,
            error: NSError?,
        ) {
            if (error != null) {
                Logger.warn(TAG, "writeValue error: ${error.localizedDescription}")
            }
        }

        /**
         * iOS calls this when the writes-without-response queue has room again. We
         * drain the pending writes; without this callback any write attempted while
         * the queue was full was lost.
         */
        override fun peripheralIsReadyToSendWriteWithoutResponse(peripheral: CBPeripheral) {
            val deviceId = peripheral.identifier.UUIDString ?: return
            val link = peripherals[deviceId] ?: return
            drainPendingWrites(link)
        }

        /**
         * iOS reports here whether the TX subscription (setNotifyValue) succeeded.
         * Without this signal there was no way to know whether Android had received
         * our CCCD write, which made silent discovery failures impossible to debug.
         */
        @ObjCSignatureOverride
        override fun peripheral(
            peripheral: CBPeripheral,
            didUpdateNotificationStateForCharacteristic: CBCharacteristic,
            error: NSError?,
        ) {
            val deviceId = peripheral.identifier.UUIDString ?: "?"
            val isNotifying = didUpdateNotificationStateForCharacteristic.isNotifying
            if (error != null) {
                Logger.warn(TAG, "subscribe TX state error on $deviceId: ${error.localizedDescription}")
            } else {
                Logger.info(TAG, "subscribe TX state on $deviceId notifying=$isNotifying")
            }
        }
    }

    private class PeripheralLink(val peripheral: CBPeripheral) {
        var txCharacteristic: CBCharacteristic? = null
        var rxCharacteristic: CBCharacteristic? = null

        /**
         * FIFO of pending writes-without-response on this link. If
         * `peripheral.canSendWriteWithoutResponse` is false the write is queued and
         * drained from `peripheralIsReadyToSendWriteWithoutResponse:`. Writes used to
         * be sent blindly and CoreBluetooth silently dropped them when its internal
         * queue was full. Always accessed from Main → no Mutex needed.
         */
        val pendingWrites: ArrayDeque<PendingWrite> = ArrayDeque()
    }

    private data class PendingWrite(
        val data: NSData,
        val char: CBCharacteristic,
        val done: CompletableDeferred<Unit>,
    )
}
