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
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import platform.Foundation.NSData
import platform.CoreBluetooth.CBATTErrorSuccess
import platform.CoreBluetooth.CBATTRequest
import platform.CoreBluetooth.CBAdvertisementDataServiceUUIDsKey
import platform.CoreBluetooth.CBAttributePermissionsReadable
import platform.CoreBluetooth.CBAttributePermissionsWriteable
import platform.CoreBluetooth.CBCentral
import platform.CoreBluetooth.CBCharacteristic
import platform.CoreBluetooth.CBCharacteristicPropertyNotify
import platform.CoreBluetooth.CBCharacteristicPropertyRead
import platform.CoreBluetooth.CBCharacteristicPropertyWrite
import platform.CoreBluetooth.CBCharacteristicPropertyWriteWithoutResponse
import platform.CoreBluetooth.CBManagerStatePoweredOn
import platform.CoreBluetooth.CBMutableCharacteristic
import platform.CoreBluetooth.CBMutableService
import platform.CoreBluetooth.CBPeripheralManager
import platform.CoreBluetooth.CBPeripheralManagerDelegateProtocol
import platform.CoreBluetooth.CBPeripheralManagerOptionRestoreIdentifierKey
import platform.CoreBluetooth.CBService
import platform.CoreBluetooth.CBUUID
import platform.Foundation.NSError
import platform.darwin.NSObject

private const val TAG = "IosBlePeripheral"

/**
 * [BlePeripheralDriver] implementation on top of `CBPeripheralManager`.
 *
 *  - Exposes TX (read + notify) and RX (write + write-without-response).
 *  - Tracks centrals subscribed to TX through `didSubscribeToCharacteristic`.
 *  - Receives RX writes through `didReceiveWriteRequests` (a list of [CBATTRequest]).
 *  - Sends updates to subscribed centrals with `updateValue`.
 *
 *  - `central.identifier.UUIDString` is the [linkId] seen by the mesh —
 *    consistent with `IosBleCentralDriver`.
 */
class IosBlePeripheralDriver : BlePeripheralDriver {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    private val _events = MutableSharedFlow<BlePeripheralEvent>(extraBufferCapacity = 256)
    override val events: SharedFlow<BlePeripheralEvent> = _events.asSharedFlow()

    private val _connectedLinks = MutableStateFlow<Set<String>>(emptySet())
    val connectedLinksFlow: StateFlow<Set<String>> = _connectedLinks

    private val serviceUuid: CBUUID = cbUuidOf(BleConstants.SERVICE_UUID)
    private val txUuid: CBUUID = cbUuidOf(BleConstants.TX_CHARACTERISTIC)
    private val rxUuid: CBUUID = cbUuidOf(BleConstants.RX_CHARACTERISTIC)

    private var poweredOn: Boolean = false
    private var advertising: Boolean = false
    private var serviceAdded: Boolean = false

    private val txCharacteristic = CBMutableCharacteristic(
        type = txUuid,
        properties = CBCharacteristicPropertyRead or CBCharacteristicPropertyNotify,
        value = null,
        permissions = CBAttributePermissionsReadable,
    )

    private val rxCharacteristic = CBMutableCharacteristic(
        type = rxUuid,
        properties = CBCharacteristicPropertyWrite or CBCharacteristicPropertyWriteWithoutResponse,
        value = null,
        permissions = CBAttributePermissionsWriteable,
    )

    /** Centrals that wrote ENABLE_NOTIFICATION to the TX CCCD. */
    private val subscribedCentrals = mutableMapOf<String, CBCentral>()

    /**
     * FIFO of pending notifications. `peripheral.updateValue` can return `false`
     * when CoreBluetooth's internal queue is full — the packet is then NOT sent
     * and we must wait for iOS to call `peripheralManagerIsReadyToUpdateSubscribers:`
     * before retrying. Without this queue packets were dropped silently, the root
     * cause of "messages sometimes arrive, sometimes not" from iOS to Android.
     * Only accessed from Main (queue=null when the CBPeripheralManager is
     * created), so no Mutex is needed.
     */
    private val pendingNotifies = ArrayDeque<PendingNotify>()

    private data class PendingNotify(
        val data: NSData,
        val targets: List<CBCentral>,
        val done: CompletableDeferred<Unit>,
    )

    private val pmDelegate = PmDelegate()
    // RestoreIdentifierKey lets iOS keep the CBPeripheralManager state across
    // background suspensions; see IosBleCentralDriver.central for details.
    private val peripheral: CBPeripheralManager = CBPeripheralManager(
        delegate = pmDelegate,
        queue = null,
        options = mapOf<Any?, Any?>(
            CBPeripheralManagerOptionRestoreIdentifierKey to "com.neomambi.freedom.mesh.peripheral",
        ),
    )

    override fun isAvailable(): Boolean = peripheral.state == CBManagerStatePoweredOn

    // ---------------- API ----------------

    override suspend fun startAdvertising() {
        advertising = true
        if (!poweredOn) {
            Logger.warn(TAG, "startAdvertising: not powered on yet — will start when ready")
            return
        }
        ensureServiceAdded()
        startAdvertisingInternal()
    }

    private fun ensureServiceAdded() {
        if (serviceAdded) return
        val service = CBMutableService(type = serviceUuid, primary = true)
        service.setCharacteristics(listOf(txCharacteristic, rxCharacteristic))
        peripheral.addService(service)
        serviceAdded = true
    }

    private fun startAdvertisingInternal() {
        val advData = mapOf<Any?, Any?>(
            CBAdvertisementDataServiceUUIDsKey to listOf(serviceUuid),
        )
        peripheral.startAdvertising(advData)
        Logger.info(TAG, "BLE iOS advertising started")
    }

    override suspend fun stopAdvertising() {
        if (!advertising) return
        peripheral.stopAdvertising()
        advertising = false
    }

    override suspend fun notifyTx(centralId: String?, payload: ByteArray) {
        val data = payload.toNSData()
        val targets: List<CBCentral> = if (centralId == null) {
            subscribedCentrals.values.toList()
        } else {
            listOfNotNull(subscribedCentrals[centralId])
        }
        if (targets.isEmpty()) return
        val done = CompletableDeferred<Unit>()
        // Enqueue + drain on Main. If CoreBluetooth accepts the packet
        // (updateValue=true) `done` completes immediately; if its internal queue is
        // full the packet stays in `pendingNotifies` until iOS calls
        // `peripheralManagerIsReadyToUpdateSubscribers:`.
        withContext(Dispatchers.Main) {
            pendingNotifies.addLast(PendingNotify(data, targets, done))
            drainPendingNotifies()
        }
        // Hard 5 s timeout: if CoreBluetooth never fires the "ready" callback
        // (subscriber stuck, permanently congested queue, etc.) we used to block
        // forever — which explained the ~20 s delays reported from iOS to Android.
        // After the timeout we carry on best-effort; the watchdog will detect the
        // dead link and close it, which triggers a reconnect.
        val ok = withTimeoutOrNull(NOTIFY_TIMEOUT_MS) { done.await() }
        if (ok == null) {
            Logger.warn(TAG, "notifyTx timeout after ${NOTIFY_TIMEOUT_MS}ms — best-effort drop")
            // Remove the entry from the pending queue if it is still there, so it does
            // not linger as a zombie holding memory.
            withContext(Dispatchers.Main) {
                val it = pendingNotifies.iterator()
                while (it.hasNext()) {
                    if (it.next().done === done) {
                        it.remove()
                        break
                    }
                }
            }
        }
    }

    private companion object {
        const val NOTIFY_TIMEOUT_MS = 5_000L
    }

    /**
     * Drains the queue until CoreBluetooth reports "queue full". MUST run on
     * Main — every access to `pendingNotifies` and to `peripheral.updateValue`
     * has to be serialised on the CBPeripheralManager's thread.
     */
    private fun drainPendingNotifies() {
        while (pendingNotifies.isNotEmpty()) {
            val head = pendingNotifies.first()
            val accepted = peripheral.updateValue(head.data, txCharacteristic, head.targets)
            if (accepted) {
                pendingNotifies.removeFirst()
                head.done.complete(Unit)
            } else {
                return
            }
        }
    }

    /**
     * Completes every deferred in `pendingNotifies` whose target includes the
     * given central — it just unsubscribed, so iOS will not fire
     * `peripheralManagerIsReadyToUpdateSubscribers` for it. Without this,
     * `notifyTx` hung forever waiting for a callback that never came. ALWAYS
     * call on the Main thread.
     */
    private fun completePendingFor(central: CBCentral) {
        val it = pendingNotifies.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (entry.targets.contains(central)) {
                entry.done.complete(Unit)
                it.remove()
            }
        }
    }

    /** Completes every pending deferred — used when Bluetooth power is lost. */
    private fun completeAllPending() {
        val it = pendingNotifies.iterator()
        while (it.hasNext()) {
            it.next().done.complete(Unit)
            it.remove()
        }
    }

    override suspend fun isSubscribed(centralId: String): Boolean =
        subscribedCentrals.containsKey(centralId)

    // ---------------- Delegate ----------------

    private inner class PmDelegate : NSObject(), CBPeripheralManagerDelegateProtocol {

        override fun peripheralManagerDidUpdateState(peripheral: CBPeripheralManager) {
            val wasPoweredOn = poweredOn
            poweredOn = peripheral.state == CBManagerStatePoweredOn
            Logger.info(TAG, "peripheralManagerDidUpdateState: poweredOn=$poweredOn")
            if (poweredOn && advertising) {
                ensureServiceAdded()
                startAdvertisingInternal()
            }
            // BT off → emit CentralUnsubscribed for EVERY central with an active TX
            // subscription. Without this, CompositeBleTransport keeps counting those
            // links in `_peripheralIds` and `hasAnyMesh` reports true while BT is off,
            // trapping messages in QUEUED.
            if (wasPoweredOn && !poweredOn) {
                val snapshot = subscribedCentrals.keys.toList()
                Logger.info(TAG, "BLE off — emitting Unsubscribed for ${snapshot.size} central(s)")
                // Any `notifyTx` waiting for a `ready` callback will never get it — BT is
                // off. Complete them so the coroutines that called `notifyTx` return at once
                // instead of hanging until the 5 s timeout.
                completeAllPending()
                for (centralId in snapshot) {
                    subscribedCentrals.remove(centralId)
                    scope.launch { _events.emit(BlePeripheralEvent.CentralUnsubscribed(centralId)) }
                }
            }
        }

        /**
         * Required by iOS because the `CBPeripheralManager` is started with
         * `CBPeripheralManagerOptionRestoreIdentifierKey`. Without this method iOS
         * throws an `NSInternalInconsistencyException` when the manager initialises.
         *
         * Services are not rebuilt from the dictionary for now — it is only logged.
         * `peripheralManagerDidUpdateState` with `poweredOn=true` recreates the
         * service through `ensureServiceAdded()` when we start again.
         */
        @ObjCSignatureOverride
        override fun peripheralManager(peripheral: CBPeripheralManager, willRestoreState: Map<Any?, *>) {
            Logger.info(TAG, "willRestoreState: keys=${willRestoreState.keys}")
        }

        @ObjCSignatureOverride
        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            didAddService: CBService,
            error: NSError?,
        ) {
            if (error != null) {
                Logger.warn(TAG, "didAddService error: ${error.localizedDescription}")
            }
        }

        @ObjCSignatureOverride
        override fun peripheralManagerDidStartAdvertising(
            peripheral: CBPeripheralManager,
            error: NSError?,
        ) {
            if (error != null) {
                scope.launch {
                    _events.emit(BlePeripheralEvent.Error(RuntimeException("advertise: ${error.localizedDescription}")))
                }
            }
        }

        @ObjCSignatureOverride
        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            central: CBCentral,
            didSubscribeToCharacteristic: CBCharacteristic,
        ) {
            if (!didSubscribeToCharacteristic.UUID.equalsString(BleConstants.TX_CHARACTERISTIC)) return
            val centralId = central.identifier.UUIDString ?: return
            subscribedCentrals[centralId] = central
            _connectedLinks.value = _connectedLinks.value + centralId
            scope.launch { _events.emit(BlePeripheralEvent.CentralSubscribed(centralId)) }
        }

        @ObjCSignatureOverride
        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            central: CBCentral,
            didUnsubscribeFromCharacteristic: CBCharacteristic,
        ) {
            if (!didUnsubscribeFromCharacteristic.UUID.equalsString(BleConstants.TX_CHARACTERISTIC)) return
            val centralId = central.identifier.UUIDString ?: return
            subscribedCentrals.remove(centralId)
            _connectedLinks.value = _connectedLinks.value - centralId
            // Complete the deferreds that targeted this central: if they were still
            // waiting for `peripheralManagerIsReadyToUpdateSubscribers`, that callback
            // will never come for this specific target.
            completePendingFor(central)
            scope.launch { _events.emit(BlePeripheralEvent.CentralUnsubscribed(centralId)) }
        }

        /**
         * iOS calls this when its internal transmit queue has room again after an
         * `updateValue` that returned `false`. Without it, notifications that did
         * not fit were lost forever.
         */
        override fun peripheralManagerIsReadyToUpdateSubscribers(peripheral: CBPeripheralManager) {
            drainPendingNotifies()
        }

        @ObjCSignatureOverride
        override fun peripheralManager(
            peripheral: CBPeripheralManager,
            didReceiveWriteRequests: List<*>,
        ) {
            val requests = didReceiveWriteRequests.filterIsInstance<CBATTRequest>()
            for (req in requests) {
                val ch = req.characteristic
                if (!ch.UUID.equalsString(BleConstants.RX_CHARACTERISTIC)) continue
                val centralId = req.central.identifier.UUIDString ?: continue
                val payload = req.value?.toByteArray() ?: continue
                scope.launch { _events.emit(BlePeripheralEvent.RxWriteReceived(centralId, payload)) }
            }
            // Answer the first request with SUCCESS (iOS expects ONE response for the whole batch).
            requests.firstOrNull()?.let { first ->
                peripheral.respondToRequest(first, CBATTErrorSuccess)
            }
        }
    }
}
