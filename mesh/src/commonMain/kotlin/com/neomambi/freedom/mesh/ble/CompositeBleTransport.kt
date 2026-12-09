// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.ble

import com.neomambi.freedom.mesh.platform.Logger
import com.neomambi.freedom.mesh.transport.Transport
import com.neomambi.freedom.mesh.transport.TransportFrame
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * `Transport` that combines a [BleCentralDriver] (our outgoing connections to
 * peers) and a [BlePeripheralDriver] (incoming connections from peers) into a
 * single surface for `MeshService`.
 *
 * **linkId namespace**: every link carries a prefix for its role:
 *  - `c:<deviceId>` for the central side
 *  - `p:<centralId>` for the peripheral side
 */
class CompositeBleTransport(
    private val central: BleCentralDriver,
    private val peripheral: BlePeripheralDriver,
    private val scope: CoroutineScope,
) : Transport {

    private val _incoming = MutableSharedFlow<TransportFrame>(extraBufferCapacity = 512)
    override val incoming: SharedFlow<TransportFrame> = _incoming.asSharedFlow()

    private val _connectedLinks = MutableStateFlow<Set<String>>(emptySet())
    override val connectedLinks: StateFlow<Set<String>> = _connectedLinks.asStateFlow()

    /** Atomic sets through CAS on StateFlow — thread-safe in KMP. */
    private val _centralIds = MutableStateFlow<Set<String>>(emptySet())
    private val _peripheralIds = MutableStateFlow<Set<String>>(emptySet())

    // Reconnect bookkeeping
    private val reconnectJobs = mutableMapOf<String, Job>()
    private val reconnectAttempts = mutableMapOf<String, Int>()
    private var transportRunning = false

    // Watchdog: timestamp of the last frame per linkId. If too much time passes
    // without traffic, the GATT is silently "dead" and we force a close +
    // re-scan. MutableStateFlow<Map> gives atomic CAS updates and is KMP-friendly
    // (ConcurrentHashMap is not available in commonMain).
    private val lastFrameAtMs = MutableStateFlow<Map<String, Long>>(emptyMap())
    private var watchdogJob: Job? = null
    private var scanRefreshJob: Job? = null

    init {
        scope.launch {
            central.events.collect { event ->
                when (event) {
                    is BleCentralEvent.Connected -> {
                        _centralIds.update { it + event.deviceId }
                        val link = TAG_CENTRAL + event.deviceId
                        _connectedLinks.update { it + link }
                        lastFrameAtMs.update { it + (link to com.neomambi.freedom.mesh.platform.Clock.nowMillis()) }
                        cancelReconnect(event.deviceId)
                    }
                    is BleCentralEvent.Disconnected -> {
                        val link = TAG_CENTRAL + event.deviceId
                        _centralIds.update { it - event.deviceId }
                        _connectedLinks.update { it - link }
                        lastFrameAtMs.update { it - link }
                        scheduleReconnect(event.deviceId, event.reason)
                        // Force an immediate re-scan — bypasses Android's throttle so the peer is
                        // rediscovered as soon as possible.
                        scope.launch { restartScanThrottled() }
                    }
                    is BleCentralEvent.TxNotification -> {
                        val link = TAG_CENTRAL + event.deviceId
                        lastFrameAtMs.update { it + (link to com.neomambi.freedom.mesh.platform.Clock.nowMillis()) }
                        _incoming.emit(TransportFrame(link, event.payload))
                    }
                    is BleCentralEvent.DeviceDiscovered -> autoConnectIfNeeded(event.deviceId)
                    is BleCentralEvent.MtuChanged,
                    is BleCentralEvent.Error -> { /* no-op */ }
                }
            }
        }
        scope.launch {
            peripheral.events.collect { event ->
                when (event) {
                    is BlePeripheralEvent.CentralSubscribed -> {
                        val link = TAG_PERIPHERAL + event.centralId
                        _peripheralIds.update { it + event.centralId }
                        _connectedLinks.update { it + link }
                        lastFrameAtMs.update { it + (link to com.neomambi.freedom.mesh.platform.Clock.nowMillis()) }
                    }
                    is BlePeripheralEvent.CentralUnsubscribed -> {
                        val link = TAG_PERIPHERAL + event.centralId
                        _peripheralIds.update { it - event.centralId }
                        _connectedLinks.update { it - link }
                        lastFrameAtMs.update { it - link }
                        // Stale link dropped from the other side → re-scan.
                        scope.launch { restartScanThrottled() }
                    }
                    is BlePeripheralEvent.RxWriteReceived -> {
                        val link = TAG_PERIPHERAL + event.centralId
                        lastFrameAtMs.update { it + (link to com.neomambi.freedom.mesh.platform.Clock.nowMillis()) }
                        _incoming.emit(TransportFrame(link, event.payload))
                    }
                    is BlePeripheralEvent.MtuChanged,
                    is BlePeripheralEvent.Error -> { /* no-op */ }
                }
            }
        }
    }

    /**
     * Simple policy: connect to any discovered device that is not already in our
     * list of centrals.
     */
    private suspend fun autoConnectIfNeeded(deviceId: String) {
        if (deviceId in _centralIds.value) return
        cancelReconnect(deviceId)
        central.connect(deviceId)
    }

    /**
     * Reconnects with exponential back-off after an unexpected disconnect.
     * On iOS `reason` is always 0 at the Kotlin layer; we retry as long as the
     * transport is running.
     */
    private fun scheduleReconnect(deviceId: String, reason: Int) {
        if (!transportRunning) return
        // We used to skip reason==0 ("clean disconnect"). In practice many silent
        // disconnects on Android take this path without reporting the real cause
        // (peer out of range, scan throttling, etc.), so the client stayed
        // "connected in limbo" until the mesh was switched off and on. Now we always
        // retry with exponential back-off — the scanner rediscovers the peer in
        // parallel and cancels the retry job if the new announce arrives first.
        if (reconnectJobs[deviceId] != null) return
        val attempt = (reconnectAttempts[deviceId] ?: 0) + 1
        // Never give up for good. There used to be
        // `if (attempt > MAX_RECONNECT_ATTEMPTS) return`, which abandoned the device
        // forever after ~8 attempts. That broke slow Bluetooth toggles: if the peer
        // is off for 15–20 s (typical for a BT cycle) the 8 attempts run out and
        // there is no reconnect when it comes back. Now we keep trying with a
        // capped back-off.
        reconnectAttempts[deviceId] = attempt
        val delayMs = backoffDelayMs(attempt)
        Logger.info(TAG, "reconnect: scheduling $deviceId attempt $attempt reason=$reason in ${delayMs}ms")
        reconnectJobs[deviceId] = scope.launch {
            try {
                delay(delayMs)
                if (!isActive || !transportRunning) return@launch
                if (deviceId in _centralIds.value) return@launch
                central.connect(deviceId)
            } finally {
                reconnectJobs.remove(deviceId)
            }
        }
    }

    private fun cancelReconnect(deviceId: String) {
        reconnectJobs.remove(deviceId)?.cancel()
        reconnectAttempts.remove(deviceId)
    }

    private fun cancelAllReconnects() {
        reconnectJobs.values.forEach { it.cancel() }
        reconnectJobs.clear()
        reconnectAttempts.clear()
    }

    /** Starts scanning and advertising at the same time. */
    suspend fun start() {
        transportRunning = true
        // Do NOT gate on `isAvailable()` here: on iOS, during the first ~50–200 ms
        // after creating CBPeripheralManager/CBCentralManager, `state` is still
        // `Unknown`. Starting in that window made the gate return false and start*
        // was never called — the peripheral stayed without advertising forever,
        // because the iOS drivers only set their internal `advertising` flag when
        // startAdvertising() is invoked. The drivers already handle the "not powered
        // yet" case: they set their flag and the state-change delegate starts them.
        peripheral.startAdvertising()
        central.startScan()
        startWatchdog()
        startScanRefresh()
    }

    /** Stops scanning + advertising. */
    suspend fun stop() {
        transportRunning = false
        cancelAllReconnects()
        watchdogJob?.cancel(); watchdogJob = null
        scanRefreshJob?.cancel(); scanRefreshJob = null
        // Same principle as `start()`: the drivers handle the "no power" case
        // silently. No gate.
        central.stopScan()
        peripheral.stopAdvertising()
        lastFrameAtMs.value = emptyMap()
    }

    /**
     * Watchdog: every [WATCHDOG_TICK_MS] it checks the active links. Any link
     * without traffic for longer than [IDLE_TIMEOUT_MS] is treated as dead and
     * closed to force a reconnect through rediscovery. This kills the "GATT is
     * still 'connected' but nothing arrives" case without a manual toggle.
     */
    private fun startWatchdog() {
        watchdogJob?.cancel()
        watchdogJob = scope.launch {
            while (isActive && transportRunning) {
                delay(WATCHDOG_TICK_MS)
                val now = com.neomambi.freedom.mesh.platform.Clock.nowMillis()
                val snapshot = lastFrameAtMs.value
                for ((link, lastTs) in snapshot) {
                    if (now - lastTs <= IDLE_TIMEOUT_MS) continue
                    Logger.warn(TAG, "watchdog: link $link idle ${now - lastTs}ms — closing")
                    when {
                        link.startsWith(TAG_CENTRAL) -> {
                            val devId = link.removePrefix(TAG_CENTRAL)
                            runCatching { central.disconnect(devId) }
                            // ⚠ Seen on Android: when the GATT is wedged, `gatt.disconnect()` does not
                            // fire `onConnectionStateChange(STATE_DISCONNECTED)`, so no
                            // `BleCentralEvent.Disconnected` arrives to clear `lastFrameAtMs` +
                            // `_centralIds`. The watchdog kept reporting the same link every 15 s. We
                            // clear the state by hand and trigger reconnect + rescan ourselves.
                            _centralIds.update { it - devId }
                            _connectedLinks.update { it - link }
                            lastFrameAtMs.update { it - link }
                            scheduleReconnect(devId, reason = -1)
                            launch { restartScanThrottled() }
                        }
                        link.startsWith(TAG_PERIPHERAL) -> {
                            // The peripheral cannot force a disconnect without restarting the server.
                            // Mark the link as down so MeshService stops using it; it comes back when
                            // the central subscribes again.
                            _peripheralIds.update { it - link.removePrefix(TAG_PERIPHERAL) }
                            _connectedLinks.update { it - link }
                            lastFrameAtMs.update { it - link }
                            launch { restartScanThrottled() }
                        }
                    }
                }
            }
        }
    }

    /**
     * Android throttles the scanner (5 starts in 30 s → silenced). To survive
     * that limit the scan is restarted every [SCAN_REFRESH_MS] once it has been
     * running for a while. This also re-triggers `DeviceDiscovered` for peers
     * that went quiet.
     */
    private fun startScanRefresh() {
        scanRefreshJob?.cancel()
        scanRefreshJob = scope.launch {
            while (isActive && transportRunning) {
                delay(SCAN_REFRESH_MS)
                if (!transportRunning) return@launch
                if (central.isAvailable()) {
                    runCatching {
                        central.stopScan()
                        delay(250) // minimum window for the scanner to "forget"
                        central.startScan()
                    }.onFailure { Logger.warn(TAG, "scan refresh failed: ${it.message}") }
                }
            }
        }
    }

    /**
     * Forces a re-scan after relevant events (disconnects, etc.). A small
     * debounce keeps us under Android's throttle when several disconnects
     * arrive in a burst.
     */
    private suspend fun restartScanThrottled() {
        if (!transportRunning) return
        runCatching {
            central.stopScan()
            delay(500)
            if (transportRunning) central.startScan()
        }
    }

    override suspend fun broadcast(bytes: ByteArray, excludeLinkId: String?) {
        for (id in _centralIds.value) {
            val tagged = TAG_CENTRAL + id
            if (tagged == excludeLinkId) continue
            central.writeRx(id, bytes, withResponse = false)
            touchLastFrame(tagged)
        }
        for (id in _peripheralIds.value) {
            val tagged = TAG_PERIPHERAL + id
            if (tagged == excludeLinkId) continue
            peripheral.notifyTx(id, bytes)
            touchLastFrame(tagged)
        }
    }

    override suspend fun sendTo(linkId: String, bytes: ByteArray): Boolean = when {
        linkId.startsWith(TAG_CENTRAL) -> {
            val devId = linkId.removePrefix(TAG_CENTRAL)
            if (devId in _centralIds.value) {
                central.writeRx(devId, bytes, withResponse = false)
                touchLastFrame(linkId)
                true
            } else false
        }
        linkId.startsWith(TAG_PERIPHERAL) -> {
            val centralId = linkId.removePrefix(TAG_PERIPHERAL)
            if (centralId in _peripheralIds.value) {
                peripheral.notifyTx(centralId, bytes)
                touchLastFrame(linkId)
                true
            } else false
        }
        else -> false
    }

    /**
     * The watchdog closes links that received no inbound traffic for
     * [IDLE_TIMEOUT_MS]. Without this function, a healthy link that is only
     * sending (e.g. phone A connected to a node while B is offline, so the node
     * has nothing to relay back to A) would be closed by the watchdog after 20 s
     * even though A is actively using it.
     *
     * An outgoing write/notify that does not throw is enough evidence that the
     * link transport is OK, so it counts as activity.
     */
    private fun touchLastFrame(link: String) {
        lastFrameAtMs.update { it + (link to com.neomambi.freedom.mesh.platform.Clock.nowMillis()) }
    }

    companion object {
        const val TAG_CENTRAL = "c:"
        const val TAG_PERIPHERAL = "p:"
        private const val TAG = "CompositeBleTransport"
        @Suppress("unused")
        private const val MAX_RECONNECT_ATTEMPTS = 8 // no longer used — kept in case a test references it
        private const val BACKOFF_BASE_MS = 1_000L
        // Low cap (it used to be 30 s) so a Bluetooth toggle does not leave the
        // device waiting a long time before the next attempt. With a 5 s maximum,
        // after 5–6 attempts we always retry every 5 s — more responsive when the
        // peer returns.
        private const val BACKOFF_MAX_MS = 5_000L
        // Watchdog aligned with the mesh layer's INACTIVITY_TIMEOUT_MS (20 s).
        // With 60 s here, a zombie GATT would still show as "link up" for 60 s after
        // the mesh had already evicted the peer, which confuses the outbox flusher.
        private const val WATCHDOG_TICK_MS = 5_000L
        private const val IDLE_TIMEOUT_MS = 20_000L
        private const val SCAN_REFRESH_MS = 30_000L

        /** Exponential back-off 1 s, 2 s, 4 s and then 5 s ([BACKOFF_MAX_MS]). */
        internal fun backoffDelayMs(attempt: Int): Long {
            val raw = BACKOFF_BASE_MS shl (attempt - 1).coerceAtLeast(0)
            return raw.coerceAtMost(BACKOFF_MAX_MS)
        }
    }
}
