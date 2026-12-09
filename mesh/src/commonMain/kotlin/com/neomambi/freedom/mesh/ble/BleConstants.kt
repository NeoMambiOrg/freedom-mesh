// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.ble

/**
 * BLE identifiers of the Freedom Mesh network. They are NOT shared with
 * bitchat — the service UUID is our own, so a bitchat device does not even
 * discover us in its scan. If backwards compatibility were ever wanted, add
 * it as a second entry in the scan filter's `serviceUuids`; do not overwrite
 * these.
 *
 * The pattern follows the Nordic convention (same base, different last byte
 * per characteristic) for readability, but the UUIDs are unique to this
 * network.
 */
object BleConstants {
    const val SERVICE_UUID = "a7c1e3d4-9b2f-4e5a-8c6b-1d2e3f4a5b6c"
    const val TX_CHARACTERISTIC = "a7c1e3d4-9b2f-4e5a-8c6b-1d2e3f4a5b6d"
    const val RX_CHARACTERISTIC = "a7c1e3d4-9b2f-4e5a-8c6b-1d2e3f4a5b6e"
    const val CCCD_DESCRIPTOR = "00002902-0000-1000-8000-00805f9b34fb"

    const val DEFAULT_MTU = 512
    const val EFFECTIVE_MTU_PAYLOAD = 509
    const val FRAGMENT_THRESHOLD_BYTES = 512
    const val MAX_CONNECTIONS_AS_CENTRAL = 7

    const val SCAN_PERIOD_MS = 8_000L
    const val SCAN_REST_MS = 2_000L
    const val CONNECT_RATE_LIMIT_MS = 2_000L
}
