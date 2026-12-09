// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

/**
 * Canonical protocol values used across the mesh stack. Changing these
 * constants breaks interoperability with existing peers.
 */
object ProtocolConstants {
    const val PROTOCOL_VERSION_V1: Byte = 0x01
    const val PROTOCOL_VERSION_V2: Byte = 0x02
    const val PROTOCOL_VERSION_CURRENT: Byte = PROTOCOL_VERSION_V2

    const val HEADER_LEN_V1 = 13
    const val HEADER_LEN_V2 = 15

    const val PEER_ID_SIZE = 8
    const val FINGERPRINT_SIZE = 32
    const val SIGNATURE_SIZE = 64
    const val NOISE_KEY_SIZE = 32
    const val ED25519_KEY_SIZE = 32

    const val DEFAULT_TTL: Byte = 7
    const val MAX_TTL: Byte = 15

    const val PAYLOAD_COMPRESSION_MIN = 256
    const val PAYLOAD_COMPRESSION_MAX_RATIO = 1032

    const val FRAGMENT_THRESHOLD = 512
    const val FRAGMENT_MAX_PAYLOAD = 150
    const val FRAGMENT_REASSEMBLY_TIMEOUT_MS = 30_000L
    const val FRAGMENT_CLEANUP_INTERVAL_MS = 10_000L

    const val TIMESTAMP_PAST_TOLERANCE_MS = 120_000L
    const val TIMESTAMP_FUTURE_TOLERANCE_MS = 30_000L

    const val DEDUP_CACHE_CAPACITY = 2048
    const val MESH_TIMELINE_CAP = 1337
    const val RECENT_PACKETS_FOR_SYNC = 100

    // Heartbeat/timeouts tuned for a private mesh (no bitchat interop). Rule of
    // thumb: `timeout ≥ 2 × heartbeat` to tolerate one missed announce without
    // evicting the peer. Extra traffic: ~6 announces/min/peer × ~120 B ≈ 720 B/min
    // — negligible on BLE. Benefit: when someone closes the app or leaves range,
    // other devices see them disappear in ~20 s instead of ~60 s.
    const val MAINTENANCE_INTERVAL_MS = 5_000L
    const val ANNOUNCE_MIN_INTERVAL_MS = 10_000L
    const val INACTIVITY_TIMEOUT_MS = 20_000L
    const val GOSSIP_SYNC_INTERVAL_MS = 30_000L

    // Defensive cap on the content of a FILE_TRANSFER. Above this a single file
    // splits into hundreds of BLE fragments and overwhelms the retransmission
    // queue; the UI must reject it before encrypting.
    const val MAX_FILE_TRANSFER_BYTES = 4 * 1024 * 1024
}
