// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.domain

import kotlinx.datetime.Instant

/** Content type of the message. */
enum class BitchatMessageKind { TEXT, AUDIO, IMAGE, FILE, SYSTEM }

/** Delivery state of outgoing messages. */
sealed class DeliveryStatus {
    data object Sending : DeliveryStatus()
    data object Sent : DeliveryStatus()
    data class Delivered(val to: PeerID, val at: Instant) : DeliveryStatus()
    data class Read(val by: PeerID, val at: Instant) : DeliveryStatus()
    data class Failed(val reason: String) : DeliveryStatus()
    data class PartiallyDelivered(val reached: Int, val total: Int) : DeliveryStatus()
}

/** Cryptographic state of a received message or session. */
enum class EncryptionStatus { NONE, NO_HANDSHAKE, HANDSHAKING, SECURED, VERIFIED }

/** Optional attachment of a message. */
data class MessageAttachment(
    val localPath: String,
    val mimeType: String,
    val sizeBytes: Long,
    val fileName: String,
    val durationMs: Long? = null,
    val waveform: ByteArray? = null,
)

/**
 * Message in the queue/timeline. Immutable; delivery status changes produce copies.
 */
data class BitchatMessage(
    val id: String,
    val sender: BitchatPeer?,
    val senderNickname: String,
    val isOutgoing: Boolean,
    val content: String,
    val kind: BitchatMessageKind = BitchatMessageKind.TEXT,
    val timestamp: Instant,
    val isPrivate: Boolean,
    val conversationKey: String,
    val deliveryStatus: DeliveryStatus = DeliveryStatus.Sending,
    val encryptionStatus: EncryptionStatus = EncryptionStatus.NONE,
    val attachment: MessageAttachment? = null,
    val mentions: List<String> = emptyList(),
    val isRelay: Boolean = false,
)
