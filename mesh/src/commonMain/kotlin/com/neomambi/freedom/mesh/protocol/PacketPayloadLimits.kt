// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

/**
 * Maximum (decompressed) payload size accepted per packet type.
 *
 * Without these caps the decoder accepted any type with a declared payload of
 * up to 4 GiB (v2 header), and fragment reassembly built whatever the sender
 * wanted. Only [MessageType.FILE_TRANSFER] and [MessageType.NOISE_ENCRYPTED]
 * (which carries private files) need the file cap; the rest get a wide margin —
 * several times what our own encoder produces — so a legitimate packet is
 * never rejected.
 *
 * This is a receive-side check only: it changes neither the wire format nor
 * what already installed clients emit.
 */
object PacketPayloadLimits {

    /** Margin over the file content for TLVs, NoisePayload and the AEAD tag. */
    private const val FILE_FRAMING_OVERHEAD = 64 * 1024

    /** Cap for a packet that may carry a whole file. */
    const val MAX_FILE_FRAME_BYTES = ProtocolConstants.MAX_FILE_TRANSFER_BYTES + FILE_FRAMING_OVERHEAD

    /** Public text: the composer never comes anywhere near it. */
    const val MAX_MESSAGE_BYTES = 64 * 1024

    /** ANNOUNCE, LEAVE, REQUEST_SYNC and NOISE_HANDSHAKE are a few hundred bytes. */
    const val MAX_CONTROL_BYTES = 8 * 1024

    /**
     * Data per fragment. We split at [ProtocolConstants.FRAGMENT_MAX_PAYLOAD]; the
     * margin covers larger MTUs without opening the door to huge fragments.
     */
    const val MAX_FRAGMENT_DATA_BYTES = 4 * 1024

    fun maxPayloadBytes(type: MessageType): Int = when (type) {
        MessageType.FILE_TRANSFER, MessageType.NOISE_ENCRYPTED -> MAX_FILE_FRAME_BYTES
        MessageType.MESSAGE -> MAX_MESSAGE_BYTES
        MessageType.FRAGMENT -> MAX_FRAGMENT_DATA_BYTES + 13
        MessageType.ANNOUNCE, MessageType.LEAVE,
        MessageType.REQUEST_SYNC, MessageType.NOISE_HANDSHAKE -> MAX_CONTROL_BYTES
    }

    /**
     * Cap on the *encoded* bytes (header + payload + signature) of an original
     * packet of type [type] rebuilt from fragments.
     */
    fun maxEncodedBytes(type: MessageType): Int =
        maxPayloadBytes(type) + ProtocolConstants.HEADER_LEN_V2 +
            2 * ProtocolConstants.PEER_ID_SIZE + 1 + 255 * ProtocolConstants.PEER_ID_SIZE +
            ProtocolConstants.SIGNATURE_SIZE
}
