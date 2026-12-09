// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider
import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.protocol.packets.FragmentPayload

/**
 * Splits large packets into [MessageType.FRAGMENT]s and reassembles them on
 * receipt. The reassembly key is `(senderID, fragmentID)`.
 *
 * Not coroutine-safe on its own: calls must be serialised by `MeshService`
 * (which has its own dispatcher).
 */
class FragmentManager(
    private val now: () -> Long,
    private val maxPayloadPerFragment: Int = ProtocolConstants.FRAGMENT_MAX_PAYLOAD,
    private val reassemblyTimeoutMs: Long = ProtocolConstants.FRAGMENT_REASSEMBLY_TIMEOUT_MS,
    /**
     * Cap on reassemblies open at once. The key is chosen by the sender
     * (`senderID` + random `fragmentID`), so without a bound every made-up
     * fragment opens a new entry.
     */
    private val maxAssemblies: Int = DEFAULT_MAX_ASSEMBLIES,
    /** Bytes held across all open reassemblies. */
    private val maxBufferedBytes: Long = DEFAULT_MAX_BUFFERED_BYTES,
) {

    private data class Assembly(
        val total: Int,
        val originalType: MessageType,
        val parts: MutableMap<Int, ByteArray> = mutableMapOf(),
        var lastUpdateMs: Long = 0L,
        var bytes: Long = 0L,
    )

    private var bufferedBytes = 0L

    private val assemblies = mutableMapOf<AssemblyKey, Assembly>()

    private data class AssemblyKey(val senderHex: String, val fragmentIdHex: String)

    /**
     * Splits an [original] message into N fragments. Each fragment holds a
     * [FragmentPayload]. The caller must wrap them in FRAGMENT BitchatPackets with
     * their senderID, TTL and flags.
     */
    fun fragment(
        original: BitchatPacket,
        wireSizeForLayer: Int = ProtocolConstants.FRAGMENT_THRESHOLD,
    ): List<FragmentPayload> {
        val encoded = BinaryProtocol.encode(original)
        require(encoded.size > wireSizeForLayer) {
            "Packet does not need fragmenting (size=${encoded.size} <= threshold=$wireSizeForLayer)"
        }
        val fragmentId = PrimitivesProvider.secureRandom(FragmentPayload.FRAGMENT_ID_SIZE)
        val chunks = chunk(encoded, maxPayloadPerFragment)
        return chunks.mapIndexed { index, data ->
            FragmentPayload(
                fragmentID = fragmentId,
                index = index,
                total = chunks.size,
                originalType = original.type,
                data = data,
            )
        }
    }

    /**
     * Accepts a received fragment. Returns null while pieces are missing, or the
     * reassembled (unparsed) payload when the last piece completes the set.
     */
    fun accept(senderID: PeerID, fragment: FragmentPayload): ReassembledFragment? {
        if (fragment.data.size > PacketPayloadLimits.MAX_FRAGMENT_DATA_BYTES) return null
        // The declared total already bounds how large the original can be: if even
        // with minimal fragments it cannot fit under the type's cap, the packet is not
        // legitimate and is not worth starting to store.
        val maxEncoded = PacketPayloadLimits.maxEncodedBytes(fragment.originalType)
        if (fragment.total.toLong() > maxEncoded) return null

        val key = AssemblyKey(senderID.toHex(), bytesToHex(fragment.fragmentID))
        val existing = assemblies[key]
        val isNewSet = existing == null
        val assembly = existing ?: run {
            if (assemblies.size >= maxAssemblies) evictOldest()
            Assembly(total = fragment.total, originalType = fragment.originalType)
                .also { assemblies[key] = it }
        }
        // A header that contradicts the set: the fragment is rejected but the set is
        // kept. FRAGMENTs are not signed and the key (sender + id) is read off the
        // air, so dropping the set here let a single made-up packet destroy a
        // legitimate reassembly in progress.
        if (assembly.total != fragment.total) return null
        if (assembly.originalType != fragment.originalType) return null

        // On a mesh the same fragment arrives repeatedly over several paths, but an
        // index must always carry the same bytes. The last copy used to win, so a
        // tampered copy replaced what had already arrived from the real sender
        // (bitchat-android f0a761c5).
        val held = assembly.parts[fragment.index]
        if (held != null && !held.contentEquals(fragment.data)) return null

        // A repeated fragment replaces its index's bytes: subtract the previous ones
        // so they are not counted twice against the budget.
        val previous = held?.size ?: 0
        val projected = assembly.bytes - previous + fragment.data.size
        if (projected > maxEncoded) {
            // Only abandon a set this very fragment opened: an oversized one must not take
            // down a reassembly it did not start.
            if (isNewSet) drop(key)
            return null
        }
        assembly.parts[fragment.index] = fragment.data
        assembly.bytes = projected
        bufferedBytes += fragment.data.size - previous
        assembly.lastUpdateMs = now()
        while (bufferedBytes > maxBufferedBytes && assemblies.size > 1) evictOldest(except = key)
        if (bufferedBytes > maxBufferedBytes) {
            drop(key)
            return null
        }
        if (assembly.parts.size < assembly.total) return null

        // Complete — concatenate in order.
        val out = ByteArray(assembly.bytes.toInt())
        var offset = 0
        for (i in 0 until assembly.total) {
            val part = assembly.parts[i] ?: return null // gap
            part.copyInto(out, offset)
            offset += part.size
        }
        drop(key)
        return ReassembledFragment(assembly.originalType, out)
    }

    private fun drop(key: AssemblyKey) {
        val removed = assemblies.remove(key) ?: return
        bufferedBytes -= removed.bytes
    }

    private fun evictOldest(except: AssemblyKey? = null) {
        val victim = assemblies.entries
            .filter { it.key != except }
            .minByOrNull { it.value.lastUpdateMs }
            ?.key ?: return
        drop(victim)
    }

    /** Removes assemblies past their timeout. */
    fun cleanup() {
        val cutoff = now() - reassemblyTimeoutMs
        val expired = assemblies.entries.filter { it.value.lastUpdateMs < cutoff }.map { it.key }
        for (k in expired) drop(k)
    }

    /** Snapshot for introspection/tests. */
    fun pendingCount(): Int = assemblies.size

    /** Bytes held in open reassemblies. For introspection/tests. */
    fun bufferedBytes(): Long = bufferedBytes

    private fun chunk(data: ByteArray, size: Int): List<ByteArray> {
        require(size > 0)
        val out = ArrayList<ByteArray>(data.size / size + 1)
        var offset = 0
        while (offset < data.size) {
            val end = minOf(offset + size, data.size)
            out.add(data.copyOfRange(offset, end))
            offset = end
        }
        return out
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(HEX[v ushr 4])
            sb.append(HEX[v and 0x0F])
        }
        return sb.toString()
    }

    companion object {
        private val HEX = "0123456789abcdef".toCharArray()

        const val DEFAULT_MAX_ASSEMBLIES = 128

        /** Two maximum-size files in flight at once. */
        const val DEFAULT_MAX_BUFFERED_BYTES = 2L * PacketPayloadLimits.MAX_FILE_FRAME_BYTES
    }
}

/** Result of a successful reassembly. */
data class ReassembledFragment(val originalType: MessageType, val payload: ByteArray) {
    override fun equals(other: Any?): Boolean = other is ReassembledFragment &&
        originalType == other.originalType && payload.contentEquals(other.payload)
    override fun hashCode(): Int = originalType.hashCode() * 31 + payload.contentHashCode()
}
