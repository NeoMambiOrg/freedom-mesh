// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.sync

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider

/**
 * Golomb-Coded Set: compact probabilistic filter over seen `packetId`s.
 *
 *  - Each packetId maps to a hash in [0, M) through a truncated `SHA-256(packetId)`.
 *  - The hashes are sorted ascending and their deltas are Golomb-Rice encoded
 *    with parameter [p]. The expected false positive rate is `1/2^p`.
 *  - The filter size is about `n * (p + 2)` bits.
 *
 * For n=100 packets and p=19, FPR ≈ 2⁻¹⁹ ≈ 1/500,000 and the filter takes ~260
 * bytes. A false positive makes the peer (wrongly) believe it already has a
 * packet it does not — at worst one re-sync is "lost" but the mesh keeps
 * working.
 */
class GcsFilter(
    val p: Int,
    val m: Long,
    val n: Int,
    val bitstream: ByteArray,
) {

    fun contains(packetId: ByteArray): Boolean {
        if (n == 0) return false
        val target = hashToM(packetId, m)
        val reader = BitReader(bitstream)
        var cursor = 0L
        for (i in 0 until n) {
            val delta = decodeGolomb(reader, p)
            cursor += delta
            if (cursor == target) return true
            if (cursor > target) return false
        }
        return false
    }

    companion object {
        /** Builds a GCS filter over the given packetIds. */
        fun build(packetIds: List<ByteArray>, p: Int = 19): GcsFilter {
            val n = packetIds.size
            if (n == 0) return GcsFilter(p, 1L, 0, ByteArray(0))
            val m = n.toLong() shl p
            val hashes = packetIds.map { hashToM(it, m) }.sorted()
            val writer = BitWriter()
            var prev = 0L
            for (h in hashes) {
                encodeGolomb(writer, h - prev, p)
                prev = h
            }
            return GcsFilter(p, m, n, writer.finish())
        }

        /**
         * Maps `packetId` to a hash in [0, m) through SHA-256.
         * Takes the first 8 bytes as big-endian, masks them to 63 positive bits and
         * applies modulo m. Deterministic across platforms.
         */
        internal fun hashToM(packetId: ByteArray, m: Long): Long {
            val hash = PrimitivesProvider.sha256(packetId)
            var h = 0L
            for (i in 0..7) h = (h shl 8) or (hash[i].toLong() and 0xFFL)
            return (h and Long.MAX_VALUE) % m
        }

        private fun encodeGolomb(writer: BitWriter, value: Long, p: Int) {
            require(value >= 0) { "Golomb encode: negative value" }
            val q = value ushr p
            val r = value and ((1L shl p) - 1L)
            require(q < 10_000) { "Golomb quotient too large ($q) — suspicious input distribution" }
            for (i in 0 until q.toInt()) writer.writeBit(1)
            writer.writeBit(0)
            writer.writeBits(r, p)
        }

        private fun decodeGolomb(reader: BitReader, p: Int): Long {
            var q = 0L
            while (reader.readBit() == 1) {
                q++
                if (q > 10_000) error("Golomb decode: corrupt or oversized stream")
            }
            val r = reader.readBits(p)
            return (q shl p) or r
        }
    }
}

/**
 * Serialised payload of a `MessageType.REQUEST_SYNC`:
 *
 *  ```
 *  [P: 1 byte] [M: 8 bytes BE] [N: 4 bytes BE] [bitstream: rest]
 *  ```
 *
 * The receiver parses these fields, rebuilds a [GcsFilter] and compares it with
 * its own seen packetIds to find what the peer is missing.
 */
object RequestSyncPayload {

    fun encode(filter: GcsFilter): ByteArray {
        val out = ByteArray(1 + 8 + 4 + filter.bitstream.size)
        out[0] = filter.p.toByte()
        for (i in 0..7) out[1 + i] = ((filter.m ushr (56 - i * 8)) and 0xFFL).toByte()
        for (i in 0..3) out[9 + i] = ((filter.n ushr (24 - i * 8)) and 0xFF).toByte()
        filter.bitstream.copyInto(out, 13)
        return out
    }

    fun decode(bytes: ByteArray): GcsFilter? {
        if (bytes.size < 13) return null
        val p = bytes[0].toInt() and 0xFF
        var m = 0L
        for (i in 0..7) m = (m shl 8) or (bytes[1 + i].toLong() and 0xFFL)
        var n = 0
        for (i in 0..3) n = (n shl 8) or (bytes[9 + i].toInt() and 0xFF)
        if (p !in 1..32 || n < 0 || m <= 0) return null
        // With elements, M = N·2^P >= 2: M = 1 is only valid for the empty filter
        // (bitchat-android 43c99e63 rejects impossible parameters the same way).
        if (n > 0 && m < 2) return null
        val bits = bytes.copyOfRange(13, bytes.size)
        // Each element takes at least P+1 bits (the 0 that ends the quotient plus the
        // remainder). An N larger than what fits in the bitstream is made up, and since
        // the reader returns zeros once exhausted, `contains` iterated N times for
        // every cached packet: a 13-byte REQUEST_SYNC with N = 2^31 hung ingestion.
        if (n.toLong() * (p + 1) > bits.size.toLong() * 8) return null
        return GcsFilter(p, m, n, bits)
    }
}
