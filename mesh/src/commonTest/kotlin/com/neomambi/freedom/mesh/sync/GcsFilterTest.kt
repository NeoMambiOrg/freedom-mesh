// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.sync

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class GcsFilterTest {

    @Test
    fun roundtrip_membership_100_ids() {
        val ids = List(100) { PrimitivesProvider.secureRandom(16) }
        val filter = GcsFilter.build(ids, p = 19)
        // Every ID in the set: contains must return true.
        for (id in ids) assertTrue(filter.contains(id), "missing ${id.take(4)}")
    }

    @Test
    fun negatives_mostly_false() {
        val ids = List(100) { PrimitivesProvider.secureRandom(16) }
        val filter = GcsFilter.build(ids, p = 19)
        // 500 distinct random IDs should not yield more than a few false positives
        // (FPR ≈ 2⁻¹⁹ ≈ 1/500,000).
        var falsePositives = 0
        repeat(500) {
            val candidate = PrimitivesProvider.secureRandom(16)
            if (filter.contains(candidate)) falsePositives++
        }
        assertTrue(falsePositives <= 1, "FPR too high: $falsePositives of 500")
    }

    @Test
    fun empty_filter() {
        val filter = GcsFilter.build(emptyList(), p = 19)
        assertEquals(0, filter.n)
        assertFalse(filter.contains(PrimitivesProvider.secureRandom(16)))
    }

    @Test
    fun encode_decode_roundtrip() {
        val ids = List(50) { PrimitivesProvider.secureRandom(16) }
        val original = GcsFilter.build(ids, p = 19)
        val bytes = RequestSyncPayload.encode(original)
        val decoded = RequestSyncPayload.decode(bytes)!!
        assertEquals(original.p, decoded.p)
        assertEquals(original.m, decoded.m)
        assertEquals(original.n, decoded.n)
        // Sanity: same membership decisions
        for (id in ids) assertTrue(decoded.contains(id))
    }

    private fun rawPayload(p: Int, m: Long, n: Int, bitstream: ByteArray): ByteArray {
        val out = ByteArray(13 + bitstream.size)
        out[0] = p.toByte()
        for (i in 0..7) out[1 + i] = ((m ushr (56 - i * 8)) and 0xFFL).toByte()
        for (i in 0..3) out[9 + i] = ((n ushr (24 - i * 8)) and 0xFF).toByte()
        bitstream.copyInto(out, 13)
        return out
    }

    @Test
    fun element_count_larger_than_the_bitstream_is_rejected() {
        // 13 bytes that used to make contains() iterate 2^31 times per packet.
        assertNull(RequestSyncPayload.decode(rawPayload(p = 1, m = 1L shl 40, n = Int.MAX_VALUE, ByteArray(0))))
        // Just above what fits: 4 bytes = 32 bits; with P = 19 only 1 element fits.
        assertNull(RequestSyncPayload.decode(rawPayload(p = 19, m = 2L shl 19, n = 2, ByteArray(4))))
        assertNotNull(RequestSyncPayload.decode(rawPayload(p = 19, m = 1L shl 19, n = 1, ByteArray(4))))
    }

    @Test
    fun impossible_parameters_are_rejected() {
        assertNull(RequestSyncPayload.decode(rawPayload(p = 0, m = 10, n = 0, ByteArray(0))))
        assertNull(RequestSyncPayload.decode(rawPayload(p = 33, m = 10, n = 0, ByteArray(0))))
        assertNull(RequestSyncPayload.decode(rawPayload(p = 19, m = 0, n = 0, ByteArray(0))))
        assertNull(RequestSyncPayload.decode(rawPayload(p = 19, m = 1, n = 1, ByteArray(8))))
        // The empty filter we build ourselves (M = 1, N = 0) is still valid.
        val empty = RequestSyncPayload.decode(RequestSyncPayload.encode(GcsFilter.build(emptyList())))
        assertNotNull(empty)
        assertEquals(0, empty.n)
    }
}
