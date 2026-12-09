// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

class CompressionTest {

    private val original = "Freedom Mesh ".repeat(40).encodeToByteArray()

    /** Raw DEFLATE stream produced by zlib (`wbits = -15`) for [original]. */
    private val referenceStream = byteArrayOf(
        115, 43, 74, 77, 77, -55, -49, 85, -16, 77, 45, -50, 80, 112, 27, -27, -116, 84, 14, 0,
    )

    @Test
    fun inflates_a_stream_produced_by_another_implementation() {
        assertContentEquals(original, Compression.inflate(referenceStream, original.size))
    }

    @Test
    fun roundtrip_reduces_redundant_payloads() {
        val deflated = Compression.deflate(original)
        assertTrue(deflated.size < original.size, "expected compression, got ${deflated.size} bytes")
        assertContentEquals(original, Compression.inflate(deflated, original.size))
    }

    @Test
    fun roundtrip_of_incompressible_payload() {
        val noise = ByteArray(3000) { ((it * 2654435761L) ushr 13).toByte() }
        assertContentEquals(noise, Compression.inflate(Compression.deflate(noise), noise.size))
    }
}
