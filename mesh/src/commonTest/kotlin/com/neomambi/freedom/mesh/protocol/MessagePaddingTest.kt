// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class MessagePaddingTest {

    @Test
    fun pad_15_bytes_uses_16_block() {
        val data = ByteArray(15) { it.toByte() }
        val padded = MessagePadding.pad(data)
        assertEquals(16, padded.size)
        // Last byte == 1 (1 padding byte = the length itself)
        assertEquals(1, padded[15].toInt())
    }

    @Test
    fun pad_17_bytes_uses_32_block() {
        val data = ByteArray(17) { it.toByte() }
        val padded = MessagePadding.pad(data)
        assertEquals(32, padded.size)
        // 15 padding bytes; last byte stores length
        assertEquals(15, padded[31].toInt())
    }

    @Test
    fun unpad_roundtrip_all_sizes() {
        for (size in listOf(1, 7, 15, 16, 17, 31, 32, 33, 100, 250, 500, 1000)) {
            val data = ByteArray(size) { (it xor 0x5A).toByte() }
            val padded = MessagePadding.pad(data)
            val unpadded = MessagePadding.unpad(padded)
            assertContentEquals(data, unpadded, "Failed for size=$size")
        }
    }

    @Test
    fun pad_oversize_returns_input() {
        val data = ByteArray(2000)
        val padded = MessagePadding.pad(data)
        // No block >= 2001, returned without padding.
        assertEquals(2000, padded.size)
    }

    @Test
    fun unpad_non_block_size_passes_through() {
        val data = ByteArray(13) { it.toByte() }
        val out = MessagePadding.unpad(data)
        assertContentEquals(data, out)
    }

    @Test
    fun pad_does_not_corrupt_payload_bytes() {
        val data = byteArrayOf(0x01, 0x02, 0x03)
        val padded = MessagePadding.pad(data)
        // First 3 bytes identical.
        for (i in data.indices) assertEquals(data[i], padded[i])
        assertTrue(padded.size in MessagePadding_blockedSizes())
    }

    private fun MessagePadding_blockedSizes(): IntArray = intArrayOf(16, 32, 64, 128, 256, 512, 1024)
}
