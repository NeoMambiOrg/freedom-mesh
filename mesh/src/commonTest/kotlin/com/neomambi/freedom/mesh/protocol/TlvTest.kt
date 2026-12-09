// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class TlvTest {

    @Test
    fun tlv8_roundtrip_simple() {
        val entries = listOf(
            TlvEntry(0x01, "hello".encodeToByteArray()),
            TlvEntry(0x02, byteArrayOf(0xAA.toByte(), 0xBB.toByte())),
        )
        val encoded = Tlv.encode8(entries)
        val decoded = Tlv.decode8(encoded)
        assertEquals(entries, decoded)
    }

    @Test
    fun tlv8_chunks_large_values() {
        val value = ByteArray(600) { it.toByte() }
        val entries = listOf(TlvEntry(0x01, value))
        val encoded = Tlv.encode8(entries)
        // Encoded layout: 3 chunks (255 + 255 + 90) → 3 TLV-8 headers (2 bytes each) + 600 bytes payload.
        assertEquals(2 * 3 + 600, encoded.size)
        val decoded = Tlv.decode8(encoded)
        assertEquals(1, decoded.size)
        assertContentEquals(value, decoded.first().value)
    }

    @Test
    fun tlv16_roundtrip() {
        val big = ByteArray(40_000) { (it and 0xFF).toByte() }
        val entries = listOf(
            TlvEntry(0x01, "short".encodeToByteArray()),
            TlvEntry(0x02, big),
        )
        val encoded = Tlv.encode16(entries)
        val decoded = Tlv.decode16(encoded)
        assertEquals(entries, decoded)
    }

    @Test
    fun tlv32_roundtrip() {
        val huge = ByteArray(70_000) { it.toByte() } // > UInt16
        val entries = listOf(TlvEntry(0x04, huge))
        val encoded = Tlv.encode32(entries)
        val decoded = Tlv.decode32(encoded)
        assertEquals(1, decoded.size)
        assertContentEquals(huge, decoded.first().value)
    }

    @Test
    fun tlv8_rejects_truncated() {
        val truncated = byteArrayOf(0x01, 0x05, 'a'.code.toByte(), 'b'.code.toByte())
        assertFailsWith<IllegalArgumentException> { Tlv.decode8(truncated) }
    }
}
