// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto

/**
 * HKDF-SHA-256 (RFC 5869). Pure implementation on top of [PrimitivesProvider.hmacSha256].
 *
 * - [extract] applies HMAC(salt, ikm) → PRK (32 bytes).
 * - [expand] expands the PRK with `info` up to `length` bytes (≤ 8160).
 * - [deriveKey] = extract + expand in one step.
 */
object Hkdf {

    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray =
        PrimitivesProvider.hmacSha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)

    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "HKDF length out of range: $length" }
        val n = (length + 31) / 32
        val output = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0
        for (i in 1..n) {
            val concat = ByteArray(previous.size + info.size + 1)
            previous.copyInto(concat, 0)
            info.copyInto(concat, previous.size)
            concat[concat.size - 1] = i.toByte()
            previous = PrimitivesProvider.hmacSha256(prk, concat)
            val take = minOf(32, length - offset)
            previous.copyInto(output, offset, 0, take)
            offset += take
        }
        return output
    }

    fun deriveKey(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray =
        expand(extract(salt, ikm), info, length)
}
