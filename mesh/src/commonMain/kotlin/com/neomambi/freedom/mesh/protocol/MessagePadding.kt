// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider

/**
 * PKCS#7-style padding to 2^k blocks, to hinder traffic analysis.
 *
 *  Chosen size = smallest block >= payload.size + 1
 *  Allowed blocks: 16, 32, 64, 128, 256, 512, 1024
 *  The last byte = number of padding bytes (including itself).
 *  The rest of the padding = random bytes (indistinguishable from ciphertext).
 */
object MessagePadding {

    private val BLOCKS = intArrayOf(16, 32, 64, 128, 256, 512, 1024)

    fun pad(data: ByteArray): ByteArray {
        val needed = data.size + 1
        val target = BLOCKS.firstOrNull { it >= needed }
            ?: return data // payload too large, no padding
        val padLen = target - data.size
        val out = ByteArray(target)
        data.copyInto(out, 0)
        if (padLen > 1) {
            val random = PrimitivesProvider.secureRandom(padLen - 1)
            random.copyInto(out, data.size, 0, padLen - 1)
        }
        out[target - 1] = padLen.toByte()
        return out
    }

    fun unpad(data: ByteArray): ByteArray {
        if (data.isEmpty()) return data
        if (data.size !in BLOCKS) return data // no padding applied
        val padLen = data[data.size - 1].toInt() and 0xFF
        if (padLen <= 0 || padLen > data.size) return data
        return data.copyOfRange(0, data.size - padLen)
    }
}
