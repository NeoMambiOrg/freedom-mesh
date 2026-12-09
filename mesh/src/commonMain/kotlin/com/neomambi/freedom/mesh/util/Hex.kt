// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.util

private val HEX_CHARS = "0123456789abcdef".toCharArray()

fun ByteArray.toHexString(): String {
    val result = CharArray(size * 2)
    var idx = 0
    for (b in this) {
        val v = b.toInt() and 0xFF
        result[idx++] = HEX_CHARS[v ushr 4]
        result[idx++] = HEX_CHARS[v and 0x0F]
    }
    return result.concatToString()
}

fun String.hexToByteArray(): ByteArray {
    require(length % 2 == 0) { "Hex string must have even length" }
    return ByteArray(length / 2) { i ->
        val hi = digit(this[i * 2])
        val lo = digit(this[i * 2 + 1])
        ((hi shl 4) or lo).toByte()
    }
}

private fun digit(c: Char): Int = when (c) {
    in '0'..'9' -> c - '0'
    in 'a'..'f' -> c - 'a' + 10
    in 'A'..'F' -> c - 'A' + 10
    else -> error("Invalid hex digit: '$c'")
}
