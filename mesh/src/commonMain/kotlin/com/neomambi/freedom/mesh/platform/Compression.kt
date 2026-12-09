// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

/**
 * Raw DEFLATE (no zlib header) — RFC 1951.
 * Per-platform implementation: java.util.zip on Android, zlib on iOS.
 */
expect object Compression {
    /** Compresses [data] with raw DEFLATE. Returns the compressed bytes. */
    fun deflate(data: ByteArray): ByteArray

    /**
     * Decompresses [data] produced by [deflate].
     * @param expectedSize expected size of the original payload; used as a buffer
     *                     hint and as a zip-bomb limit.
     */
    fun inflate(data: ByteArray, expectedSize: Int): ByteArray
}
