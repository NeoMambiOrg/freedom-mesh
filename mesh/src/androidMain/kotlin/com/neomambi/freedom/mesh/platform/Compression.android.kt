// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import java.util.zip.Deflater
import java.util.zip.Inflater

actual object Compression {

    actual fun deflate(data: ByteArray): ByteArray {
        if (data.isEmpty()) return ByteArray(0)
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, /* nowrap = */ true)
        try {
            deflater.setInput(data)
            deflater.finish()
            val buffer = ByteArray(maxOf(data.size, 64))
            val output = ArrayList<Byte>(buffer.size)
            while (!deflater.finished()) {
                val n = deflater.deflate(buffer)
                if (n == 0) break
                for (i in 0 until n) output.add(buffer[i])
            }
            return output.toByteArray()
        } finally {
            deflater.end()
        }
    }

    actual fun inflate(data: ByteArray, expectedSize: Int): ByteArray {
        if (data.isEmpty()) return ByteArray(0)
        val inflater = Inflater(/* nowrap = */ true)
        try {
            inflater.setInput(data)
            val outBuffer = ByteArray(expectedSize.coerceAtLeast(64))
            var produced = 0
            val pieces = ArrayList<ByteArray>()
            while (!inflater.finished()) {
                val chunk = ByteArray(outBuffer.size)
                val n = inflater.inflate(chunk)
                if (n == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) break
                    if (inflater.finished()) break
                    break
                }
                produced += n
                pieces.add(chunk.copyOf(n))
                require(produced <= expectedSize * 50_000L) {
                    "Decompression bomb detected"
                }
            }
            val result = ByteArray(produced)
            var off = 0
            for (p in pieces) {
                p.copyInto(result, off)
                off += p.size
            }
            return result
        } finally {
            inflater.end()
        }
    }
}
