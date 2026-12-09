// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.usePinned
import platform.zlib.MAX_WBITS
import platform.zlib.Z_BUF_ERROR
import platform.zlib.Z_DEFAULT_COMPRESSION
import platform.zlib.Z_DEFAULT_STRATEGY
import platform.zlib.Z_DEFLATED
import platform.zlib.Z_FINISH
import platform.zlib.Z_NO_FLUSH
import platform.zlib.Z_OK
import platform.zlib.Z_STREAM_END
import platform.zlib.ZLIB_VERSION
import platform.zlib.deflate
import platform.zlib.deflateEnd
import platform.zlib.deflateInit2_
import platform.zlib.inflate
import platform.zlib.inflateEnd
import platform.zlib.inflateInit2_
import platform.zlib.z_stream

/**
 * Raw DEFLATE (RFC 1951, no zlib header) backed by the system libz, so iOS
 * devices interoperate with Android peers that compress payloads.
 */
@OptIn(ExperimentalForeignApi::class)
actual object Compression {

    /** Negative window bits select a raw stream without zlib header or checksum. */
    private const val RAW_WINDOW_BITS = -MAX_WBITS
    private const val MEM_LEVEL = 8
    private const val CHUNK = 16 * 1024

    actual fun deflate(data: ByteArray): ByteArray {
        if (data.isEmpty()) return ByteArray(0)
        return memScoped {
            val stream = alloc<z_stream>()
            val init = deflateInit2_(
                stream.ptr, Z_DEFAULT_COMPRESSION, Z_DEFLATED, RAW_WINDOW_BITS, MEM_LEVEL,
                Z_DEFAULT_STRATEGY, ZLIB_VERSION, sizeOf<z_stream>().convert(),
            )
            check(init == Z_OK) { "deflateInit2 failed: $init" }
            try {
                val output = ArrayList<ByteArray>()
                val chunk = ByteArray(CHUNK)
                data.usePinned { input ->
                    stream.next_in = input.addressOf(0).reinterpret<UByteVar>()
                    stream.avail_in = data.size.convert()
                    do {
                        val produced = chunk.usePinned { out ->
                            stream.next_out = out.addressOf(0).reinterpret<UByteVar>()
                            stream.avail_out = CHUNK.convert()
                            val rc = deflate(stream.ptr, Z_FINISH)
                            check(rc == Z_OK || rc == Z_STREAM_END || rc == Z_BUF_ERROR) { "deflate failed: $rc" }
                            CHUNK - stream.avail_out.toInt()
                        }
                        if (produced > 0) output.add(chunk.copyOf(produced))
                    } while (stream.avail_out.toInt() == 0)
                }
                concat(output)
            } finally {
                deflateEnd(stream.ptr)
            }
        }
    }

    actual fun inflate(data: ByteArray, expectedSize: Int): ByteArray {
        if (data.isEmpty()) return ByteArray(0)
        val limit = expectedSize.toLong() * 50_000L
        return memScoped {
            val stream = alloc<z_stream>()
            val init = inflateInit2_(stream.ptr, RAW_WINDOW_BITS, ZLIB_VERSION, sizeOf<z_stream>().convert())
            check(init == Z_OK) { "inflateInit2 failed: $init" }
            try {
                val output = ArrayList<ByteArray>()
                var total = 0L
                val chunk = ByteArray(maxOf(CHUNK, expectedSize.coerceAtMost(1 shl 20)))
                data.usePinned { input ->
                    stream.next_in = input.addressOf(0).reinterpret<UByteVar>()
                    stream.avail_in = data.size.convert()
                    var rc = Z_OK
                    do {
                        val produced = chunk.usePinned { out ->
                            stream.next_out = out.addressOf(0).reinterpret<UByteVar>()
                            stream.avail_out = chunk.size.convert()
                            rc = inflate(stream.ptr, Z_NO_FLUSH)
                            chunk.size - stream.avail_out.toInt()
                        }
                        if (produced > 0) {
                            total += produced
                            require(total <= limit) { "Decompression bomb detected" }
                            output.add(chunk.copyOf(produced))
                        }
                        // Stop at the end of the stream, or when no progress is possible.
                        if (rc != Z_OK) break
                    } while (stream.avail_in.toInt() > 0 || stream.avail_out.toInt() == 0)
                    check(rc == Z_STREAM_END || rc == Z_OK || rc == Z_BUF_ERROR) { "inflate failed: $rc" }
                }
                concat(output)
            } finally {
                inflateEnd(stream.ptr)
            }
        }
    }

    private fun concat(parts: List<ByteArray>): ByteArray {
        val result = ByteArray(parts.sumOf { it.size })
        var offset = 0
        for (part in parts) {
            part.copyInto(result, offset)
            offset += part.size
        }
        return result
    }
}
