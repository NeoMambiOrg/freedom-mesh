// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

@file:OptIn(ExperimentalForeignApi::class)

package com.neomambi.freedom.mesh.ble

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.usePinned
import platform.CoreBluetooth.CBUUID
import platform.Foundation.NSData
import platform.Foundation.create
import platform.darwin.NSUInteger
import platform.posix.memcpy

/**
 * Interop conversions between `NSData` (CoreBluetooth) and `ByteArray` (Kotlin).
 * Copies are always deep — buffers are never shared between runtimes.
 */
internal fun ByteArray.toNSData(): NSData {
    if (isEmpty()) return NSData()
    return this.usePinned { pinned ->
        NSData.create(
            bytes = pinned.addressOf(0),
            length = this.size.convert<NSUInteger>(),
        )
    }
}

internal fun NSData.toByteArray(): ByteArray {
    val length = this.length.toInt()
    if (length == 0) return ByteArray(0)
    val out = ByteArray(length)
    out.usePinned { pinned ->
        memcpy(pinned.addressOf(0), this.bytes, this.length)
    }
    return out
}

/** Creates a `CBUUID` from a canonical string such as "6e400001-b5a3-...". */
internal fun cbUuidOf(text: String): CBUUID = CBUUID.UUIDWithString(text)

/** Case-insensitive equality of UUID strings. */
internal fun CBUUID.equalsString(text: String): Boolean =
    this.UUIDString.lowercase() == text.lowercase()
