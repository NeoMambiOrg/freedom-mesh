// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

/**
 * [BitchatPacket] header flags. Combined with OR.
 */
object PacketFlags {
    const val HAS_RECIPIENT: Byte = 0x01
    const val HAS_SIGNATURE: Byte = 0x02
    const val IS_COMPRESSED: Byte = 0x04
    const val HAS_ROUTE: Byte = 0x08

    fun isSet(flags: Byte, flag: Byte): Boolean = (flags.toInt() and flag.toInt()) != 0
    fun set(flags: Byte, flag: Byte): Byte = (flags.toInt() or flag.toInt()).toByte()
    fun clear(flags: Byte, flag: Byte): Byte = (flags.toInt() and flag.toInt().inv()).toByte()
}
