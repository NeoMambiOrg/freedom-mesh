// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

/**
 * Time source. Wall clock for packet timestamps, monotonic for internal
 * timeouts (unaffected if the user changes the system time).
 */
expect object Clock {
    /** UTC milliseconds since the epoch. Used for [BitchatPacket] timestamps. */
    fun nowMillis(): Long

    /** Monotonic nanoseconds. Used for timeouts and durations. */
    fun monotonicNanos(): Long
}
