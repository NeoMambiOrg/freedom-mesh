// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import platform.Foundation.NSDate
import platform.Foundation.timeIntervalSince1970
import kotlin.time.TimeSource

actual object Clock {
    private val mark = TimeSource.Monotonic.markNow()

    actual fun nowMillis(): Long = (NSDate().timeIntervalSince1970 * 1000.0).toLong()

    actual fun monotonicNanos(): Long = mark.elapsedNow().inWholeNanoseconds
}
