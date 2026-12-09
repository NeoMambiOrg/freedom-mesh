// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

actual object Clock {
    actual fun nowMillis(): Long = System.currentTimeMillis()
    actual fun monotonicNanos(): Long = System.nanoTime()
}
