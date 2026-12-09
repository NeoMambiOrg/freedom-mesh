// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import platform.Foundation.NSLog

internal actual fun platformLogSink(): LogSink = LogSink { level, tag, message, throwable ->
    val suffix = throwable?.let { " · ${it.message}" } ?: ""
    NSLog("[${level.name.first()}/$tag] $message$suffix")
}
