// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import kotlin.concurrent.Volatile

/** Severity of a log line emitted by the SDK. */
enum class LogLevel { VERBOSE, DEBUG, INFO, WARN, ERROR }

/**
 * Destination for SDK log lines. Install your own with [Logger.sink] to route
 * them to a file, a crash reporter or nowhere at all.
 */
fun interface LogSink {
    fun log(level: LogLevel, tag: String, message: String, throwable: Throwable?)
}

/**
 * Logging facade used across the SDK. By default lines go to the platform log
 * (logcat on Android, NSLog on iOS). Set [sink] to change that, or [minLevel]
 * to drop noisy levels.
 */
object Logger {
    /** Where log lines go. Defaults to the platform log. */
    @Volatile
    var sink: LogSink = platformLogSink()

    /** Lines below this level are discarded before they reach [sink]. */
    @Volatile
    var minLevel: LogLevel = LogLevel.VERBOSE

    fun verbose(tag: String, message: String, throwable: Throwable? = null) = emit(LogLevel.VERBOSE, tag, message, throwable)
    fun debug(tag: String, message: String, throwable: Throwable? = null) = emit(LogLevel.DEBUG, tag, message, throwable)
    fun info(tag: String, message: String, throwable: Throwable? = null) = emit(LogLevel.INFO, tag, message, throwable)
    fun warn(tag: String, message: String, throwable: Throwable? = null) = emit(LogLevel.WARN, tag, message, throwable)
    fun error(tag: String, message: String, throwable: Throwable? = null) = emit(LogLevel.ERROR, tag, message, throwable)

    private fun emit(level: LogLevel, tag: String, message: String, throwable: Throwable?) {
        if (level.ordinal < minLevel.ordinal) return
        sink.log(level, tag, message, throwable)
    }
}

/** The platform's default log destination. */
internal expect fun platformLogSink(): LogSink
