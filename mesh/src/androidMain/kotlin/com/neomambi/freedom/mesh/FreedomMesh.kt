// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh

import android.content.Context
import kotlin.concurrent.Volatile

/**
 * Android entry point of the SDK.
 *
 * Call [init] once, typically from `Application.onCreate()` or before the
 * first use of any BLE driver, secure storage or reachability monitor. iOS
 * needs no initialisation.
 */
object FreedomMesh {
    @Volatile
    private var appContext: Context? = null

    /** Stores the application context used by the Android implementations. */
    fun init(context: Context) {
        appContext = context.applicationContext
    }

    internal val context: Context
        get() = appContext ?: error(
            "FreedomMesh is not initialised. Call FreedomMesh.init(context) before using the SDK."
        )
}
