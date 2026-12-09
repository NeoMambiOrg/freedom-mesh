// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package com.neomambi.freedom.mesh.platform

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import platform.Network.nw_path_get_status
import platform.Network.nw_path_monitor_cancel
import platform.Network.nw_path_monitor_create
import platform.Network.nw_path_monitor_set_queue
import platform.Network.nw_path_monitor_set_update_handler
import platform.Network.nw_path_monitor_start
import platform.Network.nw_path_monitor_t
import platform.Network.nw_path_status_satisfied
import platform.darwin.dispatch_get_main_queue

/**
 * iOS uses `NWPathMonitor` (Network.framework). `nw_path_status_satisfied`
 * means the OS believes there is a usable route. It does not detect captive
 * portals before login but, unlike Android, iOS handles captive portals at
 * system level (automatic popup), so in practice this filter is enough.
 */
private class IosNetworkReachability : NetworkReachability {

    private val _hasInternet = MutableStateFlow(false)
    override val hasInternet: StateFlow<Boolean> = _hasInternet.asStateFlow()

    // NWPathMonitor delivers callbacks on the queue we give it. The callbacks are
    // trivial (read the status + update a MutableStateFlow); running them on the
    // main queue is safe and sidesteps the K/N binding issue where
    // dispatch_queue_create returns a CPointer that does not convert to the
    // NSObject? expected by nw_path_monitor_set_queue.
    private var monitor: nw_path_monitor_t? = null

    override fun start() {
        if (monitor != null) return
        val m = nw_path_monitor_create()
        nw_path_monitor_set_queue(m, dispatch_get_main_queue())
        nw_path_monitor_set_update_handler(m) { path ->
            val ok = nw_path_get_status(path) == nw_path_status_satisfied
            _hasInternet.value = ok
        }
        nw_path_monitor_start(m)
        monitor = m
    }

    override fun stop() {
        monitor?.let { nw_path_monitor_cancel(it) }
        monitor = null
        _hasInternet.value = false
    }
}

actual class NetworkReachabilityFactory {
    actual fun create(): NetworkReachability = IosNetworkReachability()
}
