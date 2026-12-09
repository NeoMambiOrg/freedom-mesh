// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import kotlinx.coroutines.flow.StateFlow

/**
 * Reactive internet connectivity state of the device.
 *
 * `true` means the OS reports an active route to the internet (Wi-Fi/cellular
 * with NET_CAPABILITY_INTERNET on Android, NWPath.satisfied on iOS). It does
 * NOT guarantee the relay is reachable: see RelayClient.state for that.
 */
interface NetworkReachability {
    val hasInternet: StateFlow<Boolean>
    fun start()
    fun stop()
}

expect class NetworkReachabilityFactory() {
    fun create(): NetworkReachability
}
