// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import android.content.Context
import com.neomambi.freedom.mesh.FreedomMesh
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Android implementation using `ConnectivityManager.registerNetworkCallback`
 * filtered by `NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_VALIDATED`.
 *
 * Why VALIDATED: on Android, "having a network" ≠ "having usable internet". A
 * captive portal (hotel Wi-Fi before login) reports `INTERNET` but is not
 * validated. Allowing it would make the WSS connection to the relay time out
 * and the user would see "connecting" forever. Filtering on `VALIDATED`
 * avoids that.
 */
private class AndroidNetworkReachability(
    private val context: Context,
) : NetworkReachability {

    private val _hasInternet = MutableStateFlow(false)
    override val hasInternet: StateFlow<Boolean> = _hasInternet.asStateFlow()

    private val cm by lazy { context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager }
    private val activeNetworks = mutableSetOf<Network>()

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { recompute() }
        override fun onLost(network: Network) {
            synchronized(activeNetworks) { activeNetworks.remove(network) }
            recompute()
        }
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            val ok = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            synchronized(activeNetworks) {
                if (ok) activeNetworks.add(network) else activeNetworks.remove(network)
            }
            recompute()
        }
    }

    private fun recompute() {
        val any = synchronized(activeNetworks) { activeNetworks.isNotEmpty() }
        _hasInternet.value = any
    }

    override fun start() {
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        runCatching { cm.registerNetworkCallback(req, callback) }
        // Initial snapshot.
        val active = cm.activeNetwork
        val caps = active?.let { cm.getNetworkCapabilities(it) }
        val initial = caps != null &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        if (initial && active != null) {
            synchronized(activeNetworks) { activeNetworks.add(active) }
        }
        recompute()
    }

    override fun stop() {
        runCatching { cm.unregisterNetworkCallback(callback) }
        synchronized(activeNetworks) { activeNetworks.clear() }
        _hasInternet.value = false
    }
}

actual class NetworkReachabilityFactory {
    actual fun create(): NetworkReachability =
        AndroidNetworkReachability(FreedomMesh.context)
}
