// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.relay

/**
 * Relay client state, observable by the UI.
 *
 * Valid transitions:
 *   Disabled ──setEnabled(true)──▶ Idle
 *   Idle / Error ──onInternet──▶ Connecting
 *   Connecting ──onHelloOk──▶ Authenticating
 *   Authenticating ──onRegisteredOk──▶ Connected(pendingCount)
 *   Connected ──onSocketClose──▶ Connecting (back-off)
 *   any ──setEnabled(false)──▶ Disabled
 *   any ──onInternetLost──▶ NoInternet
 */
sealed class RelayState {
    /** Feature disabled by the user. */
    object Disabled : RelayState()

    /** Feature enabled but no internet. */
    object NoInternet : RelayState()

    /** Internet OK, waiting to reconnect (back-off or first attempt). */
    object Idle : RelayState()

    /** Opening the TCP/TLS/WS socket. */
    object Connecting : RelayState()

    /** Socket open, waiting for HELLO or performing REGISTER. */
    object Authenticating : RelayState()

    /** Live session; the server accepted REGISTER. */
    data class Connected(val pendingCount: Int) : RelayState()

    /** Transient error; in back-off waiting to retry. */
    data class Error(val message: String) : RelayState()
}
