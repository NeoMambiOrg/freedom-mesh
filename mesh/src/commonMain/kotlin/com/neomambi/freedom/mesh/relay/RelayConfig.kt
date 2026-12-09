// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.relay

/**
 * Configuration of the internet relay client.
 *
 * The SDK ships no default relay: every application decides which relay
 * operator it trusts and passes its endpoint here.
 *
 *  - [host], [port], [path]: the WebSocket endpoint.
 *  - [secure]: `true` uses `wss://`. For a local development server without
 *    TLS, set it to `false` and `host` to `127.0.0.1`.
 *  - [protocolVersion]: the byte the server sends in HELLO. The client
 *    rejects the session if it does not match.
 *  - [pingIntervalSeconds]: how often the client sends PING. The server
 *    answers PONG; if no PONG arrives within [pongTimeoutSeconds] the client
 *    closes the socket and reconnects.
 *  - [reconnectInitialDelayMs], [reconnectMaxDelayMs]: exponential back-off
 *    bounds between reconnection attempts.
 */
data class RelayConfig(
    val host: String,
    val port: Int = 443,
    val path: String = "/v1/relay",
    val secure: Boolean = true,
    val protocolVersion: Byte = 1,
    val pingIntervalSeconds: Long = 45,
    val pongTimeoutSeconds: Long = 30,
    val reconnectInitialDelayMs: Long = 1_000,
    val reconnectMaxDelayMs: Long = 30_000,
) {
    init {
        require(host.isNotBlank()) { "RelayConfig.host must not be blank" }
    }
}
