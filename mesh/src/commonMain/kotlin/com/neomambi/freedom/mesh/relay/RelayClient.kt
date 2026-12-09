// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.relay

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider
import com.neomambi.freedom.mesh.platform.Logger
import com.neomambi.freedom.mesh.platform.NetworkReachability
import com.neomambi.freedom.mesh.util.toHexString
import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.http.takeFrom
import io.ktor.websocket.CloseReason
import io.ktor.websocket.DefaultWebSocketSession
import io.ktor.websocket.Frame
import io.ktor.websocket.close
import io.ktor.websocket.readBytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.cancellation.CancellationException

/**
 * Internet relay client. Keeps a WSS session open while the feature is
 * enabled AND there is internet. Reconnects with exponential back-off if the
 * session drops.
 *
 * Lifecycle:
 *
 *  1. [start] enables the client. If there is internet, it launches the
 *     reconnect loop.
 *  2. Each iteration: open the WebSocket, wait for HELLO, sign REGISTER, wait
 *     for REGISTERED. On success → Connected. On failure → back-off.
 *  3. While Connected: reads server frames (DELIVER, ERROR, PING) and emits
 *     them on [incoming]. The upper layer can send through [send].
 *  4. If internet is lost → NoInternet, suspended until it returns.
 *  5. [stop] closes any session and enters Disabled.
 *
 * The client NEVER decrypts payloads — it only forwards them.
 */
class RelayClient(
    private val config: RelayConfig,
    private val httpClient: HttpClient,
    private val reachability: NetworkReachability,
    private val signingSeedProvider: () -> ByteArray?,
    private val signingPubProvider: () -> ByteArray?,
    private val scope: CoroutineScope,
) {

    private val _state = MutableStateFlow<RelayState>(RelayState.Disabled)
    val state: StateFlow<RelayState> = _state.asStateFlow()

    private val _incoming = MutableSharedFlow<RelayInbound>(extraBufferCapacity = 256)
    val incoming: SharedFlow<RelayInbound> = _incoming.asSharedFlow()

    private var supervisorJob: Job? = null
    private var session: DefaultWebSocketSession? = null
    private val sendChannel = Channel<ByteArray>(capacity = 64)
    private var enabled: Boolean = false

    /** Local cache of our own fingerprint, derived from the signing public key. */
    private var myFingerprint: ByteArray? = null

    /** Enables the relay. Non-blocking — the connection is established asynchronously. */
    fun start() {
        if (enabled) return
        enabled = true
        Logger.info(TAG, "start")
        supervisorJob = scope.launch { supervisor() }
    }

    /** Disables the relay. Closes the active session. */
    fun stop() {
        if (!enabled) return
        enabled = false
        Logger.info(TAG, "stop")
        scope.launch {
            supervisorJob?.cancelAndJoin()
            closeSession("disabled")
            _state.value = RelayState.Disabled
        }
    }

    /**
     * Sends a payload to the recipient identified by its fingerprint (16 bytes).
     * The payload is opaque to the server.
     *
     * @return true if the frame was queued for sending; false if the session is
     * not Connected.
     */
    suspend fun send(dstFingerprint: ByteArray, msgId: ByteArray, payload: ByteArray): Boolean {
        require(dstFingerprint.size == 16) { "fingerprint must be 16 bytes" }
        require(msgId.size == 16) { "msgId must be 16 bytes" }
        if (_state.value !is RelayState.Connected) return false
        val body = RelayFrames.encodeSend(dstFingerprint, msgId, payload)
        val frame = RelayFrames.encode(RelayFrames.TYPE_SEND, body)
        return runCatching { sendChannel.send(frame); true }.getOrDefault(false)
    }

    /** Sends a mailbox ACK. Best effort; if the connection drops it is redelivered. */
    suspend fun ack(msgId: ByteArray) {
        if (_state.value !is RelayState.Connected) return
        val body = RelayFrames.encodeAck(msgId)
        val frame = RelayFrames.encode(RelayFrames.TYPE_ACK, body)
        runCatching { sendChannel.send(frame) }
    }

    // --------- Internals ---------

    private suspend fun supervisor() {
        var delayMs = config.reconnectInitialDelayMs
        while (scope.isActive && enabled) {
            // Wait for internet.
            if (!reachability.hasInternet.value) {
                _state.value = RelayState.NoInternet
                // `first` suspends until internet returns and then completes. This used to be
                // a `collect` with `return@collect`, which only leaves the lambda: collecting
                // a StateFlow never ends, so after the first network outage the supervisor
                // hung here and the relay did not reconnect until the app restarted.
                reachability.hasInternet.first { it }
                if (!enabled) return
            }
            _state.value = RelayState.Connecting
            val ok = runCatching { runSession() }.getOrElse {
                if (it is CancellationException) throw it
                Logger.warn(TAG, "session error: ${it.message}")
                false
            }
            if (!enabled) return
            if (ok) {
                // reset back-off after a clean disconnect
                delayMs = config.reconnectInitialDelayMs
            } else {
                _state.value = RelayState.Error("disconnected")
                delay(delayMs)
                delayMs = (delayMs * 2).coerceAtMost(config.reconnectMaxDelayMs)
            }
        }
    }

    /**
     * One full session: connect → HELLO → REGISTER → loop → close.
     * Returns true if the session reached Connected before closing (to reset the
     * back-off); false if it failed earlier.
     */
    private suspend fun runSession(): Boolean {
        val signingSeed = signingSeedProvider()
            ?: run { _state.value = RelayState.Error("no_identity"); return false }
        val signingPub = signingPubProvider()
            ?: run { _state.value = RelayState.Error("no_identity"); return false }
        val fingerprint = PrimitivesProvider.sha256(signingPub).copyOf(16)
        myFingerprint = fingerprint

        // Open WSS.
        val sess: DefaultWebSocketSession = httpClient.webSocketSession(block = buildReq())
        session = sess
        try {
            _state.value = RelayState.Authenticating

            // 1. Wait for HELLO (timeout 15 s).
            val hello = withTimeoutOrNull(15_000) { readBinaryFrame(sess) }
                ?: run { _state.value = RelayState.Error("hello_timeout"); return false }
            val helloDecoded = RelayFrames.decode(hello) ?: return false
            if (helloDecoded.type != RelayFrames.TYPE_HELLO) {
                Logger.warn(TAG, "expected HELLO, got ${helloDecoded.type}")
                return false
            }
            val helloBody = RelayFrames.parseHello(helloDecoded.body) ?: return false
            if (helloBody.version != config.protocolVersion) {
                Logger.warn(TAG, "unsupported relay version ${helloBody.version}")
                return false
            }

            // 2. Sign and send REGISTER.
            val clientTs = nowMs()
            val msg = RelayFrames.buildSignMessage(helloBody.nonce, clientTs, fingerprint)
            val sig = PrimitivesProvider.ed25519Sign(msg, signingSeed)
            val regBody = RelayFrames.encodeRegister(signingPub, fingerprint, clientTs, sig)
            sess.send(Frame.Binary(true, RelayFrames.encode(RelayFrames.TYPE_REGISTER, regBody)))

            // 3. Wait for REGISTERED (timeout 10 s).
            val ack = withTimeoutOrNull(10_000) { readBinaryFrame(sess) }
                ?: run { _state.value = RelayState.Error("register_timeout"); return false }
            val ackDecoded = RelayFrames.decode(ack) ?: return false
            when (ackDecoded.type) {
                RelayFrames.TYPE_REGISTERED -> {
                    val parsed = RelayFrames.parseRegistered(ackDecoded.body) ?: return false
                    _state.value = RelayState.Connected(parsed.pendingCount)
                    Logger.info(TAG, "connected, pending=${parsed.pendingCount}")
                }
                RelayFrames.TYPE_ERROR -> {
                    val err = RelayFrames.parseError(ackDecoded.body)
                    _state.value = RelayState.Error("register_${err?.code}_${err?.message}")
                    return false
                }
                else -> {
                    _state.value = RelayState.Error("unexpected_frame_${ackDecoded.type}")
                    return false
                }
            }

            // 4. Loop principal: writer + reader.
            val writerJob = scope.launch { writerLoop(sess) }
            try {
                readerLoop(sess)
            } finally {
                writerJob.cancel()
            }
            return true
        } finally {
            session = null
            runCatching { sess.close(CloseReason(CloseReason.Codes.NORMAL, "client done")) }
        }
    }

    private suspend fun writerLoop(sess: DefaultWebSocketSession) {
        // The client does NOT emit PING (0x07): per the relay protocol, PING is
        // server→client; the client only answers with PONG (0x08) when it receives a
        // PING (done in `readerLoop`). Liveness is managed by the server (45 s ping,
        // 30 s timeout).
        //
        // Runtime guard: only REGISTER, SEND, ACK and PONG may go out. Any other type
        // sent by mistake makes the server silently close the session — it happened
        // with PING and must not happen again.
        while (scope.isActive) {
            val frame = sendChannel.receive()
            if (frame.isEmpty()) continue
            val type = frame[0]
            if (type !in ALLOWED_CLIENT_FRAME_TYPES) {
                Logger.warn(TAG, "writer blocked disallowed frame type=$type (only REGISTER|SEND|ACK|PONG)")
                continue
            }
            sess.send(Frame.Binary(true, frame))
        }
    }

    private companion object {
        const val TAG = "RelayClient"
        val ALLOWED_CLIENT_FRAME_TYPES = setOf(
            RelayFrames.TYPE_REGISTER,
            RelayFrames.TYPE_SEND,
            RelayFrames.TYPE_ACK,
            RelayFrames.TYPE_PONG,
        )
    }

    private suspend fun readerLoop(sess: DefaultWebSocketSession) {
        for (raw in sess.incoming) {
            if (raw !is Frame.Binary) {
                Logger.warn(TAG, "readerLoop: non-binary frame received (${raw::class.simpleName})")
                continue
            }
            val bytes = raw.readBytes()
            val decoded = RelayFrames.decode(bytes) ?: run {
                Logger.warn(TAG, "readerLoop: frame decode failed (${bytes.size}B head=${bytes.take(8).toByteArray().toHexString()})")
                continue
            }
            // Trace EVERY incoming frame to correlate with the server.
            // If this line never appears, the server is not delivering anything.
            Logger.info(
                TAG,
                "readerLoop frame type=0x${decoded.type.toUByte().toString(16).padStart(2, '0')} bodyLen=${decoded.body.size}",
            )
            when (decoded.type) {
                RelayFrames.TYPE_DELIVER -> {
                    val d = RelayFrames.parseDeliver(decoded.body) ?: run {
                        Logger.warn(TAG, "DELIVER parse failed (bodyLen=${decoded.body.size})")
                        continue
                    }
                    Logger.info(
                        TAG,
                        "DELIVER src=${d.src.toHexString().take(16)}… " +
                            "msg_id=${d.msgId.toHexString().take(16)}… payload=${d.payload.size}B",
                    )
                    _incoming.tryEmit(RelayInbound(d.src, d.msgId, d.serverRecvTsMs, d.payload))
                }
                RelayFrames.TYPE_ERROR -> {
                    val err = RelayFrames.parseError(decoded.body)
                    Logger.warn(TAG, "server error: ${err?.code} ${err?.message}")
                    if (err?.code == 6) {
                        // rate limited — back off without dropping the socket
                        delay(2_000)
                    }
                }
                RelayFrames.TYPE_PONG -> { /* heartbeat ok */ }
                RelayFrames.TYPE_PING -> {
                    // explicit server PING → answer PONG immediately
                    runCatching {
                        sess.send(Frame.Binary(true, RelayFrames.encode(RelayFrames.TYPE_PONG, ByteArray(0))))
                    }
                }
                else -> {
                    Logger.warn(TAG, "unexpected frame type ${decoded.type}")
                }
            }
        }
        Logger.info(TAG, "readerLoop: sess.incoming closed")
    }

    private suspend fun readBinaryFrame(sess: DefaultWebSocketSession): ByteArray? {
        while (true) {
            val frame = sess.incoming.receiveCatching().getOrNull() ?: return null
            if (frame is Frame.Binary) return frame.readBytes()
        }
    }

    private suspend fun closeSession(reason: String) {
        session?.let {
            runCatching { it.close(CloseReason(CloseReason.Codes.NORMAL, reason)) }
        }
    }

    private fun buildReq(): HttpRequestBuilder.() -> Unit = {
        val scheme = if (config.secure) "wss" else "ws"
        url.takeFrom("$scheme://${config.host}:${config.port}${config.path}")
    }

    private fun nowMs(): Long = com.neomambi.freedom.mesh.platform.Clock.nowMillis()

}

/** Message received from the relay, ready to inject into MeshService. */
data class RelayInbound(
    val srcFingerprint: ByteArray,
    val msgId: ByteArray,
    val serverRecvTsMs: Long,
    val payload: ByteArray,
)
