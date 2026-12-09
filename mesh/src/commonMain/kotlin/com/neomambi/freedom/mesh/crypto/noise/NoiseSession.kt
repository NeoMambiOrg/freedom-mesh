// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.noise

import com.neomambi.freedom.mesh.crypto.KeyPair

/**
 * Noise session with a specific peer. Combines [HandshakeState] (XX handshake)
 * + [HandshakeState.TransportPair] (transport ciphers) + a queue of messages
 * waiting for the handshake to finish.
 *
 * Lifecycle:
 *  ```
 *  None ──initiate()──▶ Initiating ──process(msg2)──▶ Established
 *   │                                     │
 *   │                                     └──error──▶ Failed
 *   │
 *   └──process(msg1)──▶ Responding ──process(msg3)──▶ Established
 *                            │
 *                            └──error──▶ Failed
 *  ```
 *
 * While the session is `Initiating`/`Responding`, the caller can queue messages
 * that are sent encrypted as soon as the session is established.
 */
class NoiseSession(private val localStatic: KeyPair) {

    private sealed interface State {
        data object None : State
        data class Initiating(
            val handshake: HandshakeState,
            val pending: MutableList<ByteArray>,
        ) : State
        data class Responding(
            val handshake: HandshakeState,
            val pending: MutableList<ByteArray>,
        ) : State
        data class Established(
            val transport: HandshakeState.TransportPair,
            val remoteStaticPub: ByteArray,
            val handshakeHash: ByteArray,
        ) : State
        data class Failed(val reason: String) : State
    }

    private var state: State = State.None

    val isEstablished: Boolean get() = state is State.Established
    val isHandshaking: Boolean get() = state is State.Initiating || state is State.Responding
    val isInitiating: Boolean get() = state is State.Initiating
    val isResponding: Boolean get() = state is State.Responding
    val isNone: Boolean get() = state is State.None
    val hasFailed: Boolean get() = state is State.Failed
    val failureReason: String? get() = (state as? State.Failed)?.reason
    val remoteStaticPublicKey: ByteArray? get() = (state as? State.Established)?.remoteStaticPub
    val handshakeHash: ByteArray? get() = (state as? State.Established)?.handshakeHash

    /**
     * Starts the handshake as **initiator**. Returns the first NOISE_HANDSHAKE
     * frame (msg 1: -> e) to send to the peer.
     */
    fun initiate(): ByteArray {
        require(state is State.None) { "Session not in None state (was $state)" }
        return try {
            val handshake = HandshakeState.initiator(localStatic)
            val result = handshake.writeMessage(ByteArray(0))
            state = State.Initiating(handshake, mutableListOf())
            result.message
        } catch (e: Throwable) {
            state = State.Failed("initiate failed: ${e.message}")
            throw e
        }
    }

    /**
     * Processes a received NOISE_HANDSHAKE message. Returns the next action:
     * continue the handshake with another frame, finish with or without outgoing
     * frames, or fail.
     */
    fun processHandshakeMessage(message: ByteArray): StepResult {
        return try {
            when (val s = state) {
                State.None -> handleAsResponder(message)
                is State.Initiating -> continueInitiator(s, message)
                is State.Responding -> continueResponder(s, message)
                is State.Established -> StepResult.Failed("already established")
                is State.Failed -> StepResult.Failed("session in failed state: ${s.reason}")
            }
        } catch (e: Throwable) {
            state = State.Failed(e.message ?: "handshake step error")
            StepResult.Failed(e.message ?: "handshake step error")
        }
    }

    private fun handleAsResponder(message: ByteArray): StepResult {
        val handshake = HandshakeState.responder(localStatic)
        handshake.readMessage(message)                 // process msg 1
        val outgoing = handshake.writeMessage(ByteArray(0)) // produce msg 2
        state = State.Responding(handshake, mutableListOf())
        return StepResult.Continue(outgoing.message)
    }

    private fun continueInitiator(s: State.Initiating, message: ByteArray): StepResult {
        s.handshake.readMessage(message)                       // msg 2
        val outgoing = s.handshake.writeMessage(ByteArray(0))  // msg 3 → transport
        val transport = outgoing.transport
            ?: error("Initiator: no transport pair after msg 3")
        val rs = outgoing.remoteStaticPublicKey
            ?: error("Initiator: no remote static after msg 3")
        val hash = outgoing.handshakeHash
            ?: error("Initiator: no handshake hash after msg 3")
        val pending = s.pending.toList()
        state = State.Established(transport, rs, hash)
        return StepResult.Established(
            outgoingHandshakeMessage = outgoing.message,
            pendingToFlush = pending,
        )
    }

    private fun continueResponder(s: State.Responding, message: ByteArray): StepResult {
        val result = s.handshake.readMessage(message)          // msg 3
        val transport = result.transport
            ?: error("Responder: no transport pair after msg 3")
        val rs = result.remoteStaticPublicKey
            ?: error("Responder: no remote static after msg 3")
        val hash = result.handshakeHash
            ?: error("Responder: no handshake hash after msg 3")
        val pending = s.pending.toList()
        state = State.Established(transport, rs, hash)
        return StepResult.Established(
            outgoingHandshakeMessage = null,
            pendingToFlush = pending,
        )
    }

    /**
     * Queues a payload to be sent encrypted as soon as the session is established.
     * Returns `true` if it was queued; `false` if the state does not allow queuing
     * (None, Established, Failed) — the caller must handle those states (encrypt
     * directly if Established, start a handshake if None, etc.).
     */
    fun queuePending(plaintext: ByteArray): Boolean = when (val s = state) {
        is State.Initiating -> { s.pending.add(plaintext.copyOf()); true }
        is State.Responding -> { s.pending.add(plaintext.copyOf()); true }
        else -> false
    }

    /** Empties the pending queue (only valid in handshake states). */
    fun drainPending(): List<ByteArray> = when (val s = state) {
        is State.Initiating -> s.pending.toList().also { s.pending.clear() }
        is State.Responding -> s.pending.toList().also { s.pending.clear() }
        else -> emptyList()
    }

    /** Encrypts with the established session's send cipher. */
    fun encrypt(plaintext: ByteArray, ad: ByteArray = ByteArray(0)): ByteArray {
        val est = state as? State.Established ?: error("Session not established")
        return est.transport.sendCipher.encryptWithAd(ad, plaintext)
    }

    /** Decrypts with the established session's receive cipher. */
    fun decrypt(ciphertext: ByteArray, ad: ByteArray = ByteArray(0)): ByteArray {
        val est = state as? State.Established ?: error("Session not established")
        return est.transport.receiveCipher.decryptWithAd(ad, ciphertext)
    }

    /** Result of processing a handshake message. */
    sealed interface StepResult {
        /** The handshake continues: send `outgoing` as NOISE_HANDSHAKE. */
        data class Continue(val outgoing: ByteArray) : StepResult
        /**
         * Handshake complete. If `outgoingHandshakeMessage != null` (the initiator
         * after msg 2), send it as NOISE_HANDSHAKE before any NOISE_ENCRYPTED. Then
         * encrypt and send every element of `pendingToFlush`.
         */
        data class Established(
            val outgoingHandshakeMessage: ByteArray?,
            val pendingToFlush: List<ByteArray>,
        ) : StepResult
        /** Error: the session is marked Failed. */
        data class Failed(val reason: String) : StepResult
    }
}
