// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.noise

import com.neomambi.freedom.mesh.crypto.KeyPair
import com.neomambi.freedom.mesh.crypto.NoisePrimitives

/**
 * `HandshakeState` for the **Noise_XX_25519_ChaChaPoly_SHA256** pattern.
 *
 * XX (3 messages, mutually authenticated, full forward secrecy):
 * ```
 * -> e
 * <- e, ee, s, es
 * -> s, se
 * ```
 *
 *  - `e` / `s`: our own ephemeral / static keys.
 *  - `re` / `rs`: the peer's ephemeral / static keys.
 *  - `ee` = DH(e, re); `es` = DH(initiator.e, responder.s); `se` = DH(initiator.s, responder.e).
 *
 * Usage:
 *  ```
 *  val alice = HandshakeState.initiator(localStatic = aliceKeys)
 *  val bob   = HandshakeState.responder(localStatic = bobKeys)
 *
 *  val msg1 = alice.writeMessage(ByteArray(0))                 // -> e
 *  bob.readMessage(msg1.message)                                // (no payload)
 *  val msg2 = bob.writeMessage(ByteArray(0))                   // <- e,ee,s,es
 *  alice.readMessage(msg2.message)
 *  val msg3 = alice.writeMessage(ByteArray(0))                 // -> s,se
 *  bob.readMessage(msg3.message)
 *
 *  // msg3.transport != null for the initiator after the final WRITE.
 *  // bob.readMessage(msg3).transport != null after the final READ.
 *  ```
 */
class HandshakeState private constructor(
    val isInitiator: Boolean,
    private val symmetric: SymmetricState,
    private val localStatic: KeyPair,
) {

    private var localEphemeral: KeyPair? = null
    private var remoteEphemeral: ByteArray? = null
    private var remoteStatic: ByteArray? = null

    /** Queue of pending per-message patterns. */
    private val messagePatterns: ArrayDeque<List<Token>> = ArrayDeque(XX_PATTERN)

    /** True once the handshake is finished (no messages left to write/read). */
    val isFinished: Boolean get() = messagePatterns.isEmpty()

    /** Final handshake hash — used by some profiles for channel binding. */
    fun handshakeHash(): ByteArray = symmetric.handshakeHash()

    /** The peer's static public key once received (null until it arrives). */
    fun remoteStaticPublicKey(): ByteArray? = remoteStatic?.copyOf()

    /**
     * Processes the next **write** turn of the pattern. [payload] is encrypted with
     * the AEAD if a key is already available; otherwise it is appended in
     * plaintext. Returns the message bytes and, if it was the last message of the
     * pattern, the transport CipherState pair as well.
     */
    fun writeMessage(payload: ByteArray): MessageResult {
        check(!isFinished) { "Handshake already complete; use transport CipherStates" }
        val pattern = messagePatterns.removeFirst()
        val parts = ArrayList<ByteArray>()

        for (token in pattern) {
            when (token) {
                Token.E -> {
                    check(localEphemeral == null) { "E token: ephemeral already set" }
                    val kp = NoisePrimitives.x25519GenerateKeyPair()
                    localEphemeral = kp
                    parts += kp.publicKey
                    symmetric.mixHash(kp.publicKey)
                }
                Token.S -> {
                    val ct = symmetric.encryptAndHash(localStatic.publicKey)
                    parts += ct
                }
                Token.EE -> mixDh(local = localEphemeral!!.privateKey, peerPub = remoteEphemeral!!)
                Token.ES -> {
                    val (priv, peerPub) = if (isInitiator) {
                        localEphemeral!!.privateKey to remoteStatic!!
                    } else {
                        localStatic.privateKey to remoteEphemeral!!
                    }
                    mixDh(priv, peerPub)
                }
                Token.SE -> {
                    val (priv, peerPub) = if (isInitiator) {
                        localStatic.privateKey to remoteEphemeral!!
                    } else {
                        localEphemeral!!.privateKey to remoteStatic!!
                    }
                    mixDh(priv, peerPub)
                }
                Token.SS -> mixDh(local = localStatic.privateKey, peerPub = remoteStatic!!)
            }
        }

        // Payload: encrypt (or pass through in plaintext if there is no key yet).
        val encryptedPayload = symmetric.encryptAndHash(payload)
        parts += encryptedPayload

        return MessageResult(
            message = concat(parts),
            transport = if (isFinished) buildTransport() else null,
            handshakeHash = if (isFinished) symmetric.handshakeHash() else null,
            remoteStaticPublicKey = remoteStatic?.copyOf(),
        )
    }

    /**
     * Processes the next **read** turn by parsing the pattern's tokens. Returns the
     * embedded application payload and, if it was the last message, the transport
     * pair.
     */
    fun readMessage(message: ByteArray): MessageResult {
        check(!isFinished) { "Handshake already complete; use transport CipherStates" }
        val pattern = messagePatterns.removeFirst()
        var cursor = 0

        for (token in pattern) {
            when (token) {
                Token.E -> {
                    require(message.size - cursor >= DH_PUB_SIZE) { "E token: truncated message" }
                    val re = message.copyOfRange(cursor, cursor + DH_PUB_SIZE)
                    cursor += DH_PUB_SIZE
                    remoteEphemeral = re
                    symmetric.mixHash(re)
                }
                Token.S -> {
                    val expectedLen = if (symmetric.hasKey()) DH_PUB_SIZE + AEAD_TAG_SIZE else DH_PUB_SIZE
                    require(message.size - cursor >= expectedLen) {
                        "S token: truncated message (need $expectedLen, have ${message.size - cursor})"
                    }
                    val ct = message.copyOfRange(cursor, cursor + expectedLen)
                    cursor += expectedLen
                    val pt = symmetric.decryptAndHash(ct)
                    require(pt.size == DH_PUB_SIZE) { "S token: invalid pub key size ${pt.size}" }
                    remoteStatic = pt
                }
                Token.EE -> mixDh(local = localEphemeral!!.privateKey, peerPub = remoteEphemeral!!)
                Token.ES -> {
                    val (priv, peerPub) = if (isInitiator) {
                        localEphemeral!!.privateKey to remoteStatic!!
                    } else {
                        localStatic.privateKey to remoteEphemeral!!
                    }
                    mixDh(priv, peerPub)
                }
                Token.SE -> {
                    val (priv, peerPub) = if (isInitiator) {
                        localStatic.privateKey to remoteEphemeral!!
                    } else {
                        localEphemeral!!.privateKey to remoteStatic!!
                    }
                    mixDh(priv, peerPub)
                }
                Token.SS -> mixDh(local = localStatic.privateKey, peerPub = remoteStatic!!)
            }
        }

        val remaining = message.copyOfRange(cursor, message.size)
        val payload = symmetric.decryptAndHash(remaining)

        return MessageResult(
            message = payload,
            transport = if (isFinished) buildTransport() else null,
            handshakeHash = if (isFinished) symmetric.handshakeHash() else null,
            remoteStaticPublicKey = remoteStatic?.copyOf(),
        )
    }

    private fun mixDh(local: ByteArray, peerPub: ByteArray) {
        val dh = NoisePrimitives.x25519Agreement(local, peerPub)
        symmetric.mixKey(dh)
    }

    private fun buildTransport(): TransportPair {
        val (c1, c2) = symmetric.split()
        return if (isInitiator) {
            TransportPair(sendCipher = c1, receiveCipher = c2)
        } else {
            TransportPair(sendCipher = c2, receiveCipher = c1)
        }
    }

    private fun concat(parts: List<ByteArray>): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var off = 0
        for (p in parts) {
            p.copyInto(out, off)
            off += p.size
        }
        return out
    }

    /** Result of write/read: on write [message] = wire bytes; on read [message] = payload. */
    data class MessageResult(
        val message: ByteArray,
        val transport: TransportPair?,
        val handshakeHash: ByteArray?,
        val remoteStaticPublicKey: ByteArray?,
    )

    /** CipherState pair ready to send/receive encrypted traffic. */
    data class TransportPair(val sendCipher: CipherState, val receiveCipher: CipherState)

    enum class Token { E, S, EE, ES, SE, SS }

    companion object {
        const val DH_PUB_SIZE = 32
        const val AEAD_TAG_SIZE = 16

        const val PROTOCOL_NAME = "Noise_XX_25519_ChaChaPoly_SHA256"

        private val XX_PATTERN: List<List<Token>> = listOf(
            listOf(Token.E),
            listOf(Token.E, Token.EE, Token.S, Token.ES),
            listOf(Token.S, Token.SE),
        )

        fun initiator(localStatic: KeyPair, prologue: ByteArray = ByteArray(0)): HandshakeState =
            create(isInitiator = true, localStatic = localStatic, prologue = prologue)

        fun responder(localStatic: KeyPair, prologue: ByteArray = ByteArray(0)): HandshakeState =
            create(isInitiator = false, localStatic = localStatic, prologue = prologue)

        private fun create(
            isInitiator: Boolean,
            localStatic: KeyPair,
            prologue: ByteArray,
        ): HandshakeState {
            val sym = SymmetricState(PROTOCOL_NAME.encodeToByteArray())
            sym.mixHash(prologue)
            // The XX pattern has no pre-message public keys.
            return HandshakeState(isInitiator, sym, localStatic)
        }
    }
}
