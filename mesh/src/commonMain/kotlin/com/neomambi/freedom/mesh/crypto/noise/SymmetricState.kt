// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.noise

import com.neomambi.freedom.mesh.crypto.Hkdf
import com.neomambi.freedom.mesh.crypto.PrimitivesProvider

/**
 * `SymmetricState` from §5.2 of the Noise spec — holds the chaining key and the
 * handshake hash, which evolve as tokens and messages are mixed in.
 *
 * Fixed hash function: SHA-256. KDF: HKDF-SHA-256.
 */
class SymmetricState(protocolName: ByteArray) {

    /** Handshake hash `h` (32 bytes). */
    private var h: ByteArray

    /** Chaining key `ck` (32 bytes). */
    private var ck: ByteArray

    /** CipherState holding the temporary key used to encrypt/decrypt during the handshake. */
    private val cipher: CipherState = CipherState()

    init {
        require(protocolName.isNotEmpty()) { "protocolName cannot be empty" }
        h = if (protocolName.size <= HASH_SIZE) {
            ByteArray(HASH_SIZE).also { protocolName.copyInto(it) }
        } else {
            PrimitivesProvider.sha256(protocolName)
        }
        ck = h.copyOf()
    }

    fun hasKey(): Boolean = cipher.hasKey()

    /** Mixes in new key material (typically a DH output). */
    fun mixKey(inputKeyMaterial: ByteArray) {
        val output = Hkdf.deriveKey(
            ikm = inputKeyMaterial,
            salt = ck,
            info = ByteArray(0),
            length = 2 * HASH_SIZE,
        )
        ck = output.copyOfRange(0, HASH_SIZE)
        val tempK = output.copyOfRange(HASH_SIZE, 2 * HASH_SIZE)
        cipher.initializeKey(tempK)
    }

    /** Mixes data into the handshake hash (h = SHA-256(h || data)). */
    fun mixHash(data: ByteArray) {
        val concat = ByteArray(h.size + data.size)
        h.copyInto(concat, 0)
        data.copyInto(concat, h.size)
        h = PrimitivesProvider.sha256(concat)
    }

    /**
     * MixKeyAndHash from the spec — used by PSK patterns; included for completeness.
     * Not called by plain XX.
     */
    fun mixKeyAndHash(inputKeyMaterial: ByteArray) {
        val output = Hkdf.deriveKey(
            ikm = inputKeyMaterial,
            salt = ck,
            info = ByteArray(0),
            length = 3 * HASH_SIZE,
        )
        ck = output.copyOfRange(0, HASH_SIZE)
        val tempH = output.copyOfRange(HASH_SIZE, 2 * HASH_SIZE)
        val tempK = output.copyOfRange(2 * HASH_SIZE, 3 * HASH_SIZE)
        mixHash(tempH)
        cipher.initializeKey(tempK)
    }

    /** Returns the current handshake hash (defensive copy). */
    fun handshakeHash(): ByteArray = h.copyOf()

    /**
     * Encrypts the plaintext with `h` as AD, mixes the ciphertext into `h` and
     * returns the ciphertext. Without a key yet, ciphertext = plaintext (pre-key
     * mode).
     */
    fun encryptAndHash(plaintext: ByteArray): ByteArray {
        val ciphertext = cipher.encryptWithAd(h, plaintext)
        mixHash(ciphertext)
        return ciphertext
    }

    /**
     * Inverse of [encryptAndHash]. As per the spec, `h` is used as AD to decrypt
     * and then mixHash(ciphertext) is applied. The plaintext does NOT go into `h`,
     * only the authenticated ciphertext.
     */
    fun decryptAndHash(ciphertext: ByteArray): ByteArray {
        val plaintext = cipher.decryptWithAd(h, ciphertext)
        mixHash(ciphertext)
        return plaintext
    }

    /**
     * Finishes the handshake: derives two transport keys with HKDF and returns two
     * CipherStates initialised with them. The order is (c1, c2):
     *  - The initiator uses c1 to send and c2 to receive.
     *  - The responder uses c2 to send and c1 to receive.
     */
    fun split(): Pair<CipherState, CipherState> {
        val output = Hkdf.deriveKey(
            ikm = ByteArray(0),
            salt = ck,
            info = ByteArray(0),
            length = 2 * HASH_SIZE,
        )
        val k1 = output.copyOfRange(0, HASH_SIZE)
        val k2 = output.copyOfRange(HASH_SIZE, 2 * HASH_SIZE)
        val c1 = CipherState().also { it.initializeKey(k1) }
        val c2 = CipherState().also { it.initializeKey(k2) }
        return c1 to c2
    }

    companion object {
        const val HASH_SIZE = 32
    }
}
