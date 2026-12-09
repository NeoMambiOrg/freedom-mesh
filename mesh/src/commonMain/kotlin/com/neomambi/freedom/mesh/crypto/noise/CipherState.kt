// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.noise

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider

/**
 * `CipherState` from the Noise Protocol Framework — wraps an AEAD key and a
 * monotonic nonce counter.
 *
 * Mapping to concrete primitives (Noise_*_25519_ChaChaPoly_SHA256):
 *  - Cipher: ChaCha20-Poly1305 (32-byte key, 12-byte nonce, 16-byte tag).
 *  - Nonce wire format: 4 zero bytes || 8-byte counter (little-endian), as
 *    per §5.2 of the Noise specification.
 *
 * Operations from the spec:
 *  - InitializeKey, HasKey, SetNonce, EncryptWithAd, DecryptWithAd, Rekey.
 */
class CipherState {

    private var key: ByteArray? = null
    private var nonceCounter: Long = 0L

    /** Loads a new key and resets the counter. */
    fun initializeKey(newKey: ByteArray) {
        require(newKey.size == KEY_SIZE) { "Noise key must be $KEY_SIZE bytes, got ${newKey.size}" }
        key = newKey.copyOf()
        nonceCounter = 0L
    }

    fun hasKey(): Boolean = key != null

    fun setNonce(nonce: Long) {
        nonceCounter = nonce
    }

    fun nonce(): Long = nonceCounter

    /**
     * Encrypts `plaintext`, authenticating `ad`. Without a key it returns the
     * plaintext as is ("passthrough" mode used for the first tokens of a handshake,
     * before the first DH).
     */
    fun encryptWithAd(ad: ByteArray, plaintext: ByteArray): ByteArray {
        val k = key ?: return plaintext
        val nonce = formatNonce(nonceCounter)
        val ct = PrimitivesProvider.chachaPoly1305Seal(k, nonce, plaintext, ad)
        nonceCounter++
        return ct
    }

    /**
     * Decrypts `ciphertext`, validating `ad`. Without a key it returns the
     * ciphertext as is. Throws if the AEAD tag check fails.
     */
    fun decryptWithAd(ad: ByteArray, ciphertext: ByteArray): ByteArray {
        val k = key ?: return ciphertext
        val nonce = formatNonce(nonceCounter)
        val pt = PrimitivesProvider.chachaPoly1305Open(k, nonce, ciphertext, ad)
        nonceCounter++
        return pt
    }

    /**
     * Generates a new key by encrypting 32 zero bytes with the current key and the
     * maximum nonce (2^64-1). Implements Rekey() from §4.2 of the Noise spec.
     */
    fun rekey() {
        val k = key ?: error("CipherState.rekey: no key loaded")
        val maxNonce = formatNonce(-1L) // -1L unsigned == 2^64-1
        val out = PrimitivesProvider.chachaPoly1305Seal(k, maxNonce, ByteArray(KEY_SIZE), ByteArray(0))
        key = out.copyOfRange(0, KEY_SIZE)
        // The counter is not reset by rekey (same flow).
    }

    companion object {
        const val KEY_SIZE = 32
        const val TAG_SIZE = 16
        const val NONCE_WIRE_SIZE = 12

        /**
         * Noise nonce: 4 zero bytes + 8-byte little-endian counter.
         * Allows the full UInt64 counter range without renegotiation, up to 2^64-1 messages.
         */
        fun formatNonce(counter: Long): ByteArray {
            val out = ByteArray(NONCE_WIRE_SIZE)
            // Bytes 0..3 = 0. Bytes 4..11 = little-endian counter.
            for (i in 0 until 8) {
                out[4 + i] = ((counter ushr (i * 8)) and 0xFF).toByte()
            }
            return out
        }
    }
}
