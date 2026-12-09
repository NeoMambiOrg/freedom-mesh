// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.HMAC
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.random.CryptographyRandom

/** Cryptographic key pair (private/public). */
data class KeyPair(val privateKey: ByteArray, val publicKey: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is KeyPair && privateKey.contentEquals(other.privateKey) && publicKey.contentEquals(other.publicKey)
    override fun hashCode(): Int = privateKey.contentHashCode() * 31 + publicKey.contentHashCode()
}

/**
 * Single layer of cryptographic primitives used by the rest of the SDK.
 *
 *  - [secureRandom], [sha256], [hmacSha256] → cryptography-kotlin (common, both targets).
 *  - X25519, Ed25519, ChaCha20-Poly1305, SHA-512 → [NoisePrimitives] (pure
 *    Kotlin, common code).
 *  - AES-GCM → [NoisePrimitives] (expect/actual: JCA on Android; not yet
 *    available on iOS).
 */
object PrimitivesProvider {

    private val provider: CryptographyProvider get() = CryptographyProvider.Default

    // ---- Random ----
    fun secureRandom(size: Int): ByteArray {
        if (size <= 0) return ByteArray(0)
        val out = ByteArray(size)
        CryptographyRandom.nextBytes(out)
        return out
    }

    // ---- Hash + MAC ----
    fun sha256(input: ByteArray): ByteArray =
        provider.get(SHA256).hasher().hashBlocking(input)

    fun sha512(input: ByteArray): ByteArray = NoisePrimitives.sha512(input)

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val hmacAlg = provider.get(HMAC)
        val hmacKey = hmacAlg.keyDecoder(SHA256)
            .decodeFromByteArrayBlocking(HMAC.Key.Format.RAW, key)
        return hmacKey.signatureGenerator().generateSignatureBlocking(data)
    }

    // ---- Noise primitives (delegate to NoisePrimitives) ----

    fun x25519GenerateKeyPair(): KeyPair = NoisePrimitives.x25519GenerateKeyPair()

    fun x25519PublicKeyFromPrivate(privateKey: ByteArray): ByteArray =
        NoisePrimitives.x25519PublicKeyFromPrivate(privateKey)

    fun x25519Agreement(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray =
        NoisePrimitives.x25519Agreement(privateKey, peerPublicKey)

    fun ed25519GenerateKeyPair(): KeyPair = NoisePrimitives.ed25519GenerateKeyPair()

    fun ed25519PublicKeyFromSeed(seed: ByteArray): ByteArray =
        NoisePrimitives.ed25519PublicKeyFromSeed(seed)

    fun ed25519Sign(message: ByteArray, privateSeed: ByteArray): ByteArray =
        NoisePrimitives.ed25519Sign(message, privateSeed)

    fun ed25519Verify(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean =
        NoisePrimitives.ed25519Verify(message, signature, publicKey)

    fun chachaPoly1305Seal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, ad: ByteArray): ByteArray =
        NoisePrimitives.chachaPoly1305Seal(key, nonce, plaintext, ad)

    fun chachaPoly1305Open(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, ad: ByteArray): ByteArray =
        NoisePrimitives.chachaPoly1305Open(key, nonce, ciphertext, ad)

    fun aesGcm256Seal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, ad: ByteArray): ByteArray =
        NoisePrimitives.aesGcm256Seal(key, nonce, plaintext, ad)

    fun aesGcm256Open(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, ad: ByteArray): ByteArray =
        NoisePrimitives.aesGcm256Open(key, nonce, ciphertext, ad)
}
