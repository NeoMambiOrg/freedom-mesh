// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto

import com.neomambi.freedom.mesh.crypto.internal.Chacha20Poly1305
import com.neomambi.freedom.mesh.crypto.internal.TweetNaCl
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.SHA512

/**
 * Cryptographic primitives specific to the Noise XX protocol.
 *
 * **All of them are common code (`commonMain`)**:
 *  - SHA-256/512, HMAC-SHA-256, HKDF: cryptography-kotlin (JCA on Android, CryptoKit on iOS)
 *  - ChaCha20-Poly1305: pure Kotlin port of RFC 8439 (`internal.Chacha20Poly1305`)
 *  - X25519: pure Kotlin port of TweetNaCl (`internal.TweetNaCl.cryptoScalarmult`)
 *  - Ed25519: pure Kotlin port of TweetNaCl (`internal.TweetNaCl.ed25519*`)
 *  - AES-256-GCM: still `expect/actual` (not used by the mesh protocol)
 *
 * Validation: the RFC test vectors in `commonTest` run unchanged on both
 * platforms → bit-for-bit parity.
 */
object NoisePrimitives {

    init {
        // Wire the common SHA-512 into the TweetNaCl port (Ed25519 uses it internally).
        TweetNaCl.installSha512 { input -> sha512(input) }
    }

    // ---- Hash + MAC (cryptography-kotlin) ----

    fun sha512(input: ByteArray): ByteArray =
        CryptographyProvider.Default.get(SHA512).hasher().hashBlocking(input)

    // ---- ChaCha20-Poly1305 AEAD (port pure Kotlin RFC 8439) ----

    fun chachaPoly1305Seal(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        ad: ByteArray,
    ): ByteArray = Chacha20Poly1305.seal(key, nonce, plaintext, ad)

    fun chachaPoly1305Open(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        ad: ByteArray,
    ): ByteArray = Chacha20Poly1305.open(key, nonce, ciphertext, ad)

    // ---- X25519 (port pure Kotlin TweetNaCl) ----

    fun x25519GenerateKeyPair(): KeyPair {
        val priv = PrimitivesProvider.secureRandom(32)
        val pub = ByteArray(32)
        TweetNaCl.cryptoScalarmultBase(pub, priv)
        return KeyPair(priv, pub)
    }

    fun x25519PublicKeyFromPrivate(privateKey: ByteArray): ByteArray {
        require(privateKey.size == 32) { "X25519 private key must be 32 bytes" }
        val pub = ByteArray(32)
        TweetNaCl.cryptoScalarmultBase(pub, privateKey)
        return pub
    }

    fun x25519Agreement(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        require(privateKey.size == 32) { "X25519 private key must be 32 bytes" }
        require(peerPublicKey.size == 32) { "X25519 public key must be 32 bytes" }
        val shared = ByteArray(32)
        TweetNaCl.cryptoScalarmult(shared, privateKey, peerPublicKey)
        return shared
    }

    // ---- Ed25519 (port pure Kotlin TweetNaCl) ----

    fun ed25519GenerateKeyPair(): KeyPair {
        val seed = PrimitivesProvider.secureRandom(32)
        val pub = TweetNaCl.ed25519PublicKeyFromSeed(seed)
        return KeyPair(seed, pub)
    }

    fun ed25519PublicKeyFromSeed(seed: ByteArray): ByteArray =
        TweetNaCl.ed25519PublicKeyFromSeed(seed)

    fun ed25519Sign(message: ByteArray, privateSeed: ByteArray): ByteArray =
        TweetNaCl.ed25519Sign(message, privateSeed)

    fun ed25519Verify(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean =
        TweetNaCl.ed25519Verify(message, signature, publicKey)

    // ---- AES-256-GCM (reserved — not used by the mesh protocol) ----

    fun aesGcm256Seal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, ad: ByteArray): ByteArray =
        NoisePlatformPrimitives.aesGcm256Seal(key, nonce, plaintext, ad)
    fun aesGcm256Open(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, ad: ByteArray): ByteArray =
        NoisePlatformPrimitives.aesGcm256Open(key, nonce, ciphertext, ad)
}

/**
 * Internal `expect/actual` layer for platform-specific primitives (only AES-GCM).
 */
internal expect object NoisePlatformPrimitives {
    fun aesGcm256Seal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, ad: ByteArray): ByteArray
    fun aesGcm256Open(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, ad: ByteArray): ByteArray
}
