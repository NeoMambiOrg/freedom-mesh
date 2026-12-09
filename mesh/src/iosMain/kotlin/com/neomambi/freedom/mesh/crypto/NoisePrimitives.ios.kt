// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto

/**
 * Every Noise primitive (X25519, Ed25519, ChaCha20-Poly1305, SHA-512) lives in
 * commonMain and works on iOS. Only AES-256-GCM remains expect/actual, and it is
 * not used by the mesh protocol.
 *
 * On iOS, AES-GCM will be wired when something needs it — options:
 *  - CommonCrypto through cinterop
 *  - A Swift bridge to CryptoKit
 *  - A pure Kotlin port
 */
internal actual object NoisePlatformPrimitives {

    private const val MSG = "AES-256-GCM is not implemented on iOS (not used by the mesh protocol)"

    actual fun aesGcm256Seal(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        ad: ByteArray,
    ): ByteArray = throw NotImplementedError(MSG)

    actual fun aesGcm256Open(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        ad: ByteArray,
    ): ByteArray = throw NotImplementedError(MSG)
}
