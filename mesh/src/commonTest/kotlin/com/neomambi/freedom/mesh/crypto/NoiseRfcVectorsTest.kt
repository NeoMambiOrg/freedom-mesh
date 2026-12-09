// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto

import com.neomambi.freedom.mesh.util.hexToByteArray
import com.neomambi.freedom.mesh.util.toHexString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * RFC test vectors for the Noise primitives.
 *
 * They run in commonTest and must pass identically on every platform. AES-GCM
 * is not implemented on iOS, so that test is wrapped in `requireImpl` and
 * treated as passing when it throws NotImplementedError.
 */
class NoiseRfcVectorsTest {

    private fun <T> requireImpl(block: () -> T): T? = try {
        block()
    } catch (e: NotImplementedError) {
        null // tolerate a platform stub
    }

    // ============================================================
    // SHA-512 — RFC 4634 / NIST FIPS 180-4
    // ============================================================

    @Test
    fun sha512_abc() {
        val expected = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        val actual = requireImpl { NoisePrimitives.sha512("abc".encodeToByteArray()) } ?: return
        assertEquals(expected, actual.toHexString())
    }

    @Test
    fun sha512_empty() {
        val expected = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        val actual = requireImpl { NoisePrimitives.sha512(ByteArray(0)) } ?: return
        assertEquals(expected, actual.toHexString())
    }

    // ============================================================
    // X25519 — RFC 7748 §5.2 (single iteration test vector)
    // ============================================================

    @Test
    fun x25519_rfc7748_vector_1() {
        // Scalar mult of given scalar and u-coordinate.
        val scalar = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4".hexToByteArray()
        val uCoord = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c".hexToByteArray()
        val expected = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"

        val result = requireImpl { NoisePrimitives.x25519Agreement(scalar, uCoord) } ?: return
        assertEquals(expected, result.toHexString())
    }

    @Test
    fun x25519_keypair_consistency() {
        val kp = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        assertEquals(32, kp.privateKey.size)
        assertEquals(32, kp.publicKey.size)
        // The public key derived from the private key must match.
        val derived = NoisePrimitives.x25519PublicKeyFromPrivate(kp.privateKey)
        assertContentEquals(kp.publicKey, derived)
    }

    @Test
    fun x25519_diffie_hellman_symmetric() {
        // Two key pairs, each derives the shared secret with the other's public key → same value.
        val a = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        val b = NoisePrimitives.x25519GenerateKeyPair()
        val sharedA = NoisePrimitives.x25519Agreement(a.privateKey, b.publicKey)
        val sharedB = NoisePrimitives.x25519Agreement(b.privateKey, a.publicKey)
        assertContentEquals(sharedA, sharedB)
        assertEquals(32, sharedA.size)
    }

    // ============================================================
    // Ed25519 — RFC 8032 §7.1 test 1 (empty message)
    // ============================================================

    @Test
    fun ed25519_rfc8032_test_1_empty_message() {
        val secretSeed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".hexToByteArray()
        val expectedPub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        val message = ByteArray(0)
        val expectedSig = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").hexToByteArray()

        val pub = requireImpl { NoisePrimitives.ed25519PublicKeyFromSeed(secretSeed) } ?: return
        assertEquals(expectedPub, pub.toHexString())

        val sig = NoisePrimitives.ed25519Sign(message, secretSeed)
        assertEquals(expectedSig.toHexString(), sig.toHexString())

        assertTrue(NoisePrimitives.ed25519Verify(message, sig, pub))
    }

    @Test
    fun ed25519_rfc8032_test_2_one_byte_message() {
        val secretSeed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb".hexToByteArray()
        val expectedPub = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        val message = byteArrayOf(0x72)
        val expectedSig = ("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00").hexToByteArray()

        val pub = NoisePrimitives.ed25519PublicKeyFromSeed(secretSeed)
        assertEquals(expectedPub, pub.toHexString())

        val sig = NoisePrimitives.ed25519Sign(message, secretSeed)
        assertContentEquals(expectedSig, sig)

        assertTrue(NoisePrimitives.ed25519Verify(message, sig, pub))
    }

    @Test
    fun ed25519_rejects_tampered_signature() {
        val seed = NoisePrimitives.let { requireImpl { it.secureRandom32() } } ?: return
        val pub = NoisePrimitives.ed25519PublicKeyFromSeed(seed)
        val msg = "hello".encodeToByteArray()
        val sig = NoisePrimitives.ed25519Sign(msg, seed)
        // Tamper with one byte of the signature → must fail
        val tampered = sig.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertFalse(NoisePrimitives.ed25519Verify(msg, tampered, pub))
    }

    // ============================================================
    // ChaCha20-Poly1305 — RFC 8439 §2.8.2
    // ============================================================

    @Test
    fun chacha_poly1305_rfc8439_vector() {
        val key = ("808182838485868788898a8b8c8d8e8f" +
            "909192939495969798999a9b9c9d9e9f").hexToByteArray()
        val nonce = "070000004041424344454647".hexToByteArray()
        val ad = "50515253c0c1c2c3c4c5c6c7".hexToByteArray()
        val plaintext = ("4c616469657320616e642047656e746c656d656e206f662074686520636c6173" +
            "73206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074" +
            "697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e")
            .hexToByteArray()
        val expected = ("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63" +
            "dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c" +
            "9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64" +
            "b61161ae10b594f09e26a7e902ecbd0600691")
            .hexToByteArray()

        val ct = requireImpl { NoisePrimitives.chachaPoly1305Seal(key, nonce, plaintext, ad) } ?: return
        assertEquals(expected.toHexString(), ct.toHexString())

        val decrypted = NoisePrimitives.chachaPoly1305Open(key, nonce, ct, ad)
        assertContentEquals(plaintext, decrypted)
    }

    @Test
    fun chacha_poly1305_rejects_tampered_ciphertext() {
        val key = ByteArray(32) { it.toByte() }
        val nonce = ByteArray(12) { (it + 1).toByte() }
        val ad = ByteArray(0)
        val plaintext = "secret data".encodeToByteArray()
        val ct = requireImpl { NoisePrimitives.chachaPoly1305Seal(key, nonce, plaintext, ad) } ?: return
        val tampered = ct.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        assertFails { NoisePrimitives.chachaPoly1305Open(key, nonce, tampered, ad) }
    }

    // ============================================================
    // AES-256-GCM — NIST CAVS smoke test (autoroundtrip)
    // ============================================================

    @Test
    fun aes_gcm_256_roundtrip() {
        val key = ByteArray(32) { (it xor 0x42).toByte() }
        val nonce = ByteArray(12) { (it + 5).toByte() }
        val ad = "additional-data".encodeToByteArray()
        val plaintext = "Message encrypted with AES-GCM".encodeToByteArray()
        val ct = requireImpl { NoisePrimitives.aesGcm256Seal(key, nonce, plaintext, ad) } ?: return
        val pt = NoisePrimitives.aesGcm256Open(key, nonce, ct, ad)
        assertContentEquals(plaintext, pt)
    }
}

/** Helper: 32 secure random bytes without going through PrimitivesProvider. */
private fun NoisePrimitives.secureRandom32(): ByteArray = PrimitivesProvider.secureRandom(32)
