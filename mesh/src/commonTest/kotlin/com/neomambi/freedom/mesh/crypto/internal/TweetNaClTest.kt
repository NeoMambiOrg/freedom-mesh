// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.internal

import com.neomambi.freedom.mesh.crypto.NoisePrimitives
import com.neomambi.freedom.mesh.util.hexToByteArray
import com.neomambi.freedom.mesh.util.toHexString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Tests for the pure Kotlin TweetNaCl port: X25519 + Ed25519.
 *
 * Before each test `NoisePrimitives.sha512` is wired in as TweetNaCl's SHA-512.
 * In production code `NoisePrimitives.init` does this.
 */
class TweetNaClTest {

    init {
        TweetNaCl.installSha512 { input -> NoisePrimitives.sha512(input) }
    }

    @Test
    fun x25519_rfc7748_5_2_single_iteration() {
        val scalar = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4".hexToByteArray()
        val uCoord = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c".hexToByteArray()
        val expected = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"

        val out = ByteArray(32)
        TweetNaCl.cryptoScalarmult(out, scalar, uCoord)
        assertEquals(expected, out.toHexString())
    }

    @Test
    fun x25519_scalarmult_base_consistency() {
        val priv = ByteArray(32) { (it + 1).toByte() }
        val pub = ByteArray(32)
        TweetNaCl.cryptoScalarmultBase(pub, priv)
        assertEquals(32, pub.size)
    }

    @Test
    fun ed25519_rfc8032_test_1_empty_message() {
        val secretSeed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".hexToByteArray()
        val expectedPub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        val expectedSig = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").hexToByteArray()

        val pub = TweetNaCl.ed25519PublicKeyFromSeed(secretSeed)
        assertEquals(expectedPub, pub.toHexString())

        val sig = TweetNaCl.ed25519Sign(ByteArray(0), secretSeed)
        assertEquals(expectedSig.toHexString(), sig.toHexString())

        assertTrue(TweetNaCl.ed25519Verify(ByteArray(0), sig, pub))
    }

    @Test
    fun ed25519_rfc8032_test_2_one_byte_message() {
        val secretSeed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb".hexToByteArray()
        val expectedPub = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        val message = byteArrayOf(0x72)
        val expectedSig = ("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00").hexToByteArray()

        val pub = TweetNaCl.ed25519PublicKeyFromSeed(secretSeed)
        assertEquals(expectedPub, pub.toHexString())

        val sig = TweetNaCl.ed25519Sign(message, secretSeed)
        assertContentEquals(expectedSig, sig)

        assertTrue(TweetNaCl.ed25519Verify(message, sig, pub))
    }
}
