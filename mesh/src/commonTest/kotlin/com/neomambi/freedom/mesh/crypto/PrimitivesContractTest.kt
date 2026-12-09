// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto

import com.neomambi.freedom.mesh.util.hexToByteArray
import com.neomambi.freedom.mesh.util.toHexString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Cryptographic contract of [PrimitivesProvider], based on RFC test vectors.
 *
 * These tests must run identically on Android and iOS to guarantee bit-for-bit
 * parity between the platform implementations.
 */
class PrimitivesContractTest {

    // ============================================================
    // SHA-256 — NIST FIPS 180-4, Appendix B.2 (one-block, "abc")
    // ============================================================

    @Test
    fun sha256_empty_string() {
        val expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        val actual = PrimitivesProvider.sha256(ByteArray(0)).toHexString()
        assertEquals(expected, actual)
    }

    @Test
    fun sha256_abc() {
        val expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        val actual = PrimitivesProvider.sha256("abc".encodeToByteArray()).toHexString()
        assertEquals(expected, actual)
    }

    @Test
    fun sha256_two_block() {
        // NIST B.2 multi-block test vector
        val message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        val expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        val actual = PrimitivesProvider.sha256(message.encodeToByteArray()).toHexString()
        assertEquals(expected, actual)
    }

    // ============================================================
    // HMAC-SHA-256 — RFC 4231, test cases
    // ============================================================

    @Test
    fun hmac_sha256_rfc4231_case1() {
        val key = ByteArray(20) { 0x0b }
        val data = "Hi There".encodeToByteArray()
        val expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        val actual = PrimitivesProvider.hmacSha256(key, data).toHexString()
        assertEquals(expected, actual)
    }

    @Test
    fun hmac_sha256_rfc4231_case2() {
        // Key = "Jefe" (ASCII, RFC 4231 test case 2)
        val key = "Jefe".encodeToByteArray()
        val data = "what do ya want for nothing?".encodeToByteArray()
        val expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        val actual = PrimitivesProvider.hmacSha256(key, data).toHexString()
        assertEquals(expected, actual)
    }

    @Test
    fun hmac_sha256_rfc4231_case3() {
        val key = ByteArray(20) { 0xaa.toByte() }
        val data = ByteArray(50) { 0xdd.toByte() }
        val expected = "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        val actual = PrimitivesProvider.hmacSha256(key, data).toHexString()
        assertEquals(expected, actual)
    }

    // ============================================================
    // HKDF-SHA-256 — RFC 5869, Appendix A test cases
    // ============================================================

    @Test
    fun hkdf_sha256_rfc5869_case1() {
        // A.1: Basic test case with SHA-256
        val ikm = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b".hexToByteArray()
        val salt = "000102030405060708090a0b0c".hexToByteArray()
        val info = "f0f1f2f3f4f5f6f7f8f9".hexToByteArray()
        val length = 42
        val expectedPrk = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        val expectedOkm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"

        val prk = Hkdf.extract(salt, ikm)
        assertEquals(expectedPrk, prk.toHexString())

        val okm = Hkdf.expand(prk, info, length)
        assertEquals(expectedOkm, okm.toHexString())
    }

    @Test
    fun hkdf_sha256_rfc5869_case2_longer_inputs() {
        val ikm = ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" +
                "404142434445464748494a4b4c4d4e4f").hexToByteArray()
        val salt = ("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f" +
                "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f" +
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf").hexToByteArray()
        val info = ("b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
                "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef" +
                "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").hexToByteArray()
        val length = 82
        val expectedOkm = ("b11e398dc80327a1c8e7f78c596a4934" +
                "4f012eda2d4efad8a050cc4c19afa97c" +
                "59045a99cac7827271cb41c65e590e09" +
                "da3275600c2f09b8367793a9aca3db71" +
                "cc30c58179ec3e87c14c01d5c1f3434f1d87")

        val okm = Hkdf.deriveKey(ikm, salt, info, length)
        assertEquals(expectedOkm, okm.toHexString())
    }

    // ============================================================
    // secureRandom
    // ============================================================

    @Test
    fun secureRandom_sizes() {
        assertEquals(0, PrimitivesProvider.secureRandom(0).size)
        assertEquals(16, PrimitivesProvider.secureRandom(16).size)
        assertEquals(32, PrimitivesProvider.secureRandom(32).size)
    }

    @Test
    fun secureRandom_non_deterministic() {
        val a = PrimitivesProvider.secureRandom(32)
        val b = PrimitivesProvider.secureRandom(32)
        // The chance of a match is 1/2^256 — effectively zero.
        assertNotEquals(a.toHexString(), b.toHexString())
        // And it is not all zeros
        assertTrue(a.any { it != 0.toByte() }, "secureRandom returned all zeros")
    }

    // ============================================================
    // Hex helpers (auto-check)
    // ============================================================

    @Test
    fun hex_roundtrip() {
        val bytes = byteArrayOf(0x00, 0x01, 0x7F, 0x80.toByte(), 0xFF.toByte())
        assertContentEquals(bytes, bytes.toHexString().hexToByteArray())
    }
}
