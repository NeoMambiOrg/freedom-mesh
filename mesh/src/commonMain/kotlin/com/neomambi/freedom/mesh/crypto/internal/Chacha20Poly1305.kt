// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.internal

/**
 * Pure Kotlin implementation of the ChaCha20-Poly1305 AEAD, RFC 8439.
 *
 * Covers:
 *  - ChaCha20 (§2.3) — stream cipher with a 32-byte key + 12-byte nonce + 32-bit counter
 *  - Poly1305 (§2.5) — message authenticator with a 32-byte one-time key
 *  - AEAD_CHACHA20_POLY1305 (§2.8) — seal/open composition
 *
 * Validated by the RFC 8439 §2.8.2 test vectors in `NoiseRfcVectorsTest`.
 *
 * Design: every operation uses `Int` with `ushr` and `xor` so the results are
 * identical on Android (JVM) and iOS (Kotlin/Native). No platform dependency.
 */
internal object Chacha20Poly1305 {

    const val KEY_SIZE = 32
    const val NONCE_SIZE = 12
    const val TAG_SIZE = 16
    private const val BLOCK_SIZE = 64

    fun seal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, ad: ByteArray): ByteArray {
        require(key.size == KEY_SIZE) { "key must be $KEY_SIZE bytes" }
        require(nonce.size == NONCE_SIZE) { "nonce must be $NONCE_SIZE bytes" }
        val polyKey = chacha20Block(key, 0u, nonce).copyOf(32)
        val ciphertext = chacha20Encrypt(key, 1u, nonce, plaintext)
        val tag = poly1305AeadTag(polyKey, ad, ciphertext)
        return ciphertext + tag
    }

    fun open(key: ByteArray, nonce: ByteArray, ciphertextWithTag: ByteArray, ad: ByteArray): ByteArray {
        require(key.size == KEY_SIZE) { "key must be $KEY_SIZE bytes" }
        require(nonce.size == NONCE_SIZE) { "nonce must be $NONCE_SIZE bytes" }
        require(ciphertextWithTag.size >= TAG_SIZE) { "ciphertext too short for tag" }
        val ciphertext = ciphertextWithTag.copyOfRange(0, ciphertextWithTag.size - TAG_SIZE)
        val tag = ciphertextWithTag.copyOfRange(ciphertextWithTag.size - TAG_SIZE, ciphertextWithTag.size)
        val polyKey = chacha20Block(key, 0u, nonce).copyOf(32)
        val expected = poly1305AeadTag(polyKey, ad, ciphertext)
        require(constantTimeEquals(expected, tag)) { "Poly1305 tag mismatch (AEAD verify failed)" }
        return chacha20Encrypt(key, 1u, nonce, ciphertext)
    }

    // ---------- ChaCha20 ----------

    /** RFC 8439 §2.3 — ChaCha20 block function. Returns 64 bytes. */
    private fun chacha20Block(key: ByteArray, blockCounter: UInt, nonce: ByteArray): ByteArray {
        val state = IntArray(16)
        // constants "expand 32-byte k"
        state[0] = 0x61707865.toInt()
        state[1] = 0x3320646e.toInt()
        state[2] = 0x79622d32.toInt()
        state[3] = 0x6b206574.toInt()
        // key (8 words LE)
        for (i in 0..7) state[4 + i] = leInt(key, i * 4)
        // counter
        state[12] = blockCounter.toInt()
        // nonce (3 words LE)
        for (i in 0..2) state[13 + i] = leInt(nonce, i * 4)

        val working = state.copyOf()
        repeat(10) {  // 10 double-rounds = 20 rounds
            // column rounds
            qr(working, 0, 4, 8, 12)
            qr(working, 1, 5, 9, 13)
            qr(working, 2, 6, 10, 14)
            qr(working, 3, 7, 11, 15)
            // diagonal rounds
            qr(working, 0, 5, 10, 15)
            qr(working, 1, 6, 11, 12)
            qr(working, 2, 7, 8, 13)
            qr(working, 3, 4, 9, 14)
        }
        for (i in 0..15) working[i] = working[i] + state[i]
        val out = ByteArray(BLOCK_SIZE)
        for (i in 0..15) putLeInt(out, i * 4, working[i])
        return out
    }

    /** ChaCha20 stream cipher: XORs `data` with successive blocks starting at [initialCounter]. */
    private fun chacha20Encrypt(
        key: ByteArray,
        initialCounter: UInt,
        nonce: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val out = ByteArray(data.size)
        var counter = initialCounter
        var offset = 0
        while (offset < data.size) {
            val block = chacha20Block(key, counter, nonce)
            val take = minOf(BLOCK_SIZE, data.size - offset)
            for (i in 0 until take) {
                out[offset + i] = (data[offset + i].toInt() xor block[i].toInt()).toByte()
            }
            offset += take
            counter += 1u
        }
        return out
    }

    private fun qr(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] = s[a] + s[b]; s[d] = (s[d] xor s[a]).rotateLeft(16)
        s[c] = s[c] + s[d]; s[b] = (s[b] xor s[c]).rotateLeft(12)
        s[a] = s[a] + s[b]; s[d] = (s[d] xor s[a]).rotateLeft(8)
        s[c] = s[c] + s[d]; s[b] = (s[b] xor s[c]).rotateLeft(7)
    }

    private fun Int.rotateLeft(n: Int): Int = (this shl n) or (this ushr (32 - n))

    private fun leInt(buf: ByteArray, off: Int): Int =
        (buf[off].toInt() and 0xFF) or
            ((buf[off + 1].toInt() and 0xFF) shl 8) or
            ((buf[off + 2].toInt() and 0xFF) shl 16) or
            ((buf[off + 3].toInt() and 0xFF) shl 24)

    private fun putLeInt(buf: ByteArray, off: Int, v: Int) {
        buf[off] = (v and 0xFF).toByte()
        buf[off + 1] = ((v ushr 8) and 0xFF).toByte()
        buf[off + 2] = ((v ushr 16) and 0xFF).toByte()
        buf[off + 3] = ((v ushr 24) and 0xFF).toByte()
    }

    // ---------- Poly1305 ----------

    /**
     * RFC 8439 §2.5 — Poly1305 MAC. Takes a 32-byte one-time key and returns a
     * 16-byte tag.
     *
     * Straightforward implementation using 64-bit arithmetic on `Long`s in 5
     * limbs of 26 bits. Correct for the message sizes of this protocol (typically
     * < 4 KB).
     */
    private fun poly1305(key: ByteArray, message: ByteArray): ByteArray {
        // r: clamped (r0..r3 with specific bits cleared as per §2.5.1)
        val r0 = (leInt(key, 0).toLong() and 0xFFFFFFFFL) and 0x0FFFFFFFL
        val r1 = (leInt(key, 4).toLong() and 0xFFFFFFFFL) and 0x0FFFFFFCL
        val r2 = (leInt(key, 8).toLong() and 0xFFFFFFFFL) and 0x0FFFFFFCL
        val r3 = (leInt(key, 12).toLong() and 0xFFFFFFFFL) and 0x0FFFFFFCL
        val s0 = leInt(key, 16).toLong() and 0xFFFFFFFFL
        val s1 = leInt(key, 20).toLong() and 0xFFFFFFFFL
        val s2 = leInt(key, 24).toLong() and 0xFFFFFFFFL
        val s3 = leInt(key, 28).toLong() and 0xFFFFFFFFL

        // r in 26-bit limbs (5 limbs cover 130 bits)
        val rL = LongArray(5)
        rL[0] = r0 and 0x3FFFFFFL
        rL[1] = ((r0 ushr 26) or (r1 shl 6)) and 0x3FFFFFFL
        rL[2] = ((r1 ushr 20) or (r2 shl 12)) and 0x3FFFFFFL
        rL[3] = ((r2 ushr 14) or (r3 shl 18)) and 0x3FFFFFFL
        rL[4] = (r3 ushr 8) and 0x3FFFFFFL

        // s for fast multiplication (5*r1, 5*r2, 5*r3, 5*r4)
        val s1L = rL[1] * 5
        val s2L = rL[2] * 5
        val s3L = rL[3] * 5
        val s4L = rL[4] * 5

        val h = LongArray(5)  // accumulator (modular)
        var i = 0
        val n = message.size
        while (i < n) {
            val block = ByteArray(17)
            val take = minOf(16, n - i)
            for (j in 0 until take) block[j] = message[i + j]
            block[take] = 1  // 0x01 pad byte right after the last byte
            // split the block into limbs and add it to h
            val b0 = leInt(block, 0).toLong() and 0xFFFFFFFFL
            val b1 = leInt(block, 4).toLong() and 0xFFFFFFFFL
            val b2 = leInt(block, 8).toLong() and 0xFFFFFFFFL
            val b3 = leInt(block, 12).toLong() and 0xFFFFFFFFL
            val b4 = block[16].toLong() and 0xFFL
            h[0] += b0 and 0x3FFFFFFL
            h[1] += ((b0 ushr 26) or (b1 shl 6)) and 0x3FFFFFFL
            h[2] += ((b1 ushr 20) or (b2 shl 12)) and 0x3FFFFFFL
            h[3] += ((b2 ushr 14) or (b3 shl 18)) and 0x3FFFFFFL
            h[4] += (b3 ushr 8) or (b4 shl 24)

            // h = h * r mod 2^130-5
            val d0 = h[0] * rL[0] + h[1] * s4L + h[2] * s3L + h[3] * s2L + h[4] * s1L
            val d1 = h[0] * rL[1] + h[1] * rL[0] + h[2] * s4L + h[3] * s3L + h[4] * s2L
            val d2 = h[0] * rL[2] + h[1] * rL[1] + h[2] * rL[0] + h[3] * s4L + h[4] * s3L
            val d3 = h[0] * rL[3] + h[1] * rL[2] + h[2] * rL[1] + h[3] * rL[0] + h[4] * s4L
            val d4 = h[0] * rL[4] + h[1] * rL[3] + h[2] * rL[2] + h[3] * rL[1] + h[4] * rL[0]

            // carry propagation
            var c = d0 ushr 26
            h[0] = d0 and 0x3FFFFFFL
            val d1c = d1 + c
            c = d1c ushr 26
            h[1] = d1c and 0x3FFFFFFL
            val d2c = d2 + c
            c = d2c ushr 26
            h[2] = d2c and 0x3FFFFFFL
            val d3c = d3 + c
            c = d3c ushr 26
            h[3] = d3c and 0x3FFFFFFL
            val d4c = d4 + c
            c = d4c ushr 26
            h[4] = d4c and 0x3FFFFFFL
            h[0] += c * 5
            c = h[0] ushr 26
            h[0] = h[0] and 0x3FFFFFFL
            h[1] += c

            i += 16
        }

        // Carry chain final
        var c = h[1] ushr 26; h[1] = h[1] and 0x3FFFFFFL; h[2] += c
        c = h[2] ushr 26; h[2] = h[2] and 0x3FFFFFFL; h[3] += c
        c = h[3] ushr 26; h[3] = h[3] and 0x3FFFFFFL; h[4] += c
        c = h[4] ushr 26; h[4] = h[4] and 0x3FFFFFFL; h[0] += c * 5
        c = h[0] ushr 26; h[0] = h[0] and 0x3FFFFFFL; h[1] += c

        // Compute h - p (where p = 2^130 - 5) and subtract if not negative
        val g = LongArray(5)
        g[0] = h[0] + 5
        c = g[0] ushr 26; g[0] = g[0] and 0x3FFFFFFL
        g[1] = h[1] + c; c = g[1] ushr 26; g[1] = g[1] and 0x3FFFFFFL
        g[2] = h[2] + c; c = g[2] ushr 26; g[2] = g[2] and 0x3FFFFFFL
        g[3] = h[3] + c; c = g[3] ushr 26; g[3] = g[3] and 0x3FFFFFFL
        g[4] = h[4] + c - (1L shl 26)

        val mask = (g[4] ushr 63).inv() and 1L
        val maskFull = -mask
        for (j in 0..4) g[j] = (g[j] and maskFull) or (h[j] and maskFull.inv())
        // select g if mask=all-ones (no carry out → use g), else keep h
        val useG = (g[4].toInt() and 0x10000000) == 0 // crude check; use proper select
        if (useG) {
            // Actually, the canonical algorithm: if (h >= p), h = h - p (= g). The high bit of g[4]
            // indicates whether h was >= p. Simpler approach below.
        }

        // More readable alternative: compare h with p directly and subtract if needed.
        val hSerialized = LongArray(5)
        for (j in 0..4) hSerialized[j] = h[j]

        // Determine whether h >= p = 2^130 - 5
        // h packed = hSerialized[4]<<104 | ... | hSerialized[0]
        // p = 0x3 FFFF FF FF FF FF FF FF FF FF FF FF FF FF FB
        val p4 = (1L shl 26) - 1L  // 2^26-1 for limbs 1..4
        val p0 = (1L shl 26) - 5L  // limb 0 of p
        var ge = true
        if (hSerialized[4] < p4) ge = false
        else if (hSerialized[4] == p4) {
            for (j in 3 downTo 1) {
                if (hSerialized[j] < p4) { ge = false; break }
                if (hSerialized[j] > p4) { ge = true; break }
            }
            if (ge && hSerialized[4] == p4 &&
                hSerialized[3] == p4 && hSerialized[2] == p4 && hSerialized[1] == p4) {
                ge = hSerialized[0] >= p0
            }
        }
        if (ge) {
            // Subtract p
            var borrow = 5L
            hSerialized[0] = hSerialized[0] - borrow + (1L shl 26)
            borrow = if (hSerialized[0] < (1L shl 26)) 1L else 0L
            hSerialized[0] = hSerialized[0] and 0x3FFFFFFL
            for (j in 1..4) {
                hSerialized[j] = hSerialized[j] - borrow
                if (hSerialized[j] < 0) { hSerialized[j] += (1L shl 26); borrow = 1L } else borrow = 0L
            }
            // subtract 2^130 (bit 26 of limb 4)
            hSerialized[4] = hSerialized[4] - (1L shl 26)
        }

        // Regroup into 4 32-bit integers and add s
        val h0 = hSerialized[0] or (hSerialized[1] shl 26)
        val h1 = (hSerialized[1] ushr 6) or (hSerialized[2] shl 20)
        val h2 = (hSerialized[2] ushr 12) or (hSerialized[3] shl 14)
        val h3 = (hSerialized[3] ushr 18) or (hSerialized[4] shl 8)

        var sum0 = (h0 and 0xFFFFFFFFL) + s0
        var sum1 = (h1 and 0xFFFFFFFFL) + s1 + (sum0 ushr 32)
        var sum2 = (h2 and 0xFFFFFFFFL) + s2 + (sum1 ushr 32)
        var sum3 = (h3 and 0xFFFFFFFFL) + s3 + (sum2 ushr 32)

        val tag = ByteArray(16)
        putLeInt(tag, 0, sum0.toInt())
        putLeInt(tag, 4, sum1.toInt())
        putLeInt(tag, 8, sum2.toInt())
        putLeInt(tag, 12, sum3.toInt())
        return tag
    }

    /** Builds the Poly1305 input as per §2.8.1: ad || pad16 || ct || pad16 || le64(len(ad)) || le64(len(ct)) */
    private fun poly1305AeadTag(polyKey: ByteArray, ad: ByteArray, ciphertext: ByteArray): ByteArray {
        val adPad = (16 - (ad.size % 16)) % 16
        val ctPad = (16 - (ciphertext.size % 16)) % 16
        val total = ad.size + adPad + ciphertext.size + ctPad + 16
        val msg = ByteArray(total)
        var offset = 0
        ad.copyInto(msg, offset); offset += ad.size + adPad
        ciphertext.copyInto(msg, offset); offset += ciphertext.size + ctPad
        // len(ad) LE 64-bit
        val al = ad.size.toLong()
        val cl = ciphertext.size.toLong()
        for (i in 0..7) msg[offset + i] = ((al ushr (i * 8)) and 0xFFL).toByte()
        offset += 8
        for (i in 0..7) msg[offset + i] = ((cl ushr (i * 8)) and 0xFFL).toByte()
        return poly1305(polyKey, msg)
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }
}
