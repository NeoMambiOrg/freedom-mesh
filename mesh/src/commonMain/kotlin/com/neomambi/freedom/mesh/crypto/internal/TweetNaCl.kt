// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.internal

/**
 * Literal port of TweetNaCl (Bernstein et al., 2014) — a small, widely
 * reviewed implementation of the Curve25519 primitives (X25519 + Ed25519).
 *
 * Field element ("gf") representation:
 *  - 16 limbs of type `Long`, each holding 16 bits of mantissa.
 *  - Limbs may grow during intermediate operations; they are reduced with
 *    `car25519` (carry propagation).
 *  - Modular arithmetic is over p = 2^255 - 19.
 *
 * For Ed25519, Edwards points are represented as 4 gf elements (X, Y, Z, T)
 * with T = XY/Z (extended Edwards coordinates).
 *
 * Validated against RFC 7748 §5.2 (X25519) and RFC 8032 §7.1 (Ed25519).
 */
internal object TweetNaCl {

    // ---- TweetNaCl constants ----

    private val gf0 = LongArray(16)
    private val gf1 = LongArray(16).apply { this[0] = 1 }
    private val _121665 = LongArray(16).apply { this[0] = 0xDB41; this[1] = 1 }

    /** D = -121665/121666 mod p, used in Edwards addition. */
    private val D = longArrayOf(
        0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
    )

    /** D2 = 2*D. */
    private val D2 = longArrayOf(
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
    )

    /** Punto base: X. */
    private val X = longArrayOf(
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
    )
    /** Base point: Y. */
    private val Y = longArrayOf(
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    )

    /** Order L of the Edwards25519 subgroup (32 bytes LE). */
    private val L = byteArrayOf(
        0xed.toByte(), 0xd3.toByte(), 0xf5.toByte(), 0x5c.toByte(),
        0x1a.toByte(), 0x63.toByte(), 0x12.toByte(), 0x58.toByte(),
        0xd6.toByte(), 0x9c.toByte(), 0xf7.toByte(), 0xa2.toByte(),
        0xde.toByte(), 0xf9.toByte(), 0xde.toByte(), 0x14.toByte(),
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    )

    // ============================================================
    // Field arithmetic (gf)
    // ============================================================

    private fun set25519(r: LongArray, a: LongArray) {
        for (i in 0..15) r[i] = a[i]
    }

    private fun car25519(o: LongArray) {
        for (i in 0..15) {
            o[i] += (1L shl 16)
            val c = o[i] shr 16
            val nextIdx = if (i < 15) i + 1 else 0
            val factor: Long = if (i == 15) 37L else 0L
            o[nextIdx] += c - 1 + factor * (c - 1)
            o[i] -= c shl 16
        }
    }

    private fun sel25519(p: LongArray, q: LongArray, b: Int) {
        val c = (b - 1).toLong().inv()
        for (i in 0..15) {
            val t = c and (p[i] xor q[i])
            p[i] = p[i] xor t
            q[i] = q[i] xor t
        }
    }

    private fun pack25519(o: ByteArray, n: LongArray) {
        val t = LongArray(16)
        val m = LongArray(16)
        for (i in 0..15) t[i] = n[i]
        car25519(t); car25519(t); car25519(t)
        for (j in 0..1) {
            m[0] = t[0] - 0xffed
            for (i in 1..14) {
                m[i] = t[i] - 0xffff - ((m[i - 1] shr 16) and 1)
                m[i - 1] = m[i - 1] and 0xffff
            }
            m[15] = t[15] - 0x7fff - ((m[14] shr 16) and 1)
            val b = (m[15] shr 16) and 1
            m[14] = m[14] and 0xffff
            sel25519(t, m, 1 - b.toInt())
        }
        for (i in 0..15) {
            o[2 * i] = (t[i] and 0xff).toByte()
            o[2 * i + 1] = ((t[i] shr 8) and 0xff).toByte()
        }
    }

    private fun unpack25519(o: LongArray, n: ByteArray) {
        for (i in 0..15) {
            o[i] = (n[2 * i].toLong() and 0xff) or ((n[2 * i + 1].toLong() and 0xff) shl 8)
        }
        o[15] = o[15] and 0x7fff
    }

    private fun A(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0..15) o[i] = a[i] + b[i]
    }

    private fun Z(o: LongArray, a: LongArray, b: LongArray) {
        for (i in 0..15) o[i] = a[i] - b[i]
    }

    private fun M(o: LongArray, a: LongArray, b: LongArray) {
        val t = LongArray(31)
        for (i in 0..15) for (j in 0..15) t[i + j] += a[i] * b[j]
        for (i in 0..14) t[i] += 38 * t[i + 16]
        for (i in 0..15) o[i] = t[i]
        car25519(o); car25519(o)
    }

    private fun S(o: LongArray, a: LongArray) = M(o, a, a)

    private fun inv25519(o: LongArray, i: LongArray) {
        val c = LongArray(16)
        for (a in 0..15) c[a] = i[a]
        for (a in 253 downTo 0) {
            S(c, c)
            if (a != 2 && a != 4) M(c, c, i)
        }
        for (a in 0..15) o[a] = c[a]
    }

    /** Modular square root used when unpacking Edwards points. */
    private fun pow2523(o: LongArray, i: LongArray) {
        val c = LongArray(16)
        for (a in 0..15) c[a] = i[a]
        for (a in 250 downTo 0) {
            S(c, c)
            if (a != 1) M(c, c, i)
        }
        for (a in 0..15) o[a] = c[a]
    }

    private fun neq25519(a: LongArray, b: LongArray): Int {
        val c = ByteArray(32); val d = ByteArray(32)
        pack25519(c, a); pack25519(d, b)
        var diff = 0
        for (i in 0..31) diff = diff or ((c[i].toInt() and 0xff) xor (d[i].toInt() and 0xff))
        return if (diff == 0) 0 else 1
    }

    private fun par25519(a: LongArray): Int {
        val d = ByteArray(32)
        pack25519(d, a)
        return d[0].toInt() and 1
    }

    // ============================================================
    // X25519 (RFC 7748 — crypto_scalarmult)
    // ============================================================

    fun cryptoScalarmult(out: ByteArray, scalar: ByteArray, point: ByteArray) {
        val z = ByteArray(32)
        val x = LongArray(80)
        val a = LongArray(16); val b = LongArray(16); val c = LongArray(16)
        val d = LongArray(16); val e = LongArray(16); val f = LongArray(16)

        for (i in 0..30) z[i] = scalar[i]
        z[31] = ((scalar[31].toInt() and 127) or 64).toByte()
        z[0] = (z[0].toInt() and 248).toByte()
        unpack25519(x, point)
        for (i in 0..15) {
            b[i] = x[i]
            c[i] = 0; d[i] = 0; a[i] = 0
        }
        a[0] = 1; d[0] = 1
        for (i in 254 downTo 0) {
            val r = ((z[i shr 3].toInt() ushr (i and 7)) and 1)
            sel25519(a, b, r)
            sel25519(c, d, r)
            A(e, a, c)
            Z(a, a, c)
            A(c, b, d)
            Z(b, b, d)
            S(d, e)
            S(f, a)
            M(a, c, a)
            M(c, b, e)
            A(e, a, c)
            Z(a, a, c)
            S(b, a)
            Z(c, d, f)
            M(a, c, _121665)
            A(a, a, d)
            M(c, c, a)
            M(a, d, f)
            M(d, b, x)
            S(b, e)
            sel25519(a, b, r)
            sel25519(c, d, r)
        }
        for (i in 0..15) {
            x[i + 16] = a[i]
            x[i + 32] = c[i]
            x[i + 48] = b[i]
            x[i + 64] = d[i]
        }
        val tmp1 = LongArray(16); val tmp2 = LongArray(16)
        for (i in 0..15) tmp1[i] = x[i + 32]
        inv25519(tmp2, tmp1)
        for (i in 0..15) tmp1[i] = x[i + 16]
        M(tmp1, tmp1, tmp2)
        pack25519(out, tmp1)
    }

    fun cryptoScalarmultBase(out: ByteArray, scalar: ByteArray) {
        val basePoint = ByteArray(32).also { it[0] = 9 }
        cryptoScalarmult(out, scalar, basePoint)
    }

    // ============================================================
    // Edwards25519 (RFC 8032 — crypto_sign / crypto_sign_open)
    // ============================================================

    private fun addPoint(p: Array<LongArray>, q: Array<LongArray>) {
        val a = LongArray(16); val b = LongArray(16); val c = LongArray(16)
        val d = LongArray(16); val t = LongArray(16); val e = LongArray(16)
        val f = LongArray(16); val g = LongArray(16); val h = LongArray(16)
        Z(a, p[1], p[0]); Z(t, q[1], q[0]); M(a, a, t)
        A(b, p[0], p[1]); A(t, q[0], q[1]); M(b, b, t)
        M(c, p[3], q[3]); M(c, c, D2)
        M(d, p[2], q[2]); A(d, d, d)
        Z(e, b, a); Z(f, d, c); A(g, d, c); A(h, b, a)
        M(p[0], e, f); M(p[1], h, g); M(p[2], g, f); M(p[3], e, h)
    }

    private fun cswapPoint(p: Array<LongArray>, q: Array<LongArray>, b: Int) {
        for (i in 0..3) sel25519(p[i], q[i], b)
    }

    private fun pack(r: ByteArray, p: Array<LongArray>) {
        val tx = LongArray(16); val ty = LongArray(16); val zi = LongArray(16)
        inv25519(zi, p[2])
        M(tx, p[0], zi)
        M(ty, p[1], zi)
        pack25519(r, ty)
        r[31] = (r[31].toInt() xor (par25519(tx) shl 7)).toByte()
    }

    private fun scalarmultPoint(p: Array<LongArray>, q: Array<LongArray>, s: ByteArray) {
        for (i in 0..15) { p[0][i] = 0; p[1][i] = 0; p[2][i] = 0; p[3][i] = 0 }
        p[1][0] = 1
        p[2][0] = 1
        for (i in 255 downTo 0) {
            val b = ((s[i / 8].toInt() ushr (i and 7)) and 1)
            cswapPoint(p, q, b)
            addPoint(q, p)
            addPoint(p, p)
            cswapPoint(p, q, b)
        }
    }

    private fun scalarbase(p: Array<LongArray>, s: ByteArray) {
        val q = arrayOf(LongArray(16), LongArray(16), LongArray(16), LongArray(16))
        set25519(q[0], X)
        set25519(q[1], Y)
        set25519(q[2], gf1)
        M(q[3], X, Y)
        scalarmultPoint(p, q, s)
    }

    /** Reduces x (64 bytes) mod L (order of Edwards25519) and writes it to r (32 bytes). */
    private fun modL(r: ByteArray, x: LongArray) {
        for (i in 63 downTo 32) {
            var carry = 0L
            var j = i - 32
            var k = i - 12
            while (j < k) {
                x[j] += carry - 16 * x[i] * L[j - (i - 32)].toLong().let { it and 0xff }
                carry = (x[j] + 128) shr 8
                x[j] -= carry shl 8
                j++
            }
            x[j] += carry
            x[i] = 0
        }
        var carry = 0L
        for (j in 0..31) {
            x[j] += carry - (x[31] shr 4) * L[j].toLong().let { it and 0xff }
            carry = x[j] shr 8
            x[j] = x[j] and 0xff
        }
        for (j in 0..31) x[j] -= carry * L[j].toLong().let { it and 0xff }
        for (i in 0..31) {
            x[i + 1] += x[i] shr 8
            r[i] = (x[i] and 0xff).toByte()
        }
    }

    private fun reduce(r: ByteArray) {
        val x = LongArray(64)
        for (i in 0..63) x[i] = r[i].toLong() and 0xff
        for (i in 0..63) r[i] = 0
        modL(r, x)
    }

    /**
     * Derives the Ed25519 public key from a 32-byte seed.
     * Reproduces the `crypto_sign_keypair_seed` procedure.
     */
    fun ed25519PublicKeyFromSeed(seed: ByteArray): ByteArray {
        require(seed.size == 32) { "seed must be 32 bytes" }
        val d = Chacha20Poly1305_sha512Hash(seed)  // SHA-512(seed) — through the common helper
        d[0] = (d[0].toInt() and 248).toByte()
        d[31] = (d[31].toInt() and 127).toByte()
        d[31] = (d[31].toInt() or 64).toByte()
        val p = arrayOf(LongArray(16), LongArray(16), LongArray(16), LongArray(16))
        scalarbase(p, d)
        val pk = ByteArray(32)
        pack(pk, p)
        return pk
    }

    /**
     * Signs `message` with `seed` (32 bytes). Returns a 64-byte signature.
     */
    fun ed25519Sign(message: ByteArray, seed: ByteArray): ByteArray {
        require(seed.size == 32) { "seed must be 32 bytes" }
        val d = Chacha20Poly1305_sha512Hash(seed)
        d[0] = (d[0].toInt() and 248).toByte()
        d[31] = (d[31].toInt() and 127).toByte()
        d[31] = (d[31].toInt() or 64).toByte()

        // Build pk on the fly (cleaner than taking it as a parameter)
        val p = arrayOf(LongArray(16), LongArray(16), LongArray(16), LongArray(16))
        scalarbase(p, d)
        val pk = ByteArray(32)
        pack(pk, p)

        // r = SHA-512(d[32..64] || message); reduce mod L
        val rInput = ByteArray(32 + message.size)
        for (i in 0..31) rInput[i] = d[i + 32]
        for (i in message.indices) rInput[32 + i] = message[i]
        val rHash = Chacha20Poly1305_sha512Hash(rInput)
        reduce(rHash)

        // R = r * B
        val R = arrayOf(LongArray(16), LongArray(16), LongArray(16), LongArray(16))
        scalarbase(R, rHash)
        val rPacked = ByteArray(32)
        pack(rPacked, R)

        // h = SHA-512(R || pk || message); reduce mod L
        val hInput = ByteArray(64 + message.size)
        for (i in 0..31) hInput[i] = rPacked[i]
        for (i in 0..31) hInput[32 + i] = pk[i]
        for (i in message.indices) hInput[64 + i] = message[i]
        val hHash = Chacha20Poly1305_sha512Hash(hInput)
        reduce(hHash)

        // S = (r + h*a) mod L. a = d[0..32] (clamped).
        val x = LongArray(64)
        for (i in 0..31) x[i] = rHash[i].toLong() and 0xff
        for (i in 0..31) for (j in 0..31) x[i + j] += (hHash[i].toLong() and 0xff) * (d[j].toLong() and 0xff)
        val s = ByteArray(32)
        modL(s, x)

        val signature = ByteArray(64)
        for (i in 0..31) signature[i] = rPacked[i]
        for (i in 0..31) signature[32 + i] = s[i]
        return signature
    }

    /**
     * Verifies an Ed25519 signature. Returns `true` if it is valid.
     */
    fun ed25519Verify(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean {
        if (signature.size != 64 || publicKey.size != 32) return false

        val q = arrayOf(LongArray(16), LongArray(16), LongArray(16), LongArray(16))
        if (unpackneg(q, publicKey) != 0) return false

        // h = SHA-512(R || pk || m); reduce mod L
        val hInput = ByteArray(32 + 32 + message.size)
        for (i in 0..31) hInput[i] = signature[i]                // R
        for (i in 0..31) hInput[32 + i] = publicKey[i]
        for (i in message.indices) hInput[64 + i] = message[i]
        val hHash = Chacha20Poly1305_sha512Hash(hInput)
        reduce(hHash)

        // p = h * (-A) where A is pk (note unpackneg returned -A)
        val p = arrayOf(LongArray(16), LongArray(16), LongArray(16), LongArray(16))
        scalarmultPoint(p, q, hHash)

        // p += s * B
        val sB = arrayOf(LongArray(16), LongArray(16), LongArray(16), LongArray(16))
        val s = ByteArray(32); for (i in 0..31) s[i] = signature[32 + i]
        scalarbase(sB, s)
        addPoint(p, sB)

        // pack(p) must equal R from signature
        val t = ByteArray(32)
        pack(t, p)
        var diff = 0
        for (i in 0..31) diff = diff or ((t[i].toInt() and 0xff) xor (signature[i].toInt() and 0xff))
        return diff == 0
    }

    /** Unpacks and negates an Edwards point (returns 0 on success, -1 if invalid). */
    private fun unpackneg(r: Array<LongArray>, p: ByteArray): Int {
        val t = LongArray(16); val chk = LongArray(16); val num = LongArray(16)
        val den = LongArray(16); val den2 = LongArray(16); val den4 = LongArray(16); val den6 = LongArray(16)
        set25519(r[2], gf1)
        unpack25519(r[1], p)
        S(num, r[1])
        M(den, num, D)
        Z(num, num, r[2])
        A(den, r[2], den)

        S(den2, den)
        S(den4, den2)
        M(den6, den4, den2)
        M(t, den6, num)
        M(t, t, den)

        pow2523(t, t)
        M(t, t, num)
        M(t, t, den)
        M(t, t, den)
        M(r[0], t, den)

        S(chk, r[0])
        M(chk, chk, den)
        if (neq25519(chk, num) != 0) M(r[0], r[0], I_VALUE)
        S(chk, r[0])
        M(chk, chk, den)
        if (neq25519(chk, num) != 0) return -1

        if (par25519(r[0]) == ((p[31].toInt() and 0xff) ushr 7)) {
            // negate r[0] for unpackneg
            Z(r[0], gf0, r[0])
        }
        M(r[3], r[0], r[1])
        return 0
    }

    /** Constant I = 2^((p-1)/4) in gf representation (sqrt(-1) in GF(p)). */
    private val I_VALUE = longArrayOf(
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
    )

    // ---- SHA-512 hook ----
    // This lives in commonMain. SHA-512 is provided by NoisePrimitives.sha512.
    // To avoid a circular dependency (NoisePrimitives → TweetNaCl →
    // NoisePrimitives.sha512), a slot is exposed here and wired from
    // NoisePrimitives.

    private var sha512Impl: ((ByteArray) -> ByteArray)? = null

    fun installSha512(impl: (ByteArray) -> ByteArray) {
        sha512Impl = impl
    }

    private fun Chacha20Poly1305_sha512Hash(input: ByteArray): ByteArray {
        val impl = sha512Impl ?: error("TweetNaCl.installSha512() not called")
        return impl(input).copyOf()
    }
}
