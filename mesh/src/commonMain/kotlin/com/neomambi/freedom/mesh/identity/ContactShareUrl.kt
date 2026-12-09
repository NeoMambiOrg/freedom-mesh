// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.identity

/**
 * Contact card serialised as a compact URI, suitable for a QR code.
 *
 *  Format: `neomambi://contact?p=<peerIdHex>&f=<fingerprintHex>&n=<urlEncodedNickname>`
 *
 *  - `peerIdHex`: 16 chars (8 bytes).
 *  - `fingerprintHex`: 64 chars (32 bytes) — SHA-256 of the Noise public key.
 *  - `nickname`: optional, percent-encoded.
 *
 * Design:
 *  - No binary JSON: the QR code should scan from printed copies / stickers
 *    and stay short; hex tends to pack better than base64 inside an
 *    alphanumeric QR code.
 *  - The parser ignores unknown keys for forward compatibility.
 */
data class ContactShareUrl(
    val peerIdHex: String,
    val fingerprintHex: String,
    val nickname: String,
    /** Noise X25519 public key (32 bytes, hex). Optional for compatibility with
     *  older QR codes; new QR codes always include it. */
    val noisePublicKeyHex: String? = null,
    /** Ed25519 signing public key (32 bytes, hex). Same note. The relay uses it
     *  for `fingerprint = SHA-256(signing_pub)[0:16]`. */
    val signingPublicKeyHex: String? = null,
) {
    init {
        require(peerIdHex.length == 16) { "peerIdHex must be 16 hex chars" }
        require(fingerprintHex.length == 64) { "fingerprintHex must be 64 hex chars" }
        require(peerIdHex.all { it.isHexDigit() }) { "peerIdHex must be hex" }
        require(fingerprintHex.all { it.isHexDigit() }) { "fingerprintHex must be hex" }
        noisePublicKeyHex?.let {
            require(it.length == 64) { "noisePublicKeyHex must be 64 hex chars" }
            require(it.all { c -> c.isHexDigit() }) { "noisePublicKeyHex must be hex" }
        }
        signingPublicKeyHex?.let {
            require(it.length == 64) { "signingPublicKeyHex must be 64 hex chars" }
            require(it.all { c -> c.isHexDigit() }) { "signingPublicKeyHex must be hex" }
        }
    }

    fun encode(): String = buildString {
        append(SCHEME)
        append("?p=").append(peerIdHex)
        append("&f=").append(fingerprintHex)
        if (nickname.isNotBlank()) {
            append("&n=").append(percentEncode(nickname))
        }
        noisePublicKeyHex?.let { append("&np=").append(it) }
        signingPublicKeyHex?.let { append("&sp=").append(it) }
    }

    companion object {
        const val SCHEME = "neomambi://contact"

        fun parse(input: String): ContactShareUrl? {
            val trimmed = input.trim()
            if (!trimmed.startsWith(SCHEME)) return null
            val queryStart = trimmed.indexOf('?')
            if (queryStart < 0) return null
            val params = trimmed.substring(queryStart + 1)
                .split('&')
                .mapNotNull { pair ->
                    val eq = pair.indexOf('=')
                    if (eq <= 0) null else pair.substring(0, eq) to percentDecode(pair.substring(eq + 1))
                }
                .toMap()
            val peerIdHex = params["p"]?.lowercase() ?: return null
            val fingerprintHex = params["f"]?.lowercase() ?: return null
            val nickname = params["n"] ?: ""
            val np = params["np"]?.lowercase()
            val sp = params["sp"]?.lowercase()
            return runCatching {
                ContactShareUrl(peerIdHex, fingerprintHex, nickname, np, sp)
            }.getOrNull()
        }
    }
}

private fun Char.isHexDigit(): Boolean =
    this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

/**
 * Minimal RFC 3986 percent-encoding: alphanumerics + `-`, `_`, `.`, `~` stay as
 * they are; everything else is encoded as `%XX` over the UTF-8 bytes.
 */
private fun percentEncode(value: String): String = buildString {
    for (byte in value.encodeToByteArray()) {
        val b = byte.toInt() and 0xFF
        val c = b.toChar()
        if (c.isLetterOrDigit() || c == '-' || c == '_' || c == '.' || c == '~') {
            append(c)
        } else {
            append('%')
            append(b.toString(16).uppercase().padStart(2, '0'))
        }
    }
}

private fun percentDecode(value: String): String {
    val bytes = ArrayList<Byte>(value.length)
    var i = 0
    while (i < value.length) {
        val c = value[i]
        when {
            c == '%' && i + 2 < value.length -> {
                val hex = value.substring(i + 1, i + 3)
                val b = runCatching { hex.toInt(16) }.getOrElse { return value }
                bytes += b.toByte()
                i += 3
            }
            c == '+' -> { bytes += ' '.code.toByte(); i++ }
            else -> { bytes += c.code.toByte(); i++ }
        }
    }
    return bytes.toByteArray().decodeToString()
}
