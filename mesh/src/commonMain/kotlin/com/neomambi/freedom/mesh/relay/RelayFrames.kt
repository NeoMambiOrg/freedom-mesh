// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.relay

/**
 * Codec for the relay wire format. Canonical specification:
 * `docs/RELAY_PROTOCOL.md`.
 *
 * Each binary WebSocket frame contains:
 *
 *   ┌─────────┬───────────────────────────┬─────────────────────────┐
 *   │ type(1) │ body_len(4, big-endian)   │ body (body_len bytes)   │
 *   └─────────┴───────────────────────────┴─────────────────────────┘
 *
 * Hard limit: `body_len ≤ 1 MiB`. Any larger frame is rejected locally,
 * without sending / parsing it.
 */
internal object RelayFrames {

    const val TYPE_HELLO: Byte = 0x01
    const val TYPE_REGISTER: Byte = 0x02
    const val TYPE_REGISTERED: Byte = 0x03
    const val TYPE_SEND: Byte = 0x04
    const val TYPE_DELIVER: Byte = 0x05
    const val TYPE_ACK: Byte = 0x06
    const val TYPE_PING: Byte = 0x07
    const val TYPE_PONG: Byte = 0x08

    @Suppress("NOTHING_TO_INLINE")
    private inline fun byte(b: Int): Byte = b.toByte()
    val TYPE_ERROR: Byte = byte(0xFF)

    const val MAX_BODY_LEN: Int = 1 shl 20 // 1 MiB

    /** `"neomambi-relay-v1\u0000"` — domain separator of the REGISTER signature (part of the wire protocol). */
    val DOMAIN_SEPARATOR: ByteArray = "neomambi-relay-v1\u0000".encodeToByteArray()

    data class Frame(val type: Byte, val body: ByteArray) {
        override fun equals(other: Any?): Boolean =
            other is Frame && type == other.type && body.contentEquals(other.body)
        override fun hashCode(): Int = type.toInt() * 31 + body.contentHashCode()
    }

    fun encode(type: Byte, body: ByteArray): ByteArray {
        require(body.size <= MAX_BODY_LEN) { "body too large: ${body.size}" }
        val out = ByteArray(5 + body.size)
        out[0] = type
        val len = body.size
        out[1] = ((len ushr 24) and 0xFF).toByte()
        out[2] = ((len ushr 16) and 0xFF).toByte()
        out[3] = ((len ushr 8) and 0xFF).toByte()
        out[4] = (len and 0xFF).toByte()
        body.copyInto(out, destinationOffset = 5)
        return out
    }

    fun decode(raw: ByteArray): Frame? {
        if (raw.size < 5) return null
        val len = ((raw[1].toInt() and 0xFF) shl 24) or
                  ((raw[2].toInt() and 0xFF) shl 16) or
                  ((raw[3].toInt() and 0xFF) shl 8) or
                   (raw[4].toInt() and 0xFF)
        if (len < 0 || len > MAX_BODY_LEN) return null
        if (raw.size - 5 != len) return null
        return Frame(raw[0], raw.copyOfRange(5, raw.size))
    }

    // -------- Body builders / parsers --------

    /** body HELLO = `version(1) || nonce(32) || server_ts_ms(8 BE)` */
    data class HelloBody(val version: Byte, val nonce: ByteArray, val serverTsMs: Long) {
        init { require(nonce.size == 32) }
    }

    fun parseHello(body: ByteArray): HelloBody? {
        if (body.size != 1 + 32 + 8) return null
        val nonce = body.copyOfRange(1, 33)
        val ts = readUInt64BE(body, 33)
        return HelloBody(body[0], nonce, ts)
    }

    /** body REGISTER = `signing_pub(32) || fingerprint(16) || client_ts_ms(8 BE) || signature(64)` */
    fun encodeRegister(
        signingPub: ByteArray,
        fingerprint: ByteArray,
        clientTsMs: Long,
        signature: ByteArray,
    ): ByteArray {
        require(signingPub.size == 32 && fingerprint.size == 16 && signature.size == 64)
        val out = ByteArray(32 + 16 + 8 + 64)
        signingPub.copyInto(out, 0)
        fingerprint.copyInto(out, 32)
        writeUInt64BE(clientTsMs, out, 48)
        signature.copyInto(out, 56)
        return out
    }

    /** body REGISTERED = `status(1) || pending_count(2 BE)` */
    data class RegisteredBody(val status: Byte, val pendingCount: Int)

    fun parseRegistered(body: ByteArray): RegisteredBody? {
        if (body.size != 3) return null
        val count = ((body[1].toInt() and 0xFF) shl 8) or (body[2].toInt() and 0xFF)
        return RegisteredBody(body[0], count)
    }

    /** body SEND = `dst_fingerprint(16) || msg_id(16) || payload[]` */
    fun encodeSend(dst: ByteArray, msgId: ByteArray, payload: ByteArray): ByteArray {
        require(dst.size == 16 && msgId.size == 16)
        val out = ByteArray(32 + payload.size)
        dst.copyInto(out, 0)
        msgId.copyInto(out, 16)
        payload.copyInto(out, 32)
        return out
    }

    /** body DELIVER = `src_fingerprint(16) || msg_id(16) || server_recv_ts(8 BE) || payload[]` */
    data class DeliverBody(
        val src: ByteArray,
        val msgId: ByteArray,
        val serverRecvTsMs: Long,
        val payload: ByteArray,
    )

    fun parseDeliver(body: ByteArray): DeliverBody? {
        if (body.size < 40) return null
        val src = body.copyOfRange(0, 16)
        val msgId = body.copyOfRange(16, 32)
        val ts = readUInt64BE(body, 32)
        val payload = body.copyOfRange(40, body.size)
        return DeliverBody(src, msgId, ts, payload)
    }

    /** body ACK = `msg_id(16)` */
    fun encodeAck(msgId: ByteArray): ByteArray {
        require(msgId.size == 16)
        return msgId.copyOf()
    }

    /** body ERROR = `code(2 BE) || utf8_message[]` */
    data class ErrorBody(val code: Int, val message: String)

    fun parseError(body: ByteArray): ErrorBody? {
        if (body.size < 2) return null
        val code = ((body[0].toInt() and 0xFF) shl 8) or (body[1].toInt() and 0xFF)
        val msg = body.copyOfRange(2, body.size).decodeToString()
        return ErrorBody(code, msg)
    }

    /**
     * Bytes the client signs in REGISTER:
     * `DOMAIN_SEPARATOR || hello_nonce(32) || client_ts_ms(8 BE) || fingerprint(16)`.
     */
    fun buildSignMessage(
        helloNonce: ByteArray,
        clientTsMs: Long,
        fingerprint: ByteArray,
    ): ByteArray {
        require(helloNonce.size == 32 && fingerprint.size == 16)
        val out = ByteArray(DOMAIN_SEPARATOR.size + 32 + 8 + 16)
        var off = 0
        DOMAIN_SEPARATOR.copyInto(out, off); off += DOMAIN_SEPARATOR.size
        helloNonce.copyInto(out, off); off += 32
        writeUInt64BE(clientTsMs, out, off); off += 8
        fingerprint.copyInto(out, off)
        return out
    }

    private fun readUInt64BE(buf: ByteArray, offset: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = (v shl 8) or (buf[offset + i].toLong() and 0xFF)
        }
        return v
    }

    private fun writeUInt64BE(value: Long, buf: ByteArray, offset: Int) {
        for (i in 0 until 8) {
            buf[offset + i] = ((value ushr (56 - i * 8)) and 0xFF).toByte()
        }
    }
}
