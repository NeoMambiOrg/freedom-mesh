// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.internal

import com.neomambi.freedom.mesh.util.hexToByteArray
import com.neomambi.freedom.mesh.util.toHexString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** RFC 8439 §2.8.2 test vector validation for the pure Kotlin port. */
class Chacha20Poly1305InternalTest {

    @Test
    fun rfc8439_2_8_2_seal_open_roundtrip() {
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
            "b61161ae10b594f09e26a7e902ecbd0600691").hexToByteArray()

        val ct = Chacha20Poly1305.seal(key, nonce, plaintext, ad)
        assertEquals(expected.toHexString(), ct.toHexString())

        val decrypted = Chacha20Poly1305.open(key, nonce, ct, ad)
        assertContentEquals(plaintext, decrypted)
    }
}
