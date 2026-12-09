// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.identity

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ContactShareUrlTest {

    private val validPeer = "0123456789abcdef"
    private val validFp = "deadbeef".repeat(8) // 64 chars

    @Test
    fun roundtrip_with_plain_nickname() {
        val original = ContactShareUrl(validPeer, validFp, "Alice")
        val parsed = ContactShareUrl.parse(original.encode())
        assertEquals(original, parsed)
    }

    @Test
    fun roundtrip_with_unicode_nickname() {
        val original = ContactShareUrl(validPeer, validFp, "Mañana 🐢")
        val encoded = original.encode()
        val parsed = ContactShareUrl.parse(encoded)
        assertEquals(original, parsed, "encoded=$encoded")
    }

    @Test
    fun roundtrip_with_empty_nickname() {
        val original = ContactShareUrl(validPeer, validFp, "")
        val encoded = original.encode()
        // Without a nickname `n=` is omitted — it must still round-trip.
        val parsed = ContactShareUrl.parse(encoded)
        assertEquals(original, parsed)
    }

    @Test
    fun parse_rejects_non_neomambi_scheme() {
        assertNull(ContactShareUrl.parse("https://example.com/?p=$validPeer&f=$validFp"))
    }

    @Test
    fun parse_rejects_missing_required_fields() {
        assertNull(ContactShareUrl.parse("neomambi://contact?p=$validPeer"))
        assertNull(ContactShareUrl.parse("neomambi://contact?f=$validFp"))
    }

    @Test
    fun parse_rejects_malformed_hex() {
        assertNull(ContactShareUrl.parse("neomambi://contact?p=NOTHEXNOTHEX1234&f=$validFp"))
    }

    @Test
    fun parse_normalizes_uppercase_hex() {
        val parsed = ContactShareUrl.parse("neomambi://contact?p=${validPeer.uppercase()}&f=${validFp.uppercase()}&n=Bob")
        assertEquals(validPeer, parsed?.peerIdHex)
        assertEquals(validFp, parsed?.fingerprintHex)
    }

    @Test
    fun parse_ignores_unknown_query_params() {
        val parsed = ContactShareUrl.parse(
            "neomambi://contact?x=1&p=$validPeer&f=$validFp&n=Carol&y=ignored"
        )
        assertEquals("Carol", parsed?.nickname)
    }
}
