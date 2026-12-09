// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.identity

import com.neomambi.freedom.mesh.platform.SecureStorage
import com.neomambi.freedom.mesh.platform.SecureStorageKeys
import com.russhwolf.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class IdentityResetTest {

    @Test
    fun complete_only_when_every_stage_confirms() = runTest {
        val outcome = IdentityReset(
            listOf(
                IdentityReset.Stage("a") { true },
                IdentityReset.Stage("b") { true },
            ),
        ).run()
        assertTrue(outcome.isComplete)
        assertEquals(emptyList(), outcome.failedStages)
    }

    @Test
    fun a_failing_stage_does_not_stop_the_rest_and_is_reported() = runTest {
        val ran = mutableListOf<String>()
        val outcome = IdentityReset(
            listOf(
                IdentityReset.Stage("conversations") { ran += "conversations"; false },
                IdentityReset.Stage("attachments") { ran += "attachments"; error("disk full") },
                IdentityReset.Stage("identity") { ran += "identity"; true },
            ),
        ).run()
        assertEquals(listOf("conversations", "attachments", "identity"), ran)
        assertFalse(outcome.isComplete)
        assertEquals(listOf("conversations", "attachments"), outcome.failedStages)
    }

    @Test
    fun cancellation_is_not_swallowed() = runTest {
        assertFailsWith<CancellationException> {
            IdentityReset(listOf(IdentityReset.Stage("x") { throw CancellationException("out") })).run()
        }
    }

    @Test
    fun identity_manager_reset_confirms_keys_and_nickname_are_gone() {
        val storage = MemorySecureStorage()
        val settings = MemorySettings()
        val manager = IdentityManager(storage, settings)
        val first = manager.initialize()
        manager.setNickname("Ana")
        assertTrue(storage.contains(SecureStorageKeys.IDENTITY_NOISE_PRIV))

        assertTrue(manager.reset())
        assertFalse(storage.contains(SecureStorageKeys.IDENTITY_NOISE_PRIV))
        assertFalse(storage.contains(SecureStorageKeys.IDENTITY_SIGNING_PRIV))
        assertEquals("", manager.nickname.value)

        val second = manager.initialize()
        assertNotEquals(first.peerID, second.peerID)
    }

    @Test
    fun identity_manager_reset_reports_a_delete_that_did_not_stick() {
        // A storage that ignores deletions: the reset cannot be reported as done even
        // though the in-memory identity was already cleared.
        val storage = object : SecureStorage by MemorySecureStorage() {
            override fun delete(key: String) = Unit
        }
        val manager = IdentityManager(storage, MemorySettings())
        manager.initialize()
        assertFalse(manager.reset())
    }

    /** In-memory Settings (the multiplatform-settings test artifact is not on the classpath). */
    private class MemorySettings : Settings {
        private val map = mutableMapOf<String, Any>()
        override val keys: Set<String> get() = map.keys.toSet()
        override val size: Int get() = map.size
        override fun clear() = map.clear()
        override fun remove(key: String) { map.remove(key) }
        override fun hasKey(key: String): Boolean = key in map
        override fun putInt(key: String, value: Int) { map[key] = value }
        override fun getInt(key: String, defaultValue: Int): Int = map[key] as? Int ?: defaultValue
        override fun getIntOrNull(key: String): Int? = map[key] as? Int
        override fun putLong(key: String, value: Long) { map[key] = value }
        override fun getLong(key: String, defaultValue: Long): Long = map[key] as? Long ?: defaultValue
        override fun getLongOrNull(key: String): Long? = map[key] as? Long
        override fun putString(key: String, value: String) { map[key] = value }
        override fun getString(key: String, defaultValue: String): String = map[key] as? String ?: defaultValue
        override fun getStringOrNull(key: String): String? = map[key] as? String
        override fun putFloat(key: String, value: Float) { map[key] = value }
        override fun getFloat(key: String, defaultValue: Float): Float = map[key] as? Float ?: defaultValue
        override fun getFloatOrNull(key: String): Float? = map[key] as? Float
        override fun putDouble(key: String, value: Double) { map[key] = value }
        override fun getDouble(key: String, defaultValue: Double): Double = map[key] as? Double ?: defaultValue
        override fun getDoubleOrNull(key: String): Double? = map[key] as? Double
        override fun putBoolean(key: String, value: Boolean) { map[key] = value }
        override fun getBoolean(key: String, defaultValue: Boolean): Boolean = map[key] as? Boolean ?: defaultValue
        override fun getBooleanOrNull(key: String): Boolean? = map[key] as? Boolean
    }

    private class MemorySecureStorage : SecureStorage {
        private val map = mutableMapOf<String, ByteArray>()
        override fun put(key: String, value: ByteArray) { map[key] = value.copyOf() }
        override fun get(key: String): ByteArray? = map[key]?.copyOf()
        override fun delete(key: String) { map.remove(key) }
        override fun clear() = map.clear()
        override fun contains(key: String): Boolean = key in map
    }
}
