// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

/**
 * Secure byte storage (Keychain on iOS / EncryptedSharedPreferences on Android).
 * Reserved for private keys and the identity cache.
 */
interface SecureStorage {
    fun put(key: String, value: ByteArray)
    fun get(key: String): ByteArray?
    fun delete(key: String)
    fun clear()
    fun contains(key: String): Boolean
}

/** Factory that builds the platform-specific [SecureStorage]. */
expect class SecureStorageFactory(namespace: String) {
    /** Uses the SDK's default namespace. */
    constructor()

    fun create(): SecureStorage
}

/** Canonical keys used by the offline stack. */
object SecureStorageKeys {
    const val IDENTITY_NOISE_PRIV = "identity.noise.static.priv"
    const val IDENTITY_SIGNING_PRIV = "identity.signing.priv"
    const val IDENTITY_CACHE_V2 = "identity.cache.v2"
    const val IDENTITY_CACHE_AES_KEY = "identity.cache.aesKey"
    const val NOSTR_DEVICE_SEED = "nostr.device.seed"
}
