// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.identity

import com.neomambi.freedom.mesh.crypto.KeyPair
import com.neomambi.freedom.mesh.crypto.NoisePrimitives
import com.neomambi.freedom.mesh.platform.SecureStorage
import com.neomambi.freedom.mesh.platform.SecureStorageKeys
import com.neomambi.freedom.mesh.protocol.ProtocolConstants
import com.russhwolf.settings.Settings
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Manages the user's identity. Loads or generates it at startup and exposes
 * the fingerprint and nickname to the rest of the app through StateFlows.
 *
 * Cryptographic identity → SecureStorage (encrypted at rest).
 * Nickname → multiplatform-settings (regular preferences).
 */
class IdentityManager(
    private val secureStorage: SecureStorage,
    private val settings: Settings,
) {

    private val _identity = MutableStateFlow<DeviceIdentity?>(null)
    val identity: StateFlow<DeviceIdentity?> = _identity.asStateFlow()

    private val _nickname = MutableStateFlow(settings.getStringOrNull(KEY_NICKNAME) ?: "")
    val nickname: StateFlow<String> = _nickname.asStateFlow()

    /**
     * Initialises the identity: loads the existing one or generates a new one.
     * Idempotent: later calls do not regenerate it.
     */
    fun initialize(): DeviceIdentity {
        _identity.value?.let { return it }
        val loaded = loadFromStorage() ?: generateAndPersist()
        _identity.value = loaded
        return loaded
    }

    fun setNickname(value: String) {
        val trimmed = value.trim().take(64)
        _nickname.value = trimmed
        settings.putString(KEY_NICKNAME, trimmed)
    }

    /**
     * Returns the static X25519 [KeyPair] for Noise, deriving the public key from
     * the private one. Returns `null` if the platform does not implement X25519 —
     * the caller (MeshService) then falls back to plaintext.
     */
    fun noiseStaticKeyPairOrNull(): KeyPair? {
        val priv = _identity.value?.noiseStaticPrivate ?: return null
        return runCatching {
            KeyPair(priv, NoisePrimitives.x25519PublicKeyFromPrivate(priv))
        }.getOrNull()
    }

    /** 32-byte public view of the Noise key. Useful to build ANNOUNCEs. */
    fun noisePublicKeyOrNull(): ByteArray? = noiseStaticKeyPairOrNull()?.publicKey

    /** 32-byte Ed25519 public view derived from the seed. Null if not implemented. */
    fun signingPublicKeyOrNull(): ByteArray? {
        val seed = _identity.value?.signingPrivateSeed ?: return null
        return runCatching { NoisePrimitives.ed25519PublicKeyFromSeed(seed) }.getOrNull()
    }

    /**
     * Deletes the whole cryptographic identity + nickname. The next call to
     * [initialize] generates a fresh identity.
     *
     * @return `true` only if, reading the storage back, neither the keys nor the
     *   name remain. A deletion that cannot be confirmed is not assumed.
     */
    fun reset(): Boolean {
        secureStorage.delete(SecureStorageKeys.IDENTITY_NOISE_PRIV)
        secureStorage.delete(SecureStorageKeys.IDENTITY_SIGNING_PRIV)
        settings.remove(KEY_NICKNAME)
        _identity.value = null
        _nickname.value = ""
        return !secureStorage.contains(SecureStorageKeys.IDENTITY_NOISE_PRIV) &&
            !secureStorage.contains(SecureStorageKeys.IDENTITY_SIGNING_PRIV) &&
            !settings.hasKey(KEY_NICKNAME)
    }

    private fun loadFromStorage(): DeviceIdentity? {
        val noise = secureStorage.get(SecureStorageKeys.IDENTITY_NOISE_PRIV) ?: return null
        val signing = secureStorage.get(SecureStorageKeys.IDENTITY_SIGNING_PRIV) ?: return null
        if (noise.size != ProtocolConstants.NOISE_KEY_SIZE) return null
        if (signing.size != ProtocolConstants.ED25519_KEY_SIZE) return null
        return DeviceIdentity(noise, signing)
    }

    private fun generateAndPersist(): DeviceIdentity {
        val identity = DeviceIdentity.generate()
        secureStorage.put(SecureStorageKeys.IDENTITY_NOISE_PRIV, identity.noiseStaticPrivate)
        secureStorage.put(SecureStorageKeys.IDENTITY_SIGNING_PRIV, identity.signingPrivateSeed)
        return identity
    }

    companion object {
        private const val KEY_NICKNAME = "user.nickname"
    }
}
