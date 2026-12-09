// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import android.content.Context
import com.neomambi.freedom.mesh.FreedomMesh
import android.util.Base64
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

private class AndroidSecureStorage(context: Context, fileName: String) : SecureStorage {

    private val masterKey: MasterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs = EncryptedSharedPreferences.create(
        context,
        fileName,
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    override fun put(key: String, value: ByteArray) {
        prefs.edit().putString(key, Base64.encodeToString(value, Base64.NO_WRAP)).apply()
    }

    override fun get(key: String): ByteArray? =
        prefs.getString(key, null)?.let { Base64.decode(it, Base64.NO_WRAP) }

    override fun delete(key: String) {
        prefs.edit().remove(key).apply()
    }

    override fun clear() {
        prefs.edit().clear().apply()
    }

    override fun contains(key: String): Boolean = prefs.contains(key)
}

actual class SecureStorageFactory actual constructor(private val namespace: String) {
    actual constructor() : this(DEFAULT_NAMESPACE)

    /** Backed by `EncryptedSharedPreferences`; [namespace] is the preferences file name. */
    actual fun create(): SecureStorage = AndroidSecureStorage(FreedomMesh.context, namespace)

    private companion object {
        const val DEFAULT_NAMESPACE = "freedom_mesh_secure"
    }
}
