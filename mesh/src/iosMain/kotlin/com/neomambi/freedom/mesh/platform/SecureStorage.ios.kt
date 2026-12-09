// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreFoundation.CFDictionaryAddValue
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFDictionaryRef
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFStringRef
import platform.CoreFoundation.CFTypeRef
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Foundation.CFBridgingRelease
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSData
import platform.Foundation.NSUserDefaults
import platform.Foundation.create
import platform.Security.SecItemAdd
import platform.Security.SecItemCopyMatching
import platform.Security.SecItemDelete
import platform.Security.SecItemUpdate
import platform.Security.errSecDuplicateItem
import platform.Security.errSecItemNotFound
import platform.Security.errSecSuccess
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrAccount
import platform.Security.kSecAttrService
import platform.Security.kSecClass
import platform.Security.kSecClassGenericPassword
import platform.Security.kSecMatchLimit
import platform.Security.kSecMatchLimitOne
import platform.Security.kSecReturnData
import platform.Security.kSecValueData
import platform.posix.memcpy
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * iOS [SecureStorage] backed by the Keychain (`kSecClassGenericPassword` items
 * under the given service namespace, one account per key).
 *
 * - `AfterFirstUnlockThisDeviceOnly` accessibility: background BLE relaying
 *   needs to read the identity while the phone is locked (after the first
 *   unlock), and `ThisDeviceOnly` keeps the keys out of iCloud/iTunes backups
 *   and device migrations.
 * - Migration: older versions of the reference app stored these bytes in
 *   `NSUserDefaults` (prefix [LEGACY_PREFIX]). The first read of a key that is
 *   not in the Keychain copies it from there, checks that it reads back
 *   identically and only then deletes the old copy, so the identity is kept.
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class, ExperimentalEncodingApi::class)
internal class IosKeychainStorage(
    private val service: String,
    private val legacy: NSUserDefaults = NSUserDefaults.standardUserDefaults,
) : SecureStorage {

    init {
        dropLeftoversFromPreviousInstall()
    }

    override fun put(key: String, value: ByteArray) {
        check(write(key, value)) { "Keychain: could not store $key" }
        removeLegacy(key)
    }

    override fun get(key: String): ByteArray? = read(key) ?: migrateLegacy(key)

    override fun delete(key: String) {
        query(key) { SecItemDelete(it) }
        removeLegacy(key)
    }

    override fun clear() {
        query(null) { SecItemDelete(it) }
        legacy.dictionaryRepresentation().keys.forEach { raw ->
            val k = raw as? String ?: return@forEach
            if (k.startsWith(LEGACY_PREFIX)) legacy.removeObjectForKey(k)
        }
    }

    override fun contains(key: String): Boolean = get(key) != null

    // ------------------------------------------------------------ Keychain

    private fun write(key: String, value: ByteArray): Boolean {
        val data = value.toNSData()
        val dataRef = CFBridgingRetain(data)
        try {
            val added = query(key, kSecValueData to dataRef, kSecAttrAccessible to kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly) {
                SecItemAdd(it, null)
            }
            if (added == errSecSuccess) return true
            if (added != errSecDuplicateItem) return false
            val updated = query(key) { q ->
                cfDictionary(kSecValueData to dataRef, kSecAttrAccessible to kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly) { attrs ->
                    SecItemUpdate(q, attrs)
                }
            }
            return updated == errSecSuccess
        } finally {
            CFRelease(dataRef)
        }
    }

    private fun read(key: String): ByteArray? = memScoped {
        val result = alloc<CFTypeRefVar>()
        val status = query(key, kSecReturnData to kCFBooleanTrue, kSecMatchLimit to kSecMatchLimitOne) {
            SecItemCopyMatching(it, result.ptr)
        }
        when (status) {
            errSecSuccess -> (CFBridgingRelease(result.value) as? NSData)?.toByteArray()
            errSecItemNotFound -> null
            else -> null
        }
    }

    private inline fun <T> query(key: String?, vararg extra: Pair<CFStringRef?, CFTypeRef?>, block: (CFDictionaryRef?) -> T): T {
        val serviceRef = CFBridgingRetain(service)
        val accountRef = key?.let { CFBridgingRetain(it) }
        try {
            val items = buildList<Pair<CFStringRef?, CFTypeRef?>> {
                add(kSecClass to kSecClassGenericPassword)
                add(kSecAttrService to serviceRef)
                if (accountRef != null) add(kSecAttrAccount to accountRef)
                addAll(extra)
            }
            return cfDictionary(*items.toTypedArray(), block = block)
        } finally {
            CFRelease(serviceRef)
            accountRef?.let { CFRelease(it) }
        }
    }

    private inline fun <T> cfDictionary(vararg items: Pair<CFStringRef?, CFTypeRef?>, block: (CFDictionaryRef?) -> T): T {
        val dict = CFDictionaryCreateMutable(null, items.size.convert(), kCFTypeDictionaryKeyCallBacks.ptr, kCFTypeDictionaryValueCallBacks.ptr)
        try {
            items.forEach { (k, v) -> CFDictionaryAddValue(dict, k, v) }
            return block(dict)
        } finally {
            CFRelease(dict)
        }
    }

    // ------------------------------------------------------------ migration

    private fun migrateLegacy(key: String): ByteArray? {
        val encoded = legacy.stringForKey(LEGACY_PREFIX + key) ?: return null
        val bytes = runCatching { Base64.decode(encoded) }.getOrNull() ?: return null
        if (write(key, bytes) && read(key)?.contentEquals(bytes) == true) {
            removeLegacy(key)
        }
        return bytes
    }

    private fun removeLegacy(key: String) {
        legacy.removeObjectForKey(LEGACY_PREFIX + key)
    }

    /**
     * Keychain items survive uninstalling the app, but `NSUserDefaults` does not.
     * Someone who deletes the app expects to start with a new identity, so on the
     * first run of each installation (without the [INSTALL_MARK] marker) items
     * from a previous installation are deleted. If there are keys in the old
     * format (upgrade from an older version) nothing is touched: they are migrated
     * on first read.
     */
    private fun dropLeftoversFromPreviousInstall() {
        if (legacy.boolForKey(INSTALL_MARK)) return
        val upgrading = legacy.dictionaryRepresentation().keys.any { (it as? String)?.startsWith(LEGACY_PREFIX) == true }
        if (!upgrading) query(null) { SecItemDelete(it) }
        legacy.setBool(true, forKey = INSTALL_MARK)
    }

    companion object {
        private const val LEGACY_PREFIX = "neomambi.secure."
        private const val INSTALL_MARK = "neomambi.keychain.installed"
    }
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
private fun ByteArray.toNSData(): NSData = if (isEmpty()) NSData() else usePinned {
    NSData.create(bytes = it.addressOf(0), length = size.convert())
}

@OptIn(ExperimentalForeignApi::class)
private fun NSData.toByteArray(): ByteArray {
    val out = ByteArray(length.toInt())
    if (out.isNotEmpty()) out.usePinned { memcpy(it.addressOf(0), bytes, length) }
    return out
}

actual class SecureStorageFactory actual constructor(private val namespace: String) {
    actual constructor() : this(DEFAULT_NAMESPACE)

    /** Backed by the Keychain; [namespace] is the `kSecAttrService` of every item. */
    actual fun create(): SecureStorage = IosKeychainStorage(service = namespace)

    private companion object {
        const val DEFAULT_NAMESPACE = "com.neomambi.freedom.mesh.secure"
    }
}
