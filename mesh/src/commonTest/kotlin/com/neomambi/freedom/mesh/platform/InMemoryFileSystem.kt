// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

/**
 * In-memory [FileSystemAccess] for tests. Keeps bytes in a map keyed by path;
 * works for both Android and iOS targets in `commonTest`.
 */
class InMemoryFileSystem(
    private val cachePath: String = "/tmp/cache",
    private val documentsPath: String = "/tmp/documents",
) : FileSystemAccess {

    private val files = mutableMapOf<String, ByteArray>()

    override fun cacheDir(): String = cachePath
    override fun documentsDir(): String = documentsPath

    override fun read(path: String): ByteArray = files[path]?.copyOf() ?: ByteArray(0)

    override fun write(path: String, bytes: ByteArray) {
        files[path] = bytes.copyOf()
    }

    override fun delete(path: String) {
        files.remove(path)
    }

    override fun exists(path: String): Boolean = path in files

    fun snapshot(): Map<String, ByteArray> = files.mapValues { it.value.copyOf() }
}
