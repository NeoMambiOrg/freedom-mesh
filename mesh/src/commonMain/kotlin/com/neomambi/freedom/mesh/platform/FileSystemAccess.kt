// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.platform

/**
 * Minimal file access the mesh needs to store received attachments. The host
 * application provides the implementation (and decides where files live).
 */
interface FileSystemAccess {
    /** Directory for files that may be evicted by the OS. */
    fun cacheDir(): String

    /** Directory for files that must survive until the user deletes them. */
    fun documentsDir(): String

    fun read(path: String): ByteArray
    fun write(path: String, bytes: ByteArray)
    fun delete(path: String)
    fun exists(path: String): Boolean
}
