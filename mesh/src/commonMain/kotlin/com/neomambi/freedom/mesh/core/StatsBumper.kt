// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

/**
 * Minimal interface MeshService uses to bump counters. It decouples the
 * service from the statistics backend — tests pass [NoOp].
 */
interface StatsBumper {
    fun packetRelayed(byteCount: Int)
    fun packetReceived(byteCount: Int)
    fun packetSent(byteCount: Int)
    fun messageDecrypted()
    fun peerSeen()

    object NoOp : StatsBumper {
        override fun packetRelayed(byteCount: Int) {}
        override fun packetReceived(byteCount: Int) {}
        override fun packetSent(byteCount: Int) {}
        override fun messageDecrypted() {}
        override fun peerSeen() {}
    }
}
