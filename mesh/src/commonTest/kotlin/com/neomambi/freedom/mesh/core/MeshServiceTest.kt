// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.crypto.KeyPair
import com.neomambi.freedom.mesh.crypto.noise.NoiseSessionManager
import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.platform.InMemoryFileSystem
import com.neomambi.freedom.mesh.protocol.FragmentManager
import com.neomambi.freedom.mesh.protocol.ProtocolConstants
import com.neomambi.freedom.mesh.transport.InMemoryNet
import com.neomambi.freedom.mesh.transport.Transport
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * End-to-end tests of [MeshService] using [InMemoryNet]. They cover the
 * canonical topologies (line, ring) and the main invariants: broadcasts
 * propagate, deduplication works, TTL runs out.
 *
 * All of them pass `periodicAnnounceMs = 0L` so the endless announce loop does
 * not keep `advanceUntilIdle()` from finishing.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class MeshServiceTest {

    private class Node(
        val id: String,
        val transport: Transport,
        val service: MeshService,
        val fileSystem: InMemoryFileSystem,
    )

    private fun TestScope.buildNode(
        id: String,
        transport: Transport,
        withNoise: Boolean = false,
        currentIdentity: () -> TestIdentity = { identityOf(id) },
        clockMs: () -> Long,
    ): Node {
        val identity = currentIdentity()
        // `withNoise` controls whether the node can *encrypt* (otherwise `sendPrivate`
        // falls back to plaintext). The Noise public key it announces is real in both
        // cases, because its PeerID is derived from it and receivers validate that
        // correspondence before accepting the ANNOUNCE.
        val noiseKp: KeyPair? =
            if (withNoise) KeyPair(identity.noisePrivate, identity.noisePublic) else null
        val fs = InMemoryFileSystem(cachePath = "/cache-$id", documentsPath = "/docs-$id")
        val service = MeshService(
            transport = transport,
            deduplicator = MessageDeduplicator(capacity = 256),
            recentPackets = RecentPacketStore(capacity = 64),
            peerManager = PeerManager(clockMs),
            relayPolicy = RelayPolicy(),
            noiseSessions = NoiseSessionManager { noiseKp ?: error("Noise KeyPair not available") },
            fragmentManager = FragmentManager(now = clockMs),
            storeAndForward = StoreAndForwardCache(now = clockMs),
            fileSystem = fs,
            nowMs = clockMs,
            scope = this,
            myPeerId = identity.peerId,
            myNickname = { "Node-$id" },
            myNoisePublicKey = identity.noisePublic,
            mySigningPublicKey = identity.signingPublic,
            mySigningPrivateSeed = { currentIdentity().signingSeed },
            myNoiseStaticKeyPair = { noiseKp },
            randomUuid = { "uuid-$id-${com.neomambi.freedom.mesh.crypto.PrimitivesProvider.secureRandom(4).joinToString("") { b -> ((b.toInt() and 0xFF)).toString(16).padStart(2, '0') }}" },
        )
        return Node(id, transport, service, fs)
    }

    @Test
    fun three_nodes_in_line_broadcast_propagates() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        val tc = net.createNode("C")
        net.wire("A", "B")
        net.wire("B", "C")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        val c = buildNode("C", tc) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        c.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsB = mutableListOf<IncomingChatMessage>()
        val msgsC = mutableListOf<IncomingChatMessage>()
        val jobB = launch { b.service.incomingChat.collect { if (!it.isOwnEcho) msgsB += it } }
        val jobC = launch { c.service.incomingChat.collect { if (!it.isOwnEcho) msgsC += it } }
        advanceUntilIdle()

        clock = 1_000L
        a.service.sendBroadcast("hello from A")
        advanceUntilIdle()

        assertEquals(listOf("hello from A"), msgsB.map { it.content })
        assertEquals(listOf("hello from A"), msgsC.map { it.content })

        jobB.cancelAndJoin()
        jobC.cancelAndJoin()
        a.service.stop(); b.service.stop(); c.service.stop()
    }

    @Test
    fun ring_four_nodes_dedup_no_double_delivery() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        val tc = net.createNode("C")
        val td = net.createNode("D")
        net.wire("A", "B")
        net.wire("B", "C")
        net.wire("C", "D")
        net.wire("D", "A")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        val c = buildNode("C", tc) { clock }
        val d = buildNode("D", td) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        c.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        d.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsB = mutableListOf<IncomingChatMessage>()
        val msgsC = mutableListOf<IncomingChatMessage>()
        val msgsD = mutableListOf<IncomingChatMessage>()
        val jobB = launch { b.service.incomingChat.collect { if (!it.isOwnEcho) msgsB += it } }
        val jobC = launch { c.service.incomingChat.collect { if (!it.isOwnEcho) msgsC += it } }
        val jobD = launch { d.service.incomingChat.collect { if (!it.isOwnEcho) msgsD += it } }

        clock = 1_000L
        a.service.sendBroadcast("ring")
        advanceUntilIdle()

        assertEquals(listOf("ring"), msgsB.map { it.content }, "B must receive exactly 1")
        assertEquals(listOf("ring"), msgsC.map { it.content }, "C must receive exactly 1")
        assertEquals(listOf("ring"), msgsD.map { it.content }, "D must receive exactly 1")

        jobB.cancelAndJoin(); jobC.cancelAndJoin(); jobD.cancelAndJoin()
        a.service.stop(); b.service.stop(); c.service.stop(); d.service.stop()
    }

    @Test
    fun line_nine_nodes_ttl_exhausts() = runTest(UnconfinedTestDispatcher()) {
        // TTL=7 reaches nodes at distance 1..7. With 9 nodes in a line (A..I),
        // I is at distance 8 — out of reach.
        val net = InMemoryNet()
        val ids = listOf("A", "B", "C", "D", "E", "F", "G", "H", "I")
        val transports = ids.associateWith { net.createNode(it) }
        for (i in 0 until ids.size - 1) net.wire(ids[i], ids[i + 1])

        var clock = 0L
        val nodes = ids.associateWith { buildNode(it, transports.getValue(it)) { clock } }
        nodes.values.forEach { it.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L) }
        advanceUntilIdle()

        val received = ids.associateWith { mutableListOf<IncomingChatMessage>() }
        val collectors = ids.map { id ->
            launch {
                nodes.getValue(id).service.incomingChat.collect {
                    if (!it.isOwnEcho) received.getValue(id) += it
                }
            }
        }
        advanceUntilIdle()

        clock = 1_000L
        nodes.getValue("A").service.sendBroadcast("ttl-test")
        advanceUntilIdle()

        assertEquals(1, received.getValue("H").size, "H (distance 7) must receive")
        assertEquals(0, received.getValue("I").size, "I (distance 8) must NOT receive")

        collectors.forEach { it.cancelAndJoin() }
        nodes.values.forEach { it.service.stop() }
    }

    @Test
    fun announce_populates_peer_manager() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        net.wire("A", "B")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        // Announce explicitly once both nodes have subscribed to their incoming.
        a.service.announceSelf()
        b.service.announceSelf()
        advanceUntilIdle()

        val peersA = a.service.peers.value
        val peersB = b.service.peers.value
        assertTrue(peerOf("B") in peersA, "A must know B after the announce")
        assertTrue(peerOf("A") in peersB, "B must know A after the announce")
        assertEquals("Node-B", peersA[peerOf("B")]?.nickname)
        assertEquals("Node-A", peersB[peerOf("A")]?.nickname)

        a.service.stop(); b.service.stop()
    }

    @Test
    fun private_message_only_seen_by_recipient() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        val tc = net.createNode("C")
        net.wire("A", "B")
        net.wire("B", "C")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        val c = buildNode("C", tc) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        c.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsB = mutableListOf<IncomingChatMessage>()
        val msgsC = mutableListOf<IncomingChatMessage>()
        val jobB = launch { b.service.incomingChat.collect { if (!it.isOwnEcho) msgsB += it } }
        val jobC = launch { c.service.incomingChat.collect { if (!it.isOwnEcho) msgsC += it } }

        clock = 5_000L
        a.service.sendPrivate(to = peerOf("C"), content = "for C only")
        advanceUntilIdle()

        assertEquals(0, msgsB.size, "B must not deliver to its consumer (relay only)")
        assertEquals(1, msgsC.size, "C must receive the private message")
        assertEquals("for C only", msgsC.first().content)
        assertTrue(msgsC.first().isPrivate)

        jobB.cancelAndJoin(); jobC.cancelAndJoin()
        a.service.stop(); b.service.stop(); c.service.stop()
    }

    @Test
    fun noise_encrypted_private_through_relay() = runTest(UnconfinedTestDispatcher()) {
        // If Noise is not available on this platform, skip silently.
        val noiseProbe = runCatching {
            com.neomambi.freedom.mesh.crypto.NoisePrimitives.x25519GenerateKeyPair()
        }.getOrNull() ?: return@runTest

        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        val tc = net.createNode("C")
        net.wire("A", "B")
        net.wire("B", "C")
        var clock = 0L
        val a = buildNode("A", ta, withNoise = true) { clock }
        val b = buildNode("B", tb, withNoise = true) { clock }
        val c = buildNode("C", tc, withNoise = true) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        c.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsB = mutableListOf<IncomingChatMessage>()
        val msgsC = mutableListOf<IncomingChatMessage>()
        val jobB = launch { b.service.incomingChat.collect { if (!it.isOwnEcho) msgsB += it } }
        val jobC = launch { c.service.incomingChat.collect { if (!it.isOwnEcho) msgsC += it } }
        advanceUntilIdle()

        clock = 5_000L
        // A starts a Noise XX handshake with C and sends an encrypted private message.
        a.service.sendPrivate(to = peerOf("C"), content = "for C, encrypted")
        advanceUntilIdle()

        assertEquals(0, msgsB.size, "B must not see the content (opaque relay only)")
        assertEquals(1, msgsC.size, "C must receive the private message")
        val received = msgsC.first()
        assertEquals("for C, encrypted", received.content)
        assertTrue(received.isPrivate)
        assertTrue(received.isEncrypted, "must be marked as Noise-encrypted")

        jobB.cancelAndJoin(); jobC.cancelAndJoin()
        a.service.stop(); b.service.stop(); c.service.stop()
    }

    @Test
    fun noise_two_way_conversation() = runTest(UnconfinedTestDispatcher()) {
        val noiseProbe = runCatching {
            com.neomambi.freedom.mesh.crypto.NoisePrimitives.x25519GenerateKeyPair()
        }.getOrNull() ?: return@runTest

        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        net.wire("A", "B")
        var clock = 0L
        val a = buildNode("A", ta, withNoise = true) { clock }
        val b = buildNode("B", tb, withNoise = true) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsA = mutableListOf<IncomingChatMessage>()
        val msgsB = mutableListOf<IncomingChatMessage>()
        val jobA = launch { a.service.incomingChat.collect { if (!it.isOwnEcho) msgsA += it } }
        val jobB = launch { b.service.incomingChat.collect { if (!it.isOwnEcho) msgsB += it } }
        advanceUntilIdle()

        clock = 1_000L
        a.service.sendPrivate(to = peerOf("B"), content = "hello B")
        advanceUntilIdle()
        clock = 2_000L
        b.service.sendPrivate(to = peerOf("A"), content = "hello A")
        advanceUntilIdle()
        clock = 3_000L
        a.service.sendPrivate(to = peerOf("B"), content = "second message")
        advanceUntilIdle()

        assertEquals(listOf("hello B", "second message"), msgsB.map { it.content })
        assertEquals(listOf("hello A"), msgsA.map { it.content })
        assertTrue(msgsB.all { it.isEncrypted })
        assertTrue(msgsA.all { it.isEncrypted })

        jobA.cancelAndJoin(); jobB.cancelAndJoin()
        a.service.stop(); b.service.stop()
    }

    @Test
    fun large_broadcast_gets_fragmented_and_reassembled() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        val tc = net.createNode("C")
        net.wire("A", "B")
        net.wire("B", "C")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        val c = buildNode("C", tc) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        c.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsC = mutableListOf<IncomingChatMessage>()
        val jobC = launch { c.service.incomingChat.collect { if (!it.isOwnEcho) msgsC += it } }
        advanceUntilIdle()

        // ~2 KB high-entropy payload → guarantees fragmentation after compression
        var rng = 31L
        val sb = StringBuilder()
        repeat(2000) {
            rng = (rng * 1103515245L + 12345L) and 0x7FFFFFFFL
            sb.append(((rng ushr 16) and 0x7F).toInt().toChar().let {
                if (it.code in 33..126) it else 'X'
            })
        }
        val largeContent = sb.toString()

        clock = 1_000L
        a.service.sendBroadcast(largeContent)
        advanceUntilIdle()

        // C must see the reassembled message identical to the original
        assertEquals(1, msgsC.size, "C must receive exactly 1 message (reassembled)")
        assertEquals(largeContent, msgsC.first().content)

        jobC.cancelAndJoin()
        a.service.stop(); b.service.stop(); c.service.stop()
    }

    @Test
    fun store_and_forward_delivers_when_recipient_appears() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        val tc = net.createNode("C")
        net.wire("A", "B")
        // NOTE: C is NOT wired yet — B does not know it yet.
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        val c = buildNode("C", tc) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        c.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsC = mutableListOf<IncomingChatMessage>()
        val jobC = launch { c.service.incomingChat.collect { if (!it.isOwnEcho) msgsC += it } }
        advanceUntilIdle()

        // A sends a plaintext private message to C while C is not on the mesh yet.
        // (Plaintext because buildNode does not use Noise by default — store-and-
        // forward works the same with any addressed packet.)
        clock = 1_000L
        a.service.sendPrivate(to = peerOf("C"), content = "you will get this later")
        advanceUntilIdle()

        // C receives nothing yet
        assertEquals(0, msgsC.size, "C must not receive yet (not connected)")

        // Now wire B-C, and C announces
        net.wire("B", "C")
        clock = 2_000L
        c.service.announceSelf()
        advanceUntilIdle()

        // B should have drained store-and-forward and re-broadcast towards C
        assertEquals(1, msgsC.size, "C must receive the stored message after appearing")
        assertEquals("you will get this later", msgsC.first().content)

        jobC.cancelAndJoin()
        a.service.stop(); b.service.stop(); c.service.stop()
    }

    @Test
    fun gossip_sync_recovers_missed_broadcasts() = runTest(UnconfinedTestDispatcher()) {
        // A accumulates broadcasts; B arrives late and does not see them;
        // after connecting, B emits REQUEST_SYNC; A answers with the missing ones.
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        // B NOT started yet
        advanceUntilIdle()

        // A accumulates 5 broadcasts (in its recent packets)
        for (i in 1..5) {
            clock = i.toLong() * 100L
            a.service.sendBroadcast("msg-$i")
            advanceUntilIdle()
        }

        // Now wire A-B and start B
        net.wire("A", "B")
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsB = mutableListOf<IncomingChatMessage>()
        val jobB = launch { b.service.incomingChat.collect { if (!it.isOwnEcho) msgsB += it } }
        advanceUntilIdle()

        // B asks for sync with an empty filter (it has seen nothing)
        clock = 600L
        b.service.broadcastSyncRequest()
        advanceUntilIdle()

        // B must receive the 5 broadcasts A accumulated
        assertEquals(5, msgsB.size, "B must receive the 5 broadcasts via sync")
        assertEquals(setOf("msg-1", "msg-2", "msg-3", "msg-4", "msg-5"),
            msgsB.map { it.content }.toSet())

        jobB.cancelAndJoin()
        a.service.stop(); b.service.stop()
    }

    @Test
    fun sync_response_is_paced_and_one_batch_at_a_time_per_link() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()
        for (i in 1..5) {
            clock = i.toLong() * 100L
            a.service.sendBroadcast("msg-$i")
            advanceUntilIdle()
        }
        net.wire("A", "B")
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        // Counts the MESSAGEs A sends B over the link.
        var fromA = 0
        val tap = launch {
            tb.incoming.collect { frame ->
                val pkt = com.neomambi.freedom.mesh.protocol.BinaryProtocol.decode(frame.bytes)
                if (frame.linkId == "A" && pkt?.type == com.neomambi.freedom.mesh.protocol.MessageType.MESSAGE) fromA++
            }
        }

        clock = 600L
        b.service.broadcastSyncRequest()
        // Without advancing the clock only the first goes out: the rest are paced.
        assertEquals(1, fromA)
        // A second request while the batch is in progress does not duplicate the response.
        clock = 601L
        b.service.broadcastSyncRequest()
        advanceUntilIdle()
        assertEquals(5, fromA, "each missing packet is sent only once")

        // B already has all five: a new request receives nothing repeated.
        clock = 700L
        b.service.broadcastSyncRequest()
        advanceUntilIdle()
        assertEquals(5, fromA)

        // Once the batch is done the link gets responses again: what A published
        // while B was away arrives with the reconnect sync.
        net.disconnect("A", "B")
        advanceUntilIdle()
        clock = 800L
        a.service.sendBroadcast("msg-6")
        advanceUntilIdle()
        clock = 900L
        net.wire("A", "B")
        advanceUntilIdle()
        assertEquals(6, fromA)

        tap.cancelAndJoin()
        a.service.stop(); b.service.stop()
    }

    @Test
    fun broadcast_file_transfer_through_relay() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        val tc = net.createNode("C")
        net.wire("A", "B"); net.wire("B", "C")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        val b = buildNode("B", tb) { clock }
        val c = buildNode("C", tc) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        c.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val msgsC = mutableListOf<IncomingChatMessage>()
        val jobC = launch { c.service.incomingChat.collect { if (!it.isOwnEcho) msgsC += it } }
        advanceUntilIdle()

        // ~1 KB high-entropy blob (does not compress) — forces fragmentation
        var rng = 42L
        val payload = ByteArray(1024) {
            rng = (rng * 1103515245L + 12345L) and 0x7FFFFFFFL
            ((rng ushr 16) and 0xFF).toByte()
        }
        clock = 1_000L
        a.service.sendFile(
            to = null,
            fileName = "test.jpg",
            mimeType = "image/jpeg",
            content = payload,
        )
        advanceUntilIdle()

        // C must see the FILE_TRANSFER (broadcast), reassembled if needed
        assertEquals(1, msgsC.size, "C must receive the file transfer")
        val msg = msgsC.first()
        val attach = msg.attachment
        assertTrue(attach != null, "must arrive with an attachment")
        assertEquals("test.jpg", attach.fileName)
        assertEquals("image/jpeg", attach.mimeType)
        assertEquals(1024L, attach.sizeBytes)
        // The bytes are stored in C's InMemoryFileSystem
        val storedBytes = c.fileSystem.read(attach.localPath)
        kotlin.test.assertContentEquals(payload, storedBytes)

        jobC.cancelAndJoin()
        a.service.stop(); b.service.stop(); c.service.stop()
    }

    @Test
    fun sendFile_rejects_payload_over_max_size() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        var clock = 0L
        val a = buildNode("A", ta) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)

        val tooBig = ByteArray(ProtocolConstants.MAX_FILE_TRANSFER_BYTES + 1)
        val ex = kotlin.test.assertFailsWith<FileTooLargeException> {
            a.service.sendFile(
                to = null,
                fileName = "huge.bin",
                mimeType = "application/octet-stream",
                content = tooBig,
            )
        }
        assertEquals(ProtocolConstants.MAX_FILE_TRANSFER_BYTES, ex.maxBytes)
        assertEquals(tooBig.size, ex.sizeBytes)

        a.service.stop()
    }

    @Test
    fun rebind_identity_announces_and_signs_with_the_new_identity() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val ta = net.createNode("A")
        val tb = net.createNode("B")
        net.wire("A", "B")
        var clock = 0L
        var aIdentity = identityOf("A")
        val a = buildNode("A", ta, currentIdentity = { aIdentity }) { clock }
        val b = buildNode("B", tb) { clock }
        a.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        b.service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        clock = 100L
        a.service.announceSelf()
        b.service.announceSelf()
        advanceUntilIdle()
        assertTrue(peerOf("A") in b.service.peers.value)

        // Identity reset on A: LEAVE with the old one, then new keys.
        clock = 200L
        a.service.announceLeave()
        val fresh = identityOf("Z")
        aIdentity = fresh
        a.service.rebindIdentity(fresh.peerId, fresh.noisePublic, fresh.signingPublic)
        assertEquals(fresh.peerId, a.service.currentPeerId)
        clock = 300L
        a.service.announceSelf()
        advanceUntilIdle()

        val seen = b.service.peers.value
        assertTrue(peerOf("A") !in seen, "the LEAVE signed with the old identity removes it")
        val known = seen[fresh.peerId]
        kotlin.test.assertNotNull(known, "B accepts the new identity's ANNOUNCE")
        kotlin.test.assertContentEquals(fresh.noisePublic, known.noisePublicKey)

        // What A sends publicly now is signed with the new key and B accepts it.
        val msgsB = mutableListOf<IncomingChatMessage>()
        val jobB = launch { b.service.incomingChat.collect { if (!it.isOwnEcho) msgsB += it } }
        clock = 400L
        a.service.sendBroadcast("with the new identity")
        advanceUntilIdle()
        assertEquals(listOf(fresh.peerId), msgsB.map { it.sender })

        jobB.cancelAndJoin()
        a.service.stop(); b.service.stop()
    }

    private fun peerOf(id: String): PeerID = identityOf(id).peerId

    /**
     * Deterministic test identity per node label. The PeerID is derived from the
     * Noise public key just like in production, because ANNOUNCEs are rejected if
     * `senderID != SHA-256(noisePub)[0..7]`. Tests used to use arbitrary PeerIDs
     * ("A",0,0,…), incompatible with that validation.
     */
    private class TestIdentity(label: String) {
        val noisePrivate = ByteArray(32) { i -> (label.first().code + i).toByte() }
        val noisePublic =
            com.neomambi.freedom.mesh.crypto.NoisePrimitives.x25519PublicKeyFromPrivate(noisePrivate)
        val signingSeed = ByteArray(32) { i -> (label.first().code + 100 + i).toByte() }
        val signingPublic =
            com.neomambi.freedom.mesh.crypto.NoisePrimitives.ed25519PublicKeyFromSeed(signingSeed)
        val peerId: PeerID = PeerID.fromNoisePublicKey(noisePublic)
    }

    private companion object {
        private val identities = mutableMapOf<String, TestIdentity>()

        fun identityOf(label: String): TestIdentity =
            identities.getOrPut(label) { TestIdentity(label) }
    }
}
