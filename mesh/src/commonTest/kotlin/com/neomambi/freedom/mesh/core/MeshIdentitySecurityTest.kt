// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.crypto.KeyPair
import com.neomambi.freedom.mesh.crypto.NoisePrimitives
import com.neomambi.freedom.mesh.crypto.noise.NoiseSessionManager
import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.platform.InMemoryFileSystem
import com.neomambi.freedom.mesh.protocol.BinaryProtocol
import com.neomambi.freedom.mesh.protocol.BitchatPacket
import com.neomambi.freedom.mesh.protocol.FragmentManager
import com.neomambi.freedom.mesh.protocol.MessageType
import com.neomambi.freedom.mesh.protocol.PacketSigning
import com.neomambi.freedom.mesh.protocol.ProtocolConstants
import com.neomambi.freedom.mesh.protocol.packets.AnnouncementPacket
import com.neomambi.freedom.mesh.transport.InMemoryNet
import com.neomambi.freedom.mesh.transport.Transport
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Identity impersonation tests on the mesh.
 *
 * Each test sets up a victim with a real [MeshService] and an attacker that only
 * has a transport: it injects arbitrary wire bytes, exactly what any device in
 * BLE range can do. What is checked is that the victim does not accept
 * identities that cannot be proven.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class MeshIdentitySecurityTest {

    // ---------- fixture ----------

    private class Identity(label: String) {
        val noisePrivate = ByteArray(32) { i -> (label.first().code + i).toByte() }
        val noisePublic = NoisePrimitives.x25519PublicKeyFromPrivate(noisePrivate)
        val signingSeed = ByteArray(32) { i -> (label.first().code + 100 + i).toByte() }
        val signingPublic = NoisePrimitives.ed25519PublicKeyFromSeed(signingSeed)
        val peerId: PeerID = PeerID.fromNoisePublicKey(noisePublic)
    }

    private val victim = Identity("V")

    /** Legitimate peer the attacker tries to impersonate. */
    private val target = Identity("T")

    private val attacker = Identity("X")

    private fun TestScope.buildVictim(transport: Transport, clockMs: () -> Long): MeshService =
        buildNode(victim, "Victim", transport, clockMs)

    private fun TestScope.buildNode(
        identity: Identity,
        nickname: String,
        transport: Transport,
        clockMs: () -> Long,
    ): MeshService {
        val kp = KeyPair(identity.noisePrivate, identity.noisePublic)
        return MeshService(
            transport = transport,
            deduplicator = MessageDeduplicator(capacity = 256),
            recentPackets = RecentPacketStore(capacity = 64),
            peerManager = PeerManager(clockMs),
            relayPolicy = RelayPolicy(),
            noiseSessions = NoiseSessionManager { kp },
            fragmentManager = FragmentManager(now = clockMs),
            storeAndForward = StoreAndForwardCache(now = clockMs),
            fileSystem = InMemoryFileSystem(
                cachePath = "/cache-$nickname",
                documentsPath = "/docs-$nickname",
            ),
            nowMs = clockMs,
            scope = this,
            myPeerId = identity.peerId,
            myNickname = { nickname },
            myNoisePublicKey = identity.noisePublic,
            mySigningPublicKey = identity.signingPublic,
            mySigningPrivateSeed = { identity.signingSeed },
            myNoiseStaticKeyPair = { kp },
            randomUuid = { "uuid-$nickname" },
        )
    }

    private fun announce(
        senderId: PeerID,
        noisePublic: ByteArray,
        signingPublic: ByteArray,
        timestampMs: Long,
        nickname: String = "anyone",
    ): BitchatPacket = BitchatPacket.broadcast(
        type = MessageType.ANNOUNCE,
        senderID = senderId,
        payload = AnnouncementPacket(nickname, noisePublic, signingPublic).encode(),
        ttl = ProtocolConstants.DEFAULT_TTL,
        timestampMs = timestampMs,
    )

    private fun leave(senderId: PeerID, timestampMs: Long): BitchatPacket =
        BitchatPacket.broadcast(
            type = MessageType.LEAVE,
            senderID = senderId,
            payload = ByteArray(0),
            ttl = ProtocolConstants.DEFAULT_TTL,
            timestampMs = timestampMs,
        )

    // ---------- ANNOUNCE ----------

    /**
     * The basic impersonation case: the attacker claims the target's PeerID but
     * publishes its own keys. Without the PeerID↔Noise key binding this rewrote the
     * catalogue and diverted messages meant for the other peer to the attacker.
     */
    @Test
    fun announce_claiming_another_peer_id_with_own_keys_is_rejected() =
        runTest(UnconfinedTestDispatcher()) {
            val net = InMemoryNet()
            val tv = net.createNode("V")
            val tx = net.createNode("X")
            net.wire("V", "X")
            var clock = 1_000L
            val service = buildVictim(tv) { clock }
            service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            advanceUntilIdle()

            val forged = PacketSigning.sign(
                announce(target.peerId, attacker.noisePublic, attacker.signingPublic, clock),
                attacker.signingSeed,
            )
            tx.broadcast(BinaryProtocol.encode(forged))
            advanceUntilIdle()

            assertFalse(
                target.peerId in service.peers.value,
                "an ANNOUNCE whose senderID does not derive from the announced Noise key must be dropped",
            )
            assertTrue(service.peers.value.isEmpty(), "no peer must get in")

            service.stop()
        }

    /**
     * The attacker copies the target's Noise public key — it is public, so it can —
     * and the PeerID derivation matches. But it declares the target's signing key
     * without holding its private key, so the signature does not validate.
     */
    @Test
    fun announce_with_borrowed_keys_but_invalid_signature_is_rejected() =
        runTest(UnconfinedTestDispatcher()) {
            val net = InMemoryNet()
            val tv = net.createNode("V")
            val tx = net.createNode("X")
            net.wire("V", "X")
            var clock = 1_000L
            val service = buildVictim(tv) { clock }
            service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            advanceUntilIdle()

            val forged = PacketSigning.sign(
                announce(target.peerId, target.noisePublic, target.signingPublic, clock),
                attacker.signingSeed, // signs with ITS OWN seed, not the target's
            )
            tx.broadcast(BinaryProtocol.encode(forged))
            advanceUntilIdle()

            assertFalse(
                target.peerId in service.peers.value,
                "the signature must validate against the key declared in the announce itself",
            )

            service.stop()
        }

    @Test
    fun unsigned_announce_is_rejected() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val tv = net.createNode("V")
        val tx = net.createNode("X")
        net.wire("V", "X")
        var clock = 1_000L
        val service = buildVictim(tv) { clock }
        service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val unsigned = announce(target.peerId, target.noisePublic, target.signingPublic, clock)
        tx.broadcast(BinaryProtocol.encode(unsigned))
        advanceUntilIdle()

        assertFalse(target.peerId in service.peers.value, "an unsigned ANNOUNCE must be dropped")

        service.stop()
    }

    @Test
    fun properly_signed_announce_is_accepted_but_not_authenticated() =
        runTest(UnconfinedTestDispatcher()) {
            val net = InMemoryNet()
            val tv = net.createNode("V")
            val tx = net.createNode("X")
            net.wire("V", "X")
            var clock = 1_000L
            val service = buildVictim(tv) { clock }
            service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            advanceUntilIdle()

            val good = PacketSigning.sign(
                announce(target.peerId, target.noisePublic, target.signingPublic, clock, "Target"),
                target.signingSeed,
            )
            tx.broadcast(BinaryProtocol.encode(good))
            advanceUntilIdle()

            val known = service.peers.value[target.peerId]
            assertTrue(known != null, "a well-formed, signed ANNOUNCE must be accepted")
            assertEquals("Target", known.nickname)
            assertFalse(
                known.isAuthenticated,
                "an ANNOUNCE is a claim: only the Noise handshake authenticates",
            )

            service.stop()
        }

    /**
     * The documented TOFU boundary, checked as such: whoever copies someone else's
     * Noise public key and self-signs with their own Ed25519 key **does** enter the
     * catalogue (the trio is internally consistent). What they cannot do is become
     * authenticated, or displace the pin if the target arrived first.
     */
    @Test
    fun tofu_boundary_first_self_signed_announce_wins_the_pin() =
        runTest(UnconfinedTestDispatcher()) {
            val net = InMemoryNet()
            val tv = net.createNode("V")
            val tx = net.createNode("X")
            net.wire("V", "X")
            var clock = 1_000L
            val service = buildVictim(tv) { clock }
            service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            advanceUntilIdle()

            // The legitimate target arrives first and pins its keys.
            tx.broadcast(
                BinaryProtocol.encode(
                    PacketSigning.sign(
                        announce(target.peerId, target.noisePublic, target.signingPublic, clock),
                        target.signingSeed,
                    ),
                ),
            )
            advanceUntilIdle()

            // The attacker reuses the target's Noise key (correct derivation) but declares
            // and signs with its own Ed25519 key.
            clock = 2_000L
            tx.broadcast(
                BinaryProtocol.encode(
                    PacketSigning.sign(
                        announce(target.peerId, target.noisePublic, attacker.signingPublic, clock),
                        attacker.signingSeed,
                    ),
                ),
            )
            advanceUntilIdle()

            val pinned = service.peers.value[target.peerId]?.signingPublicKey
            assertTrue(
                pinned.contentEquals(target.signingPublic),
                "the signing key pin must not move with later announces",
            )

            service.stop()
        }

    // ---------- LEAVE ----------

    private suspend fun TestScope.seedKnownTarget(
        tx: Transport,
        service: MeshService,
        clock: Long,
    ) {
        tx.broadcast(
            BinaryProtocol.encode(
                PacketSigning.sign(
                    announce(target.peerId, target.noisePublic, target.signingPublic, clock),
                    target.signingSeed,
                ),
            ),
        )
        advanceUntilIdle()
        assertTrue(target.peerId in service.peers.value, "precondition: the target is known")
    }

    /**
     * LEAVE used to be an unauthenticated broadcast with an empty payload: anyone
     * in range could evict anyone from everybody else's catalogue.
     */
    @Test
    fun unsigned_leave_cannot_evict_a_peer() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val tv = net.createNode("V")
        val tx = net.createNode("X")
        net.wire("V", "X")
        var clock = 1_000L
        val service = buildVictim(tv) { clock }
        service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()
        seedKnownTarget(tx, service, clock)

        clock = 2_000L
        tx.broadcast(BinaryProtocol.encode(leave(target.peerId, clock)))
        advanceUntilIdle()

        assertTrue(
            target.peerId in service.peers.value,
            "an unsigned LEAVE must not evict the peer",
        )

        service.stop()
    }

    @Test
    fun leave_signed_with_wrong_key_cannot_evict_a_peer() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val tv = net.createNode("V")
        val tx = net.createNode("X")
        net.wire("V", "X")
        var clock = 1_000L
        val service = buildVictim(tv) { clock }
        service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()
        seedKnownTarget(tx, service, clock)

        clock = 2_000L
        val forged = PacketSigning.sign(leave(target.peerId, clock), attacker.signingSeed)
        tx.broadcast(BinaryProtocol.encode(forged))
        advanceUntilIdle()

        assertTrue(
            target.peerId in service.peers.value,
            "LEAVE is verified against the peer's pinned key, not any key",
        )

        service.stop()
    }

    @Test
    fun leave_signed_by_the_peer_evicts_it() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val tv = net.createNode("V")
        val tx = net.createNode("X")
        net.wire("V", "X")
        var clock = 1_000L
        val service = buildVictim(tv) { clock }
        service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()
        seedKnownTarget(tx, service, clock)

        clock = 2_000L
        val genuine = PacketSigning.sign(leave(target.peerId, clock), target.signingSeed)
        tx.broadcast(BinaryProtocol.encode(genuine))
        advanceUntilIdle()

        assertFalse(
            target.peerId in service.peers.value,
            "a LEAVE signed by the peer itself must evict it",
        )

        service.stop()
    }

    // ---------- gossip sync ----------

    /**
     * A forged ANNOUNCE must not survive in the gossip cache: if we stored it
     * before validating, we would refuse to relay it but still serve it to any
     * neighbour asking for `REQUEST_SYNC`.
     */
    @Test
    fun rejected_announce_is_not_cached_for_gossip() = runTest(UnconfinedTestDispatcher()) {
        val net = InMemoryNet()
        val tv = net.createNode("V")
        val tx = net.createNode("X")
        net.wire("V", "X")
        var clock = 1_000L
        val service = buildVictim(tv) { clock }
        service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
        advanceUntilIdle()

        val forged = PacketSigning.sign(
            announce(target.peerId, attacker.noisePublic, attacker.signingPublic, clock),
            attacker.signingSeed,
        )
        val forgedWire = BinaryProtocol.encode(forged)
        tx.broadcast(forgedWire)
        advanceUntilIdle()

        // Request sync from the attacker with an empty filter: the victim would send
        // back everything it has cached.
        val served = mutableListOf<ByteArray>()
        val collector = launch { tx.incoming.collect { served += it.bytes } }
        clock = 2_000L
        val emptyFilter = com.neomambi.freedom.mesh.sync.GcsFilter.build(emptyList())
        tx.broadcast(
            BinaryProtocol.encode(
                BitchatPacket.broadcast(
                    type = MessageType.REQUEST_SYNC,
                    senderID = attacker.peerId,
                    payload = com.neomambi.freedom.mesh.sync.RequestSyncPayload.encode(emptyFilter),
                    ttl = 0,
                    timestampMs = clock,
                ),
            ),
        )
        advanceUntilIdle()
        collector.cancel()

        assertFalse(
            served.any { it.contentEquals(forgedWire) },
            "the rejected ANNOUNCE must not be served through gossip sync",
        )

        service.stop()
    }

    /** Control packets are not re-emitted through gossip, even when legitimate. */
    @Test
    fun control_packets_are_not_gossipable() {
        assertFalse(MessageType.ANNOUNCE.isGossipable)
        assertFalse(MessageType.LEAVE.isGossipable)
        assertFalse(MessageType.REQUEST_SYNC.isGossipable)
        assertTrue(MessageType.MESSAGE.isGossipable)
        assertTrue(MessageType.FILE_TRANSFER.isGossipable)
    }

    // ---------- Noise session binding ----------

    /**
     * Two legitimate nodes complete a handshake and become **authenticated**: the
     * static key each one proves it holds derives to exactly its PeerID.
     *
     * This is the necessary counterpart to the rejection tests: without it, a
     * broken binding that rejected *everything* would also pass them.
     */
    @Test
    fun completed_noise_handshake_marks_peer_authenticated() =
        runTest(UnconfinedTestDispatcher()) {
            val net = InMemoryNet()
            val tv = net.createNode("V")
            val tt = net.createNode("T")
            net.wire("V", "T")
            var clock = 1_000L
            val victimService = buildVictim(tv) { clock }
            val targetService = buildNode(target, "Target", tt) { clock }
            victimService.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            targetService.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            advanceUntilIdle()

            victimService.announceSelf()
            targetService.announceSelf()
            advanceUntilIdle()

            assertFalse(
                victimService.peers.value[target.peerId]!!.isAuthenticated,
                "after the ANNOUNCE the peer is known but not yet proven",
            )

            clock = 2_000L
            victimService.sendPrivate(to = target.peerId, content = "hello")
            advanceUntilIdle()

            assertTrue(
                victimService.peers.value[target.peerId]!!.isAuthenticated,
                "once the Noise handshake completes, the peer must be authenticated",
            )
            assertTrue(
                targetService.peers.value[victim.peerId]!!.isAuthenticated,
                "the binding is symmetric: both ends authenticate each other",
            )

            victimService.stop()
            targetService.stop()
        }
}
