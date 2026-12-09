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
import com.neomambi.freedom.mesh.protocol.packets.BitchatFilePacket
import com.neomambi.freedom.mesh.protocol.packets.FragmentPayload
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
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Authenticity of plaintext content (MESSAGE / FILE_TRANSFER) and robustness
 * of the fragment and received-attachment paths.
 *
 * As in [MeshIdentitySecurityTest], the attacker only has a transport and
 * injects arbitrary wire bytes.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class MeshContentAuthenticityTest {

    private class Identity(label: String) {
        val noisePrivate = ByteArray(32) { i -> (label.first().code + i).toByte() }
        val noisePublic = NoisePrimitives.x25519PublicKeyFromPrivate(noisePrivate)
        val signingSeed = ByteArray(32) { i -> (label.first().code + 100 + i).toByte() }
        val signingPublic = NoisePrimitives.ed25519PublicKeyFromSeed(signingSeed)
        val peerId: PeerID = PeerID.fromNoisePublicKey(noisePublic)
    }

    private val victim = Identity("V")
    private val target = Identity("T")
    private val attacker = Identity("X")

    private fun TestScope.buildVictim(transport: Transport, clockMs: () -> Long, fs: InMemoryFileSystem = InMemoryFileSystem()): MeshService {
        val kp = KeyPair(victim.noisePrivate, victim.noisePublic)
        return MeshService(
            transport = transport,
            deduplicator = MessageDeduplicator(capacity = 256),
            recentPackets = RecentPacketStore(capacity = 64),
            peerManager = PeerManager(clockMs),
            relayPolicy = RelayPolicy(),
            noiseSessions = NoiseSessionManager { kp },
            fragmentManager = FragmentManager(now = clockMs),
            storeAndForward = StoreAndForwardCache(now = clockMs),
            fileSystem = fs,
            nowMs = clockMs,
            scope = this,
            myPeerId = victim.peerId,
            myNickname = { "Victim" },
            myNoisePublicKey = victim.noisePublic,
            mySigningPublicKey = victim.signingPublic,
            mySigningPrivateSeed = { victim.signingSeed },
            myNoiseStaticKeyPair = { kp },
            randomUuid = { "uuid" },
        )
    }

    /** Legitimate ANNOUNCE from [who], signed with its own key. */
    private fun signedAnnounce(who: Identity, timestampMs: Long, capabilities: Int): BitchatPacket =
        PacketSigning.sign(
            BitchatPacket.broadcast(
                type = MessageType.ANNOUNCE,
                senderID = who.peerId,
                payload = AnnouncementPacket("target", who.noisePublic, who.signingPublic, capabilities = capabilities).encode(),
                ttl = ProtocolConstants.DEFAULT_TTL,
                timestampMs = timestampMs,
            ),
            who.signingSeed,
        )

    private fun publicMessage(sender: PeerID, text: String, timestampMs: Long): BitchatPacket =
        BitchatPacket.broadcast(
            type = MessageType.MESSAGE,
            senderID = sender,
            payload = text.encodeToByteArray(),
            ttl = ProtocolConstants.DEFAULT_TTL,
            timestampMs = timestampMs,
        )

    /** Text compression cannot shrink, to force fragmentation. */
    private fun noisyText(length: Int): String {
        var x = 12345
        return buildString { repeat(length) { x = x * 1103515245 + 12345; append('!' + ((x ushr 16) and 0x3F)) } }
    }

    /** Sets up the victim + the attacker's transport and returns the received messages. */
    private fun scenario(
        capabilities: Int,
        inject: (clock: Long) -> List<BitchatPacket>,
    ): List<IncomingChatMessage> {
        val received = mutableListOf<IncomingChatMessage>()
        runTest(UnconfinedTestDispatcher()) {
            val net = InMemoryNet()
            val tv = net.createNode("V")
            val tx = net.createNode("X")
            net.wire("V", "X")
            val clock = 1_000L
            val service = buildVictim(tv, { clock })
            service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            val job = launch { service.incomingChat.collect { if (!it.isOwnEcho) received += it } }
            advanceUntilIdle()

            tx.broadcast(BinaryProtocol.encode(signedAnnounce(target, clock, capabilities)))
            advanceUntilIdle()
            for (p in inject(clock)) {
                tx.broadcast(BinaryProtocol.encode(p))
                advanceUntilIdle()
            }
            job.cancel()
            service.stop()
        }
        return received
    }

    @Test
    fun unsigned_message_from_peer_that_signs_is_rejected() {
        val got = scenario(AnnouncementPacket.CAP_SIGNED_PUBLIC) { clock ->
            listOf(publicMessage(target.peerId, "impersonated", clock + 1))
        }
        assertTrue(got.isEmpty(), "an unsigned MESSAGE from a peer that announced CAP_SIGNED_PUBLIC is forged")
    }

    @Test
    fun message_signed_by_someone_else_is_rejected() {
        val got = scenario(AnnouncementPacket.CAP_SIGNED_PUBLIC) { clock ->
            listOf(PacketSigning.sign(publicMessage(target.peerId, "impersonated", clock + 1), attacker.signingSeed))
        }
        assertTrue(got.isEmpty(), "the signature must verify against the sender's pinned key")
    }

    @Test
    fun message_signed_by_its_sender_is_accepted() {
        val got = scenario(AnnouncementPacket.CAP_SIGNED_PUBLIC) { clock ->
            listOf(PacketSigning.sign(publicMessage(target.peerId, "hello", clock + 1), target.signingSeed))
        }
        assertEquals(listOf("hello"), got.map { it.content })
    }

    @Test
    fun unsigned_message_from_legacy_peer_is_still_accepted() {
        // Client older than this version: does not announce the capability or sign.
        val got = scenario(capabilities = 0) { clock ->
            listOf(publicMessage(target.peerId, "old version", clock + 1))
        }
        assertEquals(listOf("old version"), got.map { it.content })
    }

    @Test
    fun fragments_that_reassemble_a_packet_from_another_sender_are_dropped() {
        val got = scenario(capabilities = 0) { clock ->
            // The attacker fragments, under ITS OWN senderID, a packet that claims to come
            // from the target. Each fragment is its own and passes; the original does not.
            val inner = publicMessage(target.peerId, noisyText(1200), clock + 1)
            val frags = FragmentManager(now = { clock }).fragment(inner)
            frags.map { frag ->
                BitchatPacket.broadcast(
                    type = MessageType.FRAGMENT,
                    senderID = attacker.peerId,
                    payload = frag.encode(),
                    ttl = ProtocolConstants.DEFAULT_TTL,
                    timestampMs = clock + 1,
                )
            }
        }
        assertTrue(got.isEmpty(), "the original's sender must be the fragments' sender")
    }

    @Test
    fun fragments_declaring_another_type_are_dropped() {
        val got = scenario(capabilities = 0) { clock ->
            val inner = publicMessage(target.peerId, noisyText(1200), clock + 1)
            val frags = FragmentManager(now = { clock }).fragment(inner)
            frags.map { frag ->
                BitchatPacket.broadcast(
                    type = MessageType.FRAGMENT,
                    senderID = target.peerId,
                    // They declare FILE_TRANSFER (4 MB cap) but carry a MESSAGE.
                    payload = frag.copy(originalType = MessageType.FILE_TRANSFER).encode(),
                    ttl = ProtocolConstants.DEFAULT_TTL,
                    timestampMs = clock + 1,
                )
            }
        }
        assertTrue(got.isEmpty())
    }

    @Test
    fun two_received_files_with_the_same_name_do_not_overwrite_each_other() {
        val fs = InMemoryFileSystem()
        val received = mutableListOf<IncomingChatMessage>()
        runTest(UnconfinedTestDispatcher()) {
            val net = InMemoryNet()
            val tv = net.createNode("V")
            val tx = net.createNode("X")
            net.wire("V", "X")
            val clock = 1_000L
            val service = buildVictim(tv, { clock }, fs)
            service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            val job = launch { service.incomingChat.collect { if (!it.isOwnEcho) received += it } }
            advanceUntilIdle()

            for ((i, id) in listOf("msg-a", "msg-b").withIndex()) {
                val file = BitchatFilePacket("voice-5s.m4a", "audio/mp4", 3, byteArrayOf(i.toByte(), 1, 2), id)
                val packet = BitchatPacket.broadcast(
                    type = MessageType.FILE_TRANSFER,
                    senderID = target.peerId,
                    payload = file.encode(),
                    ttl = ProtocolConstants.DEFAULT_TTL,
                    timestampMs = clock + i,
                )
                tx.broadcast(BinaryProtocol.encode(packet))
                advanceUntilIdle()
            }
            job.cancel()
            service.stop()
        }
        val paths = received.mapNotNull { it.attachment?.localPath }
        assertEquals(2, paths.size)
        assertNotEquals(paths[0], paths[1], "each attachment needs its own file")
        assertEquals(0, fs.read(paths[0])[0].toInt())
        assertEquals(1, fs.read(paths[1])[0].toInt())
    }

    @Test
    fun outgoing_public_message_is_signed_and_announce_advertises_it() =
        runTest(UnconfinedTestDispatcher()) {
            val net = InMemoryNet()
            val tv = net.createNode("V")
            val tx = net.createNode("X")
            net.wire("V", "X")
            val clock = 1_000L
            val wire = mutableListOf<BitchatPacket>()
            val job = launch { tx.incoming.collect { f -> BinaryProtocol.decode(f.bytes)?.let { wire += it } } }
            val service = buildVictim(tv, { clock })
            service.start(periodicAnnounceMs = 0L, periodicGossipMs = 0L, periodicMaintenanceMs = 0L)
            advanceUntilIdle()

            service.announceSelf()
            service.sendBroadcast("hello everyone")
            advanceUntilIdle()

            val ann = wire.first { it.type == MessageType.ANNOUNCE }
            assertEquals(
                AnnouncementPacket.CAP_SIGNED_PUBLIC,
                AnnouncementPacket.decode(ann.payload).capabilities and AnnouncementPacket.CAP_SIGNED_PUBLIC,
            )
            val msg = wire.first { it.type == MessageType.MESSAGE }
            assertTrue(PacketSigning.verify(msg, victim.signingPublic), "the public MESSAGE goes out signed")

            job.cancel()
            service.stop()
        }

    @Test
    fun fragment_payload_helper_rejects_nothing_legit() {
        // Sanity: a fragment of our own size fits comfortably under the caps.
        val f = FragmentPayload(ByteArray(8), 0, 1, MessageType.MESSAGE, ByteArray(ProtocolConstants.FRAGMENT_MAX_PAYLOAD))
        assertTrue(FragmentManager(now = { 0L }).accept(target.peerId, f) != null)
    }
}
