# Freedom Mesh SDK

[![CI](https://github.com/NeoMambiOrg/freedom-mesh/actions/workflows/ci.yml/badge.svg)](https://github.com/NeoMambiOrg/freedom-mesh/actions/workflows/ci.yml)
[![License: GPL v3+](https://img.shields.io/badge/License-GPL%20v3%2B-blue.svg)](LICENSE)

**Freedom Mesh** is a Kotlin Multiplatform SDK (Android + iOS) for
**end-to-end encrypted, offline messaging over a Bluetooth Low Energy mesh**,
with an optional internet relay that bridges distant meshes.

Phones running an app built on Freedom Mesh discover each other over BLE, form
a multi-hop mesh and relay each other's packets. No servers, accounts, phone
numbers or internet connection are needed to talk to someone nearby. It is the
networking core of [Mesh Chat](https://github.com/NeoMambiOrg/mesh-chat).

The design and packet format are based on
[bitchat](https://github.com/permissionlesstech/bitchat) and
[bitchat-android](https://github.com/permissionlesstech/bitchat-android) — see
[CREDITS.md](CREDITS.md). Freedom Mesh uses its own BLE service UUID and does
**not** join the bitchat network.

> **Security status:** the cryptography (Noise XX, Ed25519, X25519,
> ChaCha20-Poly1305) is validated against RFC test vectors, but the SDK has
> **not been independently audited**. Do not rely on it where a failure could
> put someone in danger without understanding its [threat model](#security-model).

## Features

- **BLE mesh transport** — every device is central and peripheral at once,
  with TTL-limited relaying, deduplication, reconnection with back-off and a
  watchdog for stale GATT links.
- **Noise XX sessions** (`Noise_XX_25519_ChaChaPoly_SHA256`) for private
  messages and files, with forward secrecy and automatic re-handshake on
  desynchronisation.
- **Verifiable identities** — the PeerID is derived from the Noise public key
  (`SHA-256(noisePub)[0..7]`), announces and plaintext messages are Ed25519
  signed, keys are pinned on first use, and Noise sessions are bound to the
  PeerID.
- **Fragmentation** for large packets (voice notes, images, files up to the
  defensive cap), **store-and-forward** for peers that are briefly away and
  **GCS gossip sync** to catch up on missed broadcasts.
- **Optional internet relay** over WebSocket (WSS), authenticated with Ed25519
  and carrying only opaque, end-to-end encrypted payloads.
- **No Google Play services, Firebase or analytics.** Pure Kotlin crypto in
  common code (TweetNaCl port, RFC 8439 ChaCha20-Poly1305), platform crypto
  only for SHA-2/HMAC.

## Platforms

| Target | Minimum |
| --- | --- |
| Android | API 26 (Android 8.0) |
| iOS | `iosArm64`, `iosSimulatorArm64` |

Built with Kotlin 2.4.21, AGP 9.5.0 and Gradle 9.8.2.

## Installation

Releases are published to a Maven repository hosted on GitHub Pages.

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://neomambiorg.github.io/freedom-mesh/maven") {
            content { includeGroup("com.neomambi.freedom") }
        }
    }
}
```

```kotlin
// build.gradle.kts of your KMP module
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation("com.neomambi.freedom:mesh:0.1.0")
        }
    }
}
```

For an Android-only project, add the same coordinate to `dependencies { }`.
Gradle resolves the right variant (`mesh-android`, `mesh-iosarm64`,
`mesh-iossimulatorarm64`) automatically.

### Host app requirements

**Android** — the SDK does not declare permissions; add what your app needs to
`AndroidManifest.xml`:

```xml
<uses-permission android:name="android.permission.BLUETOOTH_SCAN"
    android:usesPermissionFlags="neverForLocation" />
<uses-permission android:name="android.permission.BLUETOOTH_CONNECT" />
<uses-permission android:name="android.permission.BLUETOOTH_ADVERTISE" />
<!-- Android 11 and lower -->
<uses-permission android:name="android.permission.BLUETOOTH" android:maxSdkVersion="30" />
<uses-permission android:name="android.permission.BLUETOOTH_ADMIN" android:maxSdkVersion="30" />
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" android:maxSdkVersion="30" />
<!-- Only if you use the internet relay -->
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
```

Request the runtime permissions before starting the transport. To keep the
mesh alive in the background, run it from a foreground service
(`connectedDevice` type).

**iOS** — add `NSBluetoothAlwaysUsageDescription` to `Info.plist`, and the
`bluetooth-central` and `bluetooth-peripheral` background modes if the mesh
should keep relaying in the background.

## Quick start

```kotlin
import com.neomambi.freedom.mesh.FreedomMesh                 // Android only
import com.neomambi.freedom.mesh.ble.BleDriverFactory
import com.neomambi.freedom.mesh.ble.CompositeBleTransport
import com.neomambi.freedom.mesh.core.*
import com.neomambi.freedom.mesh.crypto.PrimitivesProvider
import com.neomambi.freedom.mesh.crypto.noise.NoiseSessionManager
import com.neomambi.freedom.mesh.identity.IdentityManager
import com.neomambi.freedom.mesh.platform.*
import com.neomambi.freedom.mesh.protocol.FragmentManager

// 1. Android only: give the SDK the application context (Application.onCreate).
FreedomMesh.init(applicationContext)

val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

// 2. Identity: generated once, stored in the Keychain / EncryptedSharedPreferences.
val storage = SecureStorageFactory(namespace = "my_app_secure").create()
val identityManager = IdentityManager(storage, settings).also { it.initialize() }  // settings: com.russhwolf.settings.Settings
identityManager.setNickname("Alice")
val identity = identityManager.identity.value!!

// 3. Transport: BLE central + peripheral.
val drivers = BleDriverFactory()
val ble = CompositeBleTransport(drivers.createCentral(), drivers.createPeripheral(), scope)

// 4. The mesh service.
val peerManager = PeerManager(nowMs = { Clock.nowMillis() })
val mesh = MeshService(
    transport = ble,
    deduplicator = MessageDeduplicator(),
    recentPackets = RecentPacketStore(),
    peerManager = peerManager,
    relayPolicy = RelayPolicy(),
    noiseSessions = NoiseSessionManager { identityManager.noiseStaticKeyPairOrNull()!! },
    fragmentManager = FragmentManager(now = { Clock.nowMillis() }),
    storeAndForward = StoreAndForwardCache(now = { Clock.nowMillis() }),
    fileSystem = myFileSystemAccess,           // your FileSystemAccess implementation
    nowMs = { Clock.nowMillis() },
    scope = scope,
    myPeerId = identity.peerID,
    myNickname = { identityManager.nickname.value },
    myNoisePublicKey = identityManager.noisePublicKeyOrNull()!!,
    mySigningPublicKey = identityManager.signingPublicKeyOrNull()!!,
    mySigningPrivateSeed = { identityManager.identity.value?.signingPrivateSeed },
    myNoiseStaticKeyPair = { identityManager.noiseStaticKeyPairOrNull() },
    randomUuid = { PrimitivesProvider.secureRandom(16).toHexString() },
)

// 5. Start, listen and send.
mesh.start()
scope.launch { ble.start() }                  // after BLE permissions are granted

scope.launch {
    mesh.incomingChat.collect { msg ->
        println("${msg.nickname ?: msg.sender.toHex()}: ${msg.content} (private=${msg.isPrivate})")
    }
}
scope.launch { mesh.peers.collect { peers -> println("${peers.size} peers nearby") } }

scope.launch {
    mesh.sendBroadcast("Hello, mesh!")                      // public, signed
    val bob = peerManager.peers.value.keys.first()
    mesh.sendPrivate(to = bob, content = "Hi Bob")          // Noise-encrypted
}
```

`FileSystemAccess` is a small interface (`cacheDir`, `documentsDir`, `read`,
`write`, `delete`, `exists`) that the SDK uses to store received attachments;
implement it with your platform's file APIs.

### Adding the internet relay

The relay lets two meshes that cannot reach each other over BLE exchange
messages through a server. The server only sees opaque encrypted payloads and
the recipients' fingerprints. The protocol is documented in
[docs/RELAY_PROTOCOL.md](docs/RELAY_PROTOCOL.md); you need to run (or have
access to) a compatible server.

```kotlin
import com.neomambi.freedom.mesh.relay.*
import com.neomambi.freedom.mesh.transport.CompositeMeshTransport

val relayClient = RelayClient(
    config = RelayConfig(host = "relay.example.org"),   // host is required
    httpClient = HttpClient { install(WebSockets) },     // Ktor client with an engine
    reachability = NetworkReachabilityFactory().create().also { it.start() },
    signingSeedProvider = { identityManager.identity.value?.signingPrivateSeed },
    signingPubProvider = { identityManager.signingPublicKeyOrNull() },
    scope = scope,
)
val relay = RelayTransportAdapter(
    client = relayClient,
    resolver = FingerprintResolver { peerIdBytes ->
        peerManager.peers.value[PeerID(peerIdBytes)]?.signingPublicKey
            ?.let(RelayTransportAdapter::fingerprintOf)
    },
    scope = scope,
)
// Pass this transport to MeshService instead of `ble`:
val transport = CompositeMeshTransport(listOf(ble, relay), scope)
relayClient.start()
```

## Public API overview

| Package | Main types | Purpose |
| --- | --- | --- |
| `com.neomambi.freedom.mesh` | `FreedomMesh` (Android) | One-time initialisation with the application `Context`. |
| `…mesh.core` | `MeshService`, `PeerManager`, `IncomingChatMessage`, `ReceivedAttachment`, `DeliveryAck`, `FileTooLargeException`, `StatsBumper` | Mesh orchestration: start/stop, `sendBroadcast`, `sendPrivate`, `sendFile`, `sendAck`, `announceLeave`, `rebindIdentity`, flows `incomingChat`, `deliveryAcks`, `peers`. |
| `…mesh.ble` | `BleDriverFactory`, `CompositeBleTransport`, `BleCentralDriver`, `BlePeripheralDriver`, `BleConstants` | BLE drivers (Android `BluetoothLe*`, iOS CoreBluetooth) and the BLE `Transport`. |
| `…mesh.transport` | `Transport`, `TransportFrame`, `CompositeMeshTransport` | Transport abstraction and composition (BLE + relay). |
| `…mesh.relay` | `RelayClient`, `RelayConfig`, `RelayState`, `RelayTransportAdapter`, `FingerprintResolver` | Optional internet relay. |
| `…mesh.identity` | `IdentityManager`, `DeviceIdentity`, `ContactShareUrl`, `IdentityReset`, `LegacyIdentity` | Key generation/storage, contact QR payloads, verified identity reset. |
| `…mesh.crypto` | `PrimitivesProvider`, `NoisePrimitives`, `Hkdf`, `KeyPair`, `noise.*` | Cryptographic primitives and the Noise XX implementation. |
| `…mesh.protocol` | `BitchatPacket`, `BinaryProtocol`, `MessageType`, `PacketSigning`, `FragmentManager`, `ProtocolConstants`, `packets.*` | Wire format, signing, fragmentation, padding, compression. |
| `…mesh.sync` | `GcsFilter`, `RequestSyncPayload` | Golomb-coded-set gossip sync. |
| `…mesh.domain` | `PeerID`, `BitchatMessage`, `BitchatPeer`, … | Plain domain models. |
| `…mesh.platform` | `Logger`, `LogSink`, `LogLevel`, `Clock`, `SecureStorage`, `SecureStorageFactory`, `NetworkReachability`, `FileSystemAccess`, `Compression` | Platform abstractions. |

### Logging

The SDK logs through `Logger`, which writes to Logcat on Android and `NSLog` on
iOS by default. Redirect or silence it:

```kotlin
Logger.minLevel = LogLevel.WARN
Logger.sink = LogSink { level, tag, message, throwable -> myLogger.log(level, tag, message, throwable) }
```

### Secure storage

`SecureStorageFactory(namespace)` creates an `AndroidSecureStorage`
(EncryptedSharedPreferences file named `namespace`) or an iOS Keychain storage
(service `namespace`). Use your own namespace so the identity does not collide
with other apps or libraries; the no-argument constructor uses a default
namespace.

## Building from source

Requirements: JDK 17+, Android SDK (compileSdk 37), and Xcode 26 on macOS for
the iOS targets.

```sh
./gradlew :mesh:testAndroidHostTest          # Android/JVM unit tests
./gradlew :mesh:allTests                     # + iOS simulator tests (macOS)
./gradlew :mesh:publishToMavenLocal          # use it from another project via mavenLocal()
./gradlew :mesh:publishAllPublicationsToPagesRepository   # local Maven repo in mesh/build/pages-maven
```

To develop the SDK and an app side by side, use a Gradle composite build — see
how [Mesh Chat](https://github.com/NeoMambiOrg/mesh-chat#building-against-a-local-sdk)
does it with `includeBuild("../freedom-mesh")`.

## Security model

- **What is protected:** private messages and files are encrypted end to end
  with Noise XX; relays (mesh nodes and the internet relay) only forward opaque
  bytes. Announces, LEAVEs and public messages are signed, so they cannot be
  forged for a PeerID whose keys are pinned.
- **Trust on first use:** the first announce seen for a PeerID pins its keys.
  Verify contacts in person (QR code with `ContactShareUrl`) to rule out an
  impersonator that arrived first.
- **What is not protected:** public broadcasts are readable by anyone in range;
  BLE metadata (presence, timing, approximate traffic volume) is observable;
  the relay server sees recipient fingerprints and timing.
- **Not audited.** Please report problems as described in
  [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). All commits
must be signed off (Developer Certificate of Origin). This project follows the
[Contributor Covenant](CODE_OF_CONDUCT.md).

## License

Copyright (C) 2024-2026 Neo Mambi, LLC.

Freedom Mesh is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. See [LICENSE](LICENSE).

Apps that link Freedom Mesh are covered by the GPL as well. Third-party
components and their licences are listed in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md); credits to the projects this
work builds on are in [CREDITS.md](CREDITS.md).
