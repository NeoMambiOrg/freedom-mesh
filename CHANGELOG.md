# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-09

First public release. The mesh stack previously embedded in Mesh Chat 1.4.0
is extracted as a standalone Kotlin Multiplatform library.

### Added
- BLE mesh transport for Android and iOS (`CompositeBleTransport`) with
  reconnection back-off, stale-link watchdog and scan refresh.
- `MeshService`: TTL relaying, deduplication, fragmentation, store-and-forward,
  GCS gossip sync, Noise XX private messages and files, delivery/read acks.
- Verifiable identities: PeerID derived from the Noise public key, Ed25519
  signed announces, LEAVEs and public messages, key pinning, Noise session
  binding, bounded peer/session/fragment maps.
- Optional internet relay client (`RelayClient`, `RelayTransportAdapter`)
  authenticated with Ed25519; `RelayConfig(host = …)` must name the server.
- `FreedomMesh.init(context)` for Android initialisation.
- `Logger` with a pluggable `LogSink` and minimum level.
- `SecureStorageFactory(namespace)` so each app keeps its own storage namespace.
- `MeshService(fallbackNickname = …)` for the nickname announced when none is set.
- iOS raw DEFLATE (`Compression`) implemented with zlib; compressed packets
  from Android now decode on iOS.
- Documentation of the relay protocol (`docs/RELAY_PROTOCOL.md`).

### Changed
- Packages moved from `com.neomambi.meshchat.*` to `com.neomambi.freedom.mesh.*`.
- iOS CoreBluetooth restore identifiers are now
  `com.neomambi.freedom.mesh.central` / `.peripheral`.

### Removed
- Analytics and crash-reporting hooks; the SDK has no Firebase or Google
  Play services dependency.

[Unreleased]: https://github.com/NeoMambiOrg/freedom-mesh/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/NeoMambiOrg/freedom-mesh/releases/tag/v0.1.0
