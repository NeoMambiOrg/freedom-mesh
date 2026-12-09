# Credits

Freedom Mesh stands on the shoulders of other free software projects. Thank
you to everyone who built them.

## bitchat

- Project: **bitchat** — <https://github.com/permissionlesstech/bitchat>
- Licence: The Unlicense (public-domain dedication) —
  [`third_party_licenses/bitchat-Unlicense.txt`](third_party_licenses/bitchat-Unlicense.txt)
- What we took: the mesh design — a BLE mesh where every device is central and
  peripheral, TTL-limited relaying, Noise XX sessions for private messages,
  store-and-forward, Golomb-coded-set gossip sync and fragmentation — and the v2
  binary packet format (header layout, flags, message types, TLV tags). These
  were reimplemented in Kotlin Multiplatform using the bitchat iOS source
  (revisions `0d1cdc76` and `v1.8.0`) as a reference. Later security
  improvements from bitchat iOS pull requests #1406, #1407, #1569, #1588 and
  #1719 were adapted.

## bitchat-android

- Project: **bitchat-android** — <https://github.com/permissionlesstech/bitchat-android>
- Licence: GNU General Public License version 3 —
  [`third_party_licenses/bitchat-android-GPL-3.0.txt`](third_party_licenses/bitchat-android-GPL-3.0.txt)
- What we took: the bitchat-android source was a reference while the Android
  side was first written, and the following upstream changes were adapted:

  | Upstream commit | Upstream subject | Adapted in |
  | --- | --- | --- |
  | `f0a761c5` | Protect fragment assemblies against injected frames | `protocol/FragmentManager.kt` |
  | `17c1d102` | Bound chat workloads under heavy activity (sync pacing) | `core/MeshService.kt` |
  | `43c99e63` | Reject unsupported GCS filter parameters | `sync/GcsFilter.kt` |
  | `df0b1389`, `30f911f9` | Confirm every panic wipe stage | `identity/IdentityReset.kt` |
  | `4ef1b9c7` | Pin the collision, the replay, and the peer scoping (tests) | idea used in the identity security tests |

  Because of this, Freedom Mesh is distributed under the GPL (version 3 or, at
  your option, any later version), which is compatible with bitchat-android's
  licence.

bitchat and bitchat-android are independent projects. They are not affiliated
with Neo Mambi, LLC and do not endorse this SDK. Freedom Mesh deliberately uses
its own BLE service UUID and does not join the bitchat network.

## TweetNaCl

`crypto/internal/TweetNaCl.kt` is a Kotlin port of
[TweetNaCl](https://tweetnacl.cr.yp.to/) by Daniel J. Bernstein, Bernard van
Gastel, Wesley Janssen, Tanja Lange, Peter Schwabe and Sjaak Smetsers, which is
in the public domain.

## Specifications

- [The Noise Protocol Framework](https://noiseprotocol.org/noise.html) by Trevor Perrin (public domain).
- RFC 8439 (ChaCha20 and Poly1305), RFC 7748 (X25519), RFC 8032 (Ed25519),
  RFC 5869 (HKDF), RFC 1951 (DEFLATE).

## Libraries

The libraries the SDK depends on are listed with their licences in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
