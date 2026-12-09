# Third-party licences

## Runtime dependencies

These libraries are declared by the published `com.neomambi.freedom:mesh`
artifacts and are downloaded by Gradle; they are not copied into this
repository.

| Component | Used on | Licence |
| --- | --- | --- |
| [kotlinx.coroutines](https://github.com/Kotlin/kotlinx.coroutines) | all | Apache-2.0 |
| [kotlinx-datetime](https://github.com/Kotlin/kotlinx-datetime) | all | Apache-2.0 |
| [Ktor client](https://github.com/ktorio/ktor) (core, websockets) | all | Apache-2.0 |
| [multiplatform-settings](https://github.com/russhwolf/multiplatform-settings) | all | Apache-2.0 |
| [cryptography-kotlin](https://github.com/whyoleg/cryptography-kotlin) (core, JDK and Apple providers) | all | Apache-2.0 |
| [AndroidX Security Crypto](https://developer.android.com/jetpack/androidx/releases/security) | Android | Apache-2.0 |
| [Tink](https://github.com/tink-crypto/tink-java) (transitive, via AndroidX Security) | Android | Apache-2.0 |
| Kotlin standard library | all | Apache-2.0 |

Platform frameworks (Android SDK, CoreBluetooth, Security, Network,
Foundation and zlib on iOS) are provided by the operating system.

## Code included in this repository

| Component | Where | Licence |
| --- | --- | --- |
| TweetNaCl, ported to Kotlin | `mesh/src/commonMain/.../crypto/internal/TweetNaCl.kt` | Public domain |
| Design and packet format of bitchat | throughout (see [CREDITS.md](CREDITS.md)) | The Unlicense — [text](third_party_licenses/bitchat-Unlicense.txt) |
| Changes adapted from bitchat-android | see [CREDITS.md](CREDITS.md) | GPL-3.0 — [text](third_party_licenses/bitchat-android-GPL-3.0.txt) |

The Apache License 2.0 text is available at
<https://www.apache.org/licenses/LICENSE-2.0.txt>.
