# Contributing to Freedom Mesh

Thank you for helping! Bug reports, fixes, tests, documentation and protocol
reviews are all welcome.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on
  the approach. Changes to the wire format must stay interoperable with
  already-deployed clients.
- **Security problems:** do not open a public issue — follow [SECURITY.md](SECURITY.md).
- Be kind: this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

- JDK 17+, Android SDK (compileSdk 37); Xcode on macOS for the iOS targets.
- Run the tests before opening a pull request:

  ```sh
  ./gradlew :mesh:testAndroidHostTest   # everywhere
  ./gradlew :mesh:allTests              # macOS, includes the iOS simulator
  ```

## Code guidelines

- Kotlin, official code style. Keep shared logic in `commonMain`; platform code
  only for platform APIs.
- Code, comments and documentation are written in English.
- Every Kotlin file starts with:

  ```kotlin
  // SPDX-License-Identifier: GPL-3.0-or-later
  // Copyright (C) 2024-2026 Neo Mambi, LLC
  ```

  (or your own copyright line, if you prefer to keep it, next to it).
- Add tests for bug fixes and new behaviour. Cryptographic code must come with
  known-answer test vectors.
- Anything that parses data from the network must reject malformed input
  without throwing past the API boundary and must bound memory use.
- Update `CHANGELOG.md` under "Unreleased".

## Developer Certificate of Origin (DCO)

We do not use a CLA. Instead, every commit must be signed off, certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/):

> By making a contribution to this project, I certify that:
>
> (a) The contribution was created in whole or in part by me and I have the
> right to submit it under the open source license indicated in the file; or
>
> (b) The contribution is based upon previous work that, to the best of my
> knowledge, is covered under an appropriate open source license and I have the
> right under that license to submit that work with modifications, whether
> created in whole or in part by me, under the same open source license (unless
> I am permitted to submit under a different license), as indicated in the
> file; or
>
> (c) The contribution was provided directly to me by some other person who
> certified (a), (b) or (c) and I have not modified it.
>
> (d) I understand and agree that this project and the contribution are public
> and that a record of the contribution (including all personal information I
> submit with it, including my sign-off) is maintained indefinitely and may be
> redistributed consistent with this project or the open source license(s)
> involved.

Add the sign-off with `git commit -s`, which appends:

```
Signed-off-by: Your Name <you@example.com>
```

Contributions are licensed under GPL-3.0-or-later, the licence of this project.

## Pull requests

- One logical change per pull request, with a clear description of what and why.
- CI must be green.
- A maintainer reviews every pull request; please be patient.
