# Security Policy

Freedom Mesh handles private communication for people who may be at risk.
We take security reports seriously and appreciate responsible disclosure.

## Supported versions

Only the latest released version receives security fixes.

| Version | Supported |
| --- | --- |
| 0.1.x (latest) | Yes |
| Older releases | No |

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a
security problem.**

Report it privately by either:

- using GitHub's **"Report a vulnerability"** button on the repository's
  *Security* tab (private vulnerability reporting), or
- emailing **admin@neomambi.com** with the subject `SECURITY: Freedom Mesh`.

Please include:

- a description of the problem and its impact,
- the affected version, platform (Android / iOS) and device if relevant,
- steps to reproduce or a proof of concept,
- any suggested fix or mitigation.

## What to expect

- We acknowledge reports within **5 business days**.
- We keep you informed while we investigate and fix the issue.
- We aim to release a fix within **90 days** of the report, sooner for severe
  issues, and coordinate the disclosure date with you.
- With your permission, we credit you in the release notes.

## Scope

In scope: the code in this repository and the published `com.neomambi.freedom:mesh` artifacts, including the wire protocol and the relay protocol described in `docs/RELAY_PROTOCOL.md`.

Out of scope: vulnerabilities in third-party dependencies that are already
public (please report those upstream), denial of service by radio jamming, and
issues that require a rooted/jailbroken or otherwise compromised device.

## Security model notes

See the "Security model" section of the [README](README.md). The SDK has not been
independently audited.
