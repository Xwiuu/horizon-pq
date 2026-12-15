# Security Policy

## Project status

HORIZON-PQ is **experimental, pre-alpha** software. The current version
(`0.2.0`) performs experimental ML-KEM and ML-DSA operations and CMS file encryption
through OpenSSL (`horizon-pq kem`, `horizon-pq sig`, `horizon-pq secure`), and
adds experimental research commands (`quantum`, `entropy`, `resilience`) that
are not security controls. It provides **no production-qualified cryptographic
protection**; it must not be relied on to protect data, systems or communications. HORIZON-PQ has not
been validated or certified under FIPS 140-3, FIPS 203, FIPS 204, FIPS 205 or
any other standard or program, and it makes no compliance claims.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x (pre-alpha) | Best effort only |
| 0.2.x (pre-alpha) | Best effort only |
| 0.1.x (pre-alpha) | Best effort only |

There are no security guarantees for any version at this stage.

## Reporting a vulnerability

The private reporting channel is GitHub private vulnerability reporting: on the
repository's **Security** tab, choose **Report a vulnerability**.

**If that button does not exist, no private channel is operational yet.** In
that case:

- **Do not disclose vulnerability details publicly.** Do not open public
  issues, pull requests, discussions or posts that describe the
  vulnerability, a proof of concept or an exploit.
- Keep the details private until a private reporting channel is available and
  the maintainers have had a reasonable opportunity to respond.

Even when the button exists, never report a vulnerability in a public issue. No
email address is published for security reports; treat any address claiming to
be one as unverified.

When reporting, please include:

- The affected version or commit.
- A description of the issue and its potential impact.
- Steps to reproduce, if available.

## Scope

In scope: defects in the code and documentation of this repository, including
misleading security or compliance statements.

Private keys written by `kem keygen` and `sig keygen` are unencrypted files protected only by
file permissions, and shared secrets are not securely erased; see
[docs/KEM.md](docs/KEM.md) and [docs/SIGNATURE.md](docs/SIGNATURE.md).
`secure` does the same for the recovered plaintext and its private staging
files, authenticates no sender and validates no recipient certificate chain;
see [docs/SECURE_DATA.md](docs/SECURE_DATA.md).

Out of scope: third-party software, and the security of systems that use this
project, since the current version offers no protection.
