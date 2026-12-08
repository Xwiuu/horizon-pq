# Threat Model

This is the initial threat model for HORIZON-PQ `0.1.0`. It covers the
engineering foundation only and will be revised when an approved mission
changes what the software does.

## Scope

Version `0.1.0` is a command-line program that prints help or version text
and informational metadata from a built-in, read-only cryptographic algorithm
registry (see [REGISTRY.md](REGISTRY.md)). It performs no cryptographic
operations, no network communication and no file
writes, and it processes no user data beyond its command-line arguments.

## Security assumptions

- The program runs on a trusted Linux x86-64 host with an uncompromised
  operating system, Rust toolchain and standard library.
- The Rust toolchain used to build the binary is obtained from official
  sources.
- Users understand that the project is experimental, pre-alpha software that
  provides no cryptographic protection.

## Assets

- **Source code and history integrity**: the repository content and its Git
  history.
- **Build integrity**: the binary built from that source, and the committed
  `Cargo.lock`.
- **Accuracy of security claims**: documentation must not overstate what the
  project provides; misleading claims could cause users to rely on it.
- **Registry metadata accuracy**: the purposes, standardization status,
  quantum classification, security categories, references and notes shown by
  the registry.

## Trust boundaries

- **Command-line arguments → program**: arguments are untrusted input.
- **Program → stdout/stderr**: output streams may be closed, full or
  redirected.
- **Contributors → repository**: by project convention, changes are
  proposed through pull requests and reviewed before merging. This is not
  yet technically enforced (no branch protection is configured).
- **Toolchain → binary**: the build trusts the Rust toolchain; there are no
  third-party crates.

## Potential threats

| Threat | Current mitigation |
|---|---|
| Malformed or non-UTF-8 arguments cause a panic or undefined behavior | Arguments read with `args_os()`; anything outside the documented commands is rejected with exit code 2; unsafe code is forbidden. |
| Output write failure causes a panic or a misleading success status | Write errors are handled and reported with exit code 1. |
| Supply-chain compromise through dependencies | No third-party dependencies; `Cargo.lock` committed; builds use `--locked`. |
| Secrets or machine-specific data committed to the repository | Review of tracked files before release; local tooling is excluded from version control. |
| Users rely on the project for protection it does not provide | Documentation states the experimental status and that no cryptographic protection is provided; no FIPS validation or certification is claimed. |
| Incorrect or outdated classification misleads users | Metadata taken from authoritative sources (NIST FIPS and SP publications, IETF RFCs) with a recorded verification date; independent review of the metadata; unit tests pin every entry's quantum classification and integration tests pin the exact output of the list and of selected entries; output states that the registry is informational only and that standardization is not validation or certification. |
| Unreviewed or malicious changes | By project convention, changes are proposed through pull requests and reviewed before merging; this is not yet technically enforced (no branch protection is configured). |

## Limitations

- No independent security audit has been performed.
- The project has not been validated or certified under FIPS 140-3, FIPS 203,
  FIPS 204, FIPS 205 or any other standard or program.
- Only Linux x86-64 is tested.
- The registry is a snapshot verified on 2026-12-08. It can become outdated
  when standards are revised, withdrawn or corrected, or when new
  cryptanalysis is published, until it is reviewed again.
- A private vulnerability reporting channel has not yet been established (see
  [SECURITY.md](../SECURITY.md)).

## Security non-goals

For version `0.1.0`, HORIZON-PQ does not aim to:

- Provide confidentiality, integrity or authenticity for any data.
- Implement or expose cryptographic algorithms, keys or protocols.
- Detect, scan or assess cryptographic usage in other systems.
- Defend against an attacker who controls the host, the operating system or
  the build toolchain.
- Resist side-channel or physical attacks.

## References

Post-quantum standards relevant to future missions:

- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard:
  <https://csrc.nist.gov/pubs/fips/203/final>
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard:
  <https://csrc.nist.gov/pubs/fips/204/final>
- NIST FIPS 205, Stateless Hash-Based Digital Signature Standard:
  <https://csrc.nist.gov/pubs/fips/205/final>

These references are informational. Citing them does not imply that
HORIZON-PQ implements, conforms to, or is validated against these standards.
