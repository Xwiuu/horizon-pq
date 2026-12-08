# Cryptographic Registry

The registry is a built-in, read-only, informational list of 16
cryptographic algorithms and their standardization and quantum-exposure
metadata. It is compiled into the binary, works offline and performs no
cryptographic operations.

**Verification date: 2026-12-08.** The registry is a snapshot of the sources
listed below as of that date. Standards, errata and publication status can
change after it.

## Data model

Each entry (`src/registry.rs`) has:

| Field | Meaning |
|---|---|
| `id` | Canonical identifier, matched ASCII case-insensitively. |
| `name` | Full name of the algorithm or parameter set. |
| `family` | Mathematical family or construction. |
| `purposes` | One or more of `key-encapsulation`, `key-agreement`, `public-key-encryption`, `digital-signature`, `symmetric-block-encryption`, `hashing`. |
| `standardization` | `Published NIST FIPS`, `Published NIST Special Publication` or `IETF RFC (Informational)`. |
| `quantum` | Quantum exposure class (see [Classification semantics](#classification-semantics)). |
| `pqc_category` | `1`, `2`, `3`, `5`, `parameter-dependent` or `not-applicable`. |
| `references` | One or more authoritative sources, each with an HTTPS URL. |
| `notes` | Short qualification of the entry. |

## CLI contract

```text
horizon-pq registry list
horizon-pq registry show <ALGORITHM>
horizon-pq registry --help
```

| Invocation | Result | Exit code |
|---|---|---|
| `registry list` | table of all entries (identifier, purposes, quantum class) on stdout | 0 |
| `registry show <ALGORITHM>` | all metadata of one entry on stdout, with canonical identifier | 0 |
| `registry --help` | registry help on stdout | 0 |
| `registry` (no command) | `error: missing registry command` and usage on stderr | 2 |
| `registry show` (no identifier) | `error: missing algorithm identifier` and usage on stderr | 2 |
| `registry show <X>` with unknown `X` | `error: unknown algorithm 'X'` and a hint to run `registry list` on stderr | 2 |
| any unrecognized command or extra argument | error and usage on stderr | 2 |
| stdout cannot be written | nothing | 1 |

Command names are case-sensitive. Algorithm identifiers are ASCII
case-insensitive (`ml-kem-768` shows `ML-KEM-768`); identifiers that differ in
any other way, including non-ASCII look-alike characters, surrounding spaces
or non-UTF-8 bytes, are unknown. `registry show` ends with the statement
"Informational only. Standardization is not implementation validation or
certification."

## Entries

| Identifier | Purposes | Quantum | PQC category | References |
|---|---|---|---|---|
| RSA | public-key-encryption, digital-signature | quantum-vulnerable | not-applicable | FIPS 186-5, RFC 8017 |
| ECDSA | digital-signature | quantum-vulnerable | not-applicable | FIPS 186-5 |
| ECDH | key-agreement | quantum-vulnerable | not-applicable | SP 800-56A Rev. 3 |
| X25519 | key-agreement | quantum-vulnerable | not-applicable | RFC 7748 |
| Ed25519 | digital-signature | quantum-vulnerable | not-applicable | FIPS 186-5, RFC 8032 |
| AES-128 | symmetric-block-encryption | quantum-margin | not-applicable | FIPS 197, NIST PQC Call for Proposals (2016) |
| AES-256 | symmetric-block-encryption | quantum-margin | not-applicable | FIPS 197, NIST PQC Call for Proposals (2016) |
| SHA-256 | hashing | quantum-margin | not-applicable | FIPS 180-4, NIST PQC Call for Proposals (2016) |
| SHA-512 | hashing | quantum-margin | not-applicable | FIPS 180-4 |
| ML-KEM-512 | key-encapsulation | post-quantum-design | 1 | FIPS 203 |
| ML-KEM-768 | key-encapsulation | post-quantum-design | 3 | FIPS 203 |
| ML-KEM-1024 | key-encapsulation | post-quantum-design | 5 | FIPS 203 |
| ML-DSA-44 | digital-signature | post-quantum-design | 2 | FIPS 204 |
| ML-DSA-65 | digital-signature | post-quantum-design | 3 | FIPS 204 |
| ML-DSA-87 | digital-signature | post-quantum-design | 5 | FIPS 204 |
| SLH-DSA | digital-signature | post-quantum-design | parameter-dependent | FIPS 205 |

Run `horizon-pq registry show <ALGORITHM>` for the name, family,
standardization status and notes of each entry.

## Classification semantics

| Class | Meaning | Basis |
|---|---|---|
| `quantum-vulnerable` | Vulnerable to known quantum algorithms on a sufficiently capable fault-tolerant quantum computer. Used for schemes based on integer factorization or discrete logarithms, including elliptic curves. | FIPS 203, Section 1, states that the security of such schemes is at risk from sufficiently capable quantum computers. SP 800-57 Part 1 Rev. 5 states that Shor's algorithms running on future quantum computers are projected to be able to defeat the security of currently approved asymmetric algorithms. |
| `quantum-margin` | Not based on factoring or discrete logarithms; subject to quantum security-margin considerations. Used for the listed block ciphers and hash functions. | The NIST PQC Call for Proposals (2016), Section 4.A.5, defines security categories 1, 3 and 5 relative to key search on a block cipher with a 128-, 192- or 256-bit key (such as AES) and categories 2 and 4 relative to collision search on a 256- or 384-bit hash function (such as SHA-256 or SHA-384). |
| `post-quantum-design` | Designed for post-quantum resistance. Used for the algorithms standardized in FIPS 203, FIPS 204 and FIPS 205. | The respective standards. |
| `not-assessed` | Unknown or not assessed. Defined in the model; no current entry uses it. | — |

The PQC category is the security category claimed for the parameter set in
its standard (FIPS 203, FIPS 204). It is `not-applicable` for algorithms that
are not post-quantum designs and `parameter-dependent` for SLH-DSA, whose 12
parameter sets in FIPS 205 claim category 1, 3 or 5. FIPS 204, Section 3.6.1,
reduces ML-DSA-44 to category 1 when key generation uses an approved random
bit generator with at least 128 but less than 192 bits of security strength.

A class describes exposure to known quantum attacks at the family or parameter
set level. It is not a statement about any implementation, configuration or
deployment.

## Authoritative sources

Publication status as verified on **2026-12-08**.

| Source | Status |
|---|---|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | Final, published 2024-08-13. |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | Final, published 2024-08-13. |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | Final, published 2024-08-13. |
| [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) | Final, published 2001; updated 2023-05-09 with no technical changes. |
| [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) | Final, August 2015 edition. NIST announced on 2023-03-07 a decision to revise FIPS 180-4; no replacement had been published as of the verification date. |
| [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) | Final, published 2023-02-03. |
| [SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final) | Final, April 2018. NIST announced on 2026-01-06 a decision to update it; Rev. 3 was still current as of the verification date. |
| [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) | Informational, January 2016. |
| [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) | Informational, January 2017. |
| [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) | Informational, November 2016. |
| [NIST PQC Call for Proposals (2016)](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf) | Call for proposals, December 2016; source of the security category definitions. |
| NIST SP 800-57 Part 1 Rev. 5 | Final, May 2020. Used only for the classification semantics above; not referenced by any entry. |

### FIPS 180-4 URL

The page `https://csrc.nist.gov/pubs/fips/180-4/final` is the March 2012
edition of FIPS 180-4, which was **withdrawn on 2015-08-05**. The registry
therefore references the current August 2015 edition at
`https://csrc.nist.gov/pubs/fips/180-4/upd1/final`.

### Errata review

The published errata of FIPS 203, FIPS 204 and FIPS 186-5, and the verified
technical errata of RFC 7748, RFC 8032 and RFC 8017, were reviewed on the
verification date. None affects the registry metadata. No errata were listed
for FIPS 205.

## Known limitations

- RSA, ECDSA, ECDH and SLH-DSA are **family-level entries**. Their security
  depends on parameters (modulus size, curve or parameter set) that the
  registry does not model, so no single security strength or category is
  assigned.
- The registry is **informational only**. It is not a compliance assessment,
  not a scanner and not a recommendation engine. It does not tell users which
  algorithm to choose or whether a system is secure.
- **Standardization is not validation or certification.** A published
  standard says nothing about whether a given implementation is correct,
  validated or certified, and HORIZON-PQ itself is not validated or certified.
- The registry is a **snapshot as of 2026-12-08**. New publications,
  revisions, withdrawals, errata or cryptanalysis after that date are not
  reflected until the registry is reviewed again.
