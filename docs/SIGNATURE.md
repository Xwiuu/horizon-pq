# Signatures: ML-DSA key operations (HPQ-S08)

`horizon-pq sig` generates ML-DSA key pairs, signs a file and verifies a
signature. It is **experimental**: it performs ML-DSA operations through the
installed OpenSSL executable and provides no production-qualified
cryptographic protection. HORIZON-PQ implements no ML-DSA mathematics, no
random number generator, no hashing and no key or signature serialization;
OpenSSL does all of it. It is offline: it opens no sockets.

## References

- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, final
  2024-08-13 (<https://csrc.nist.gov/pubs/fips/204/final>). The published
  errata sheet lists minor items only.
- RFC 9881 (October 2025): ML-DSA in X.509 and PKCS#8, the key encoding used
  by OpenSSL. ML-DSA is the FIPS 204 standard; it is **not** the earlier
  Dilithium submission and the two are not interoperable.
- OpenSSL 4.0.3 manual pages for `genpkey`, `pkey` and `pkeyutl` (`-sign`,
  `-verify`, `-rawin`).

The provider commands were verified against OpenSSL 4.0.3 (Fedora 45) on
2026-12-09, and behaviour was requalified on 4.0.4
(see [SECURITY_QUALIFICATION.md](SECURITY_QUALIFICATION.md)). A provider supports this command only from OpenSSL 3.5.0. Using
OpenSSL does not make HORIZON-PQ validated or certified: **no FIPS 140 module
validation is claimed.**

## Usage

```text
horizon-pq sig --help
horizon-pq sig keygen <ALGORITHM> --out-dir <DIRECTORY>
horizon-pq sig sign --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
horizon-pq sig verify --public-key <FILE> --input <FILE> --signature <FILE>
```

ALGORITHM is `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (ASCII case-insensitive;
reports show the canonical name). Argument parsing is identical to `kem`: each
option takes the next argument as its value, and unknown, duplicate, missing
or `--opt=value` arguments are usage errors (exit 2). Keys are never accepted
as arguments, only file paths. There is no force option.

## Signing mode (verified and frozen)

- **Pure ML-DSA** (FIPS 204 ML-DSA.Sign, OpenSSL message-encoding 1) over the
  exact bytes of the input file. The file name and metadata are not signed.
- **Empty context string.** HORIZON-PQ never passes a context.
- **Hedged (randomized) signing**, the OpenSSL default. Signing the same
  message twice yields different signatures; both verify.
- No HashML-DSA, no external mu, no pre-hashing, no custom format. The
  signature file is the provider's raw signature.
- HORIZON-PQ passes no key option, randomness, digest, context or
  deterministic-mode parameter to the provider.

## Sizes

| Set | Signature file | Raw public key (FIPS 204) | Raw private key (FIPS 204) | Public PEM written |
|---|---|---|---|---|
| ML-DSA-44 | 2420 bytes | 1312 | 2560 | 1860 bytes |
| ML-DSA-65 | 3309 bytes | 1952 | 4032 | 2726 bytes |
| ML-DSA-87 | 4627 bytes | 2592 | 4896 | 3595 bytes |

The key files here are the provider's PEM serializations (PKCS#8 and
SubjectPublicKeyInfo), which differ from the raw FIPS 204 key sizes. The PEM
sizes are measured with OpenSSL 4.0.3 and may differ with other providers.

## Artifacts

Output directories follow `kem` exactly: `--out-dir` must not exist (a
dangling symlink counts as existing), its parent must exist, it is created
with mode 0700, every file is created empty with mode 0600 **before** the
provider writes into it, and the process umask is never changed.

| Operation | Files |
|---|---|
| keygen | `private.pem` (PKCS#8 `PRIVATE KEY` PEM, **unencrypted**), `public.pem` (SubjectPublicKeyInfo `PUBLIC KEY` PEM) |
| sign | `signature.bin` (raw, 2420, 3309 or 4627 bytes) |
| verify | none: verification creates no file or directory |

After signing, `signature.bin` must be a regular file of exactly the size for
the key's set with mode exactly 0600, and the directory must still be exactly
0700; otherwise the command fails with `provider produced an invalid
signature.bin` (or `output directory '<path>' is not private`) and cleans up.
On any failure after creation only the files this operation created are
removed, then the directory (never recursively); `error: incomplete output
left at '<path>'` is added if cleanup cannot finish. Secure erasure and
crash-proof cleanup are not claimed.

## Verification outcomes and exit codes

Verification first passes the input checks and the provider key-type check.
Then:

| Outcome | Exit | Condition |
|---|---|---|
| VALID | 0 | provider exit code 0 **and** stdout exactly `Signature Verified Successfully` + newline |
| INVALID | 3 | the signature file size differs from the key set's size (no provider verify call is made), or provider exit code 1 **and** stdout exactly `Signature Verification Failure` + newline |
| error | 1 | anything else: other exit codes, other or empty stdout, timeout, output overflow, spawn failure, input or key errors |

VALID is never reported unless both conditions hold. The INVALID report is
printed on stdout (stderr stays empty) with a `Reason:` line; a failure to
write that report is exit 1. Other exit codes: 0 keygen or sign complete, 1
runtime, provider, filesystem, timeout, artifact or output failure, 2 usage.

**INVALID limitation.** INVALID means verification did not succeed for
well-formed, type-checked inputs, and the result may include an internal
provider verification error; INVALID alone does not prove tampering or a
forged signature. The fail-closed behaviour and exit status 3 are unchanged.
Specifically, the provider's verification call did not succeed. HORIZON-PQ cannot tell a
mathematically invalid signature from a failure inside that call. INVALID is
never reported for input, key or provider-startup errors; those are exit 1
(for example an unopenable signature file makes the provider exit 1 with an
empty stdout, which is an error, not INVALID).

A VALID outcome establishes only that the signature verifies for this input
under this public key. It does not establish the signer's real-world
identity, certificate trust, authorization or confidentiality.

## Resource bounds

| Item | Limit |
|---|---|
| Key files (public, private) | 16384 bytes |
| Signature file | 16384 bytes |
| Input (message) | 16777216 bytes (16 MiB); an empty input is allowed |
| Provider call | 10 seconds, stdout and stderr together at most 262144 bytes, empty environment, null stdin |
| Provider calls per operation | at most 4, one after another |

The message is never read or printed by HORIZON-PQ; only its path and size are
reported. A 16 MiB input was verified with the provider in 0.05 s.

## What is validated by whom

| Check | Provider (OpenSSL) | HORIZON-PQ |
|---|---|---|
| Key decoding (PEM, PKCS#8, SPKI) | yes | no ASN.1 parsing |
| Key type and parameter set | reports it (`-text_pub` first line) | requires exactly `ML-DSA-44|65|87 Public-Key:`; for keygen it must equal the request |
| Non-ML-DSA keys | **signs with Ed25519 and RSA keys** (`pkeyutl -sign -rawin`) | rejects them through the mandatory type check |
| PEM public key header | no (`-pubin` also accepts a private PEM) | yes, first 64 bytes |
| Encrypted private key | fails (`-passin pass:`, no prompt) | maps to `key type check` failure |
| Signature size | verification fails on a wrong size | checks 2420/3309/4627 before the provider verifies |
| Signature mathematics, randomness | yes | no |
| Input file type, size, symlink | no | regular file, no symlink, size limits above |
| Output file type, size, mode | no | regular, expected size, mode 0600; directory 0700 |

## Provider, PATH and input trust

- The `openssl` executable is the first one on the absolute directories of
  `PATH`. Every absolute `PATH` entry and the resolved `openssl` must be
  trusted. A hijacked `PATH` would be handed the private-key file path and
  would control all provider output, including the verification result and
  the reported version: a hostile provider can make any signature look VALID.
  Resolution is not race-free.
- Input files, keys, signatures and their directories are assumed trusted.
  The Rust checks (symlink, regular file, size, PEM header) are best effort,
  because the provider re-opens the same path afterwards (a check-then-use
  window). Race-free confinement is not claimed.
- Only the frozen file names are created in the output directory.

## Descendant processes

On a timeout or output overflow HORIZON-PQ kills and reaps the provider
process it started. Processes that the provider itself starts are not tracked
and may outlive it; terminating all descendants would need a process-group
kill, which the standard library cannot do without unsafe code.

## Limitations

- The private key is stored without password protection; file permissions
  alone are not comprehensive key protection. Files are not securely erased
  and memory is not zeroized by HORIZON-PQ.
- A signature does not establish the signer's identity, certificate trust,
  authorization or confidentiality. There are no certificates, no key
  distribution and no revocation.
- Interoperability tests against OpenSSL itself are wrapper-level checks, not
  independent validation of the primitive.
- Not qualified for production cryptographic protection; this does not
  provide complete post-quantum security. Experimental.
