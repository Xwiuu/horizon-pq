# Cryptographic resilience laboratory

`horizon-pq resilience` runs a fixed set of local experiments that change one
input of an existing HORIZON-PQ operation and compare the **expected** with the
**observed** behaviour. It is experimental validation of the wrappers and of
their use of the OpenSSL provider. It is **not cryptanalysis**, not a test of
the algorithms' security and not a security certification.

It is new in v0.2.0: the v0.1.0 binary does not have this command.

```text
horizon-pq resilience --help
horizon-pq resilience run --suite kem|signature|secure|proof|all
```

`--suite` is required, exactly once. There is no other option: the command takes
no key, ciphertext, file, host or provider argument of yours.

## Method

The experiments call the same internal operations as `kem`, `sig`, `secure` and
`proof`; the laboratory has no cryptography, parser or process handling of its
own. All inputs are throwaway keys and fixed synthetic data (a 64-byte message
and a one-file source fixture). Each change is applied to a private copy, so the
originals stay intact for the following scenarios. The order is fixed: `kem`,
`signature`, `secure`, `proof`.

Unlike `kem` itself, the laboratory reads the throwaway shared secrets (and the
recovered synthetic plaintext) to compare them. They are never printed.

The first scenario of each suite is its **control**. A suite whose control does
not observe `ACCEPTED` proves nothing, so the run stops.

The `secure` suite creates a one-day ML-DSA-65 authority and two ML-KEM-768
recipient certificates with fixed `openssl` commands, because `secure` itself
creates no certificates.

## Scenarios

| ID | Change | Expected observation |
|---|---|---|
| K1 | none: key generation, encapsulation, decapsulation | `ACCEPTED` (shared secrets equal) |
| K2 | bit 0 of the last ciphertext byte flipped | `IMPLICIT_REJECTION` |
| K3 | a second ML-KEM-768 private key | `IMPLICIT_REJECTION` |
| K4 | ciphertext shortened by one byte | `REJECTED_BY_LENGTH_CHECK` |
| S1 | none: ML-DSA-65 signature and message | `ACCEPTED` |
| S2 | bit 0 of the first message byte flipped | `REFUSED_BY_PROVIDER` |
| S3 | bit 0 of the first signature byte flipped | `REFUSED_BY_PROVIDER` |
| S4 | a second public key | `REFUSED_BY_PROVIDER` |
| S5 | signature shortened by one byte | `REJECTED_BY_LENGTH_CHECK` |
| C1 | none: encryption and authenticated decryption | `ACCEPTED` (plaintext equal) |
| C2 | bit 0 of the last encrypted content byte flipped | `REFUSED_BY_PROVIDER` |
| C3 | envelope shortened by one byte | `REJECTED_BY_PROFILE_CHECK` |
| C4 | certificate and private key of a second recipient | `REFUSED_BY_PROVIDER` |
| P1 | none: signed evidence bundle | `ACCEPTED` |
| P2 | one byte of a report changed, same size | `REJECTED_BY_DIGEST_CHECK` |
| P3 | one hex digit of a manifest digest changed | `REFUSED_BY_PROVIDER` |
| P4 | bit 0 of the first signature byte flipped | `REFUSED_BY_PROVIDER` |
| P5 | a second public key | `REFUSED_BY_PROVIDER` |

In C2 the flipped byte is at `length - 19`: the fixed profile ends with the
encrypted content, a 2-byte header and the 16-byte tag.

## Observations and how they are classified

| Observation | Meaning |
|---|---|
| `ACCEPTED` | the operation succeeded (for ML-KEM, with the sender's secret) |
| `IMPLICIT_REJECTION` | decapsulation completed and the secret differs; ML-KEM does not report an error for a modified ciphertext or another key |
| `REFUSED_BY_PROVIDER` | ML-DSA: exit status 1 with `Signature Verification Failure`; CMS: `cms -decrypt` exit status 4 |
| `REJECTED_BY_LENGTH_CHECK` | HORIZON-PQ refused the length; the provider operation did not run |
| `REJECTED_BY_PROFILE_CHECK` | the envelope did not match the fixed profile (`asn1parse` ran and the structure differs, or `asn1parse` exited with status 1 and printed only ASN.1 parse errors, see below); authenticated decryption was **not** exercised |
| `REJECTED_BY_DIGEST_CHECK` | a report did not match the digest in the signed manifest |
| `UNEXPECTED_ARTIFACT` | a recognized rejection left a file in the output directory, such as plaintext |

A scenario is `EXPECTED` when the observation equals the expected one, and
`UNEXPECTED` for any other completed observation, including a different
rejection mechanism.

Everything else is an **infrastructure failure**: a missing or unsupported
provider, a spawn failure, a timeout, an output overflow, a signal, any other
exit status or message, and a filesystem error seen by HORIZON-PQ, including an
output directory that cannot be read. The run stops at the first one.

`asn1parse` exits with status 1 both for malformed DER and for an I/O or
resource error of its own (a file it cannot open or read, no free descriptor),
so the status alone proves nothing. Measured with OpenSSL 4.0.4, stderr tells
them apart: for a truncated or malformed envelope it consists only of
error-queue lines of the `asn1 encoding routines` library; an I/O error prints
`Can't open ...` or `system library` / `BIO routines` lines, and an empty file
prints a bare `Error: offset out of range`. At C3, exit status 1 counts as
`REJECTED_BY_PROFILE_CHECK` only when stderr is non-empty and every line is such
an ASN.1 error-queue line; exit status 1 with no message, any other message, or
a mixed message is an infrastructure failure (exit status 1, `INCOMPLETE`), not
an observed rejection. The signal is specific to the qualified provider: a
provider that words its errors differently makes C3 inconclusive (and not expected to
count as a demonstrated rejection). `secure decrypt` and `secure encrypt` themselves are unchanged. C3
does not exercise authenticated decryption in any case.

`REFUSED_BY_PROVIDER` means that the provider refused. It may include an
internal provider error, and alone it does not prove that anything was tampered
with.

## Exit status

| Status | Meaning |
|---|---|
| 0 | every selected scenario completed with the expected observation |
| 1 | infrastructure failure, incomplete run, failed control, cleanup failure or stdout write failure |
| 2 | usage error or unknown suite; nothing ran |
| 3 | the run completed with at least one `UNEXPECTED` observation |

Status 1 takes precedence over status 3. After an infrastructure failure the
completed scenarios are still printed, with `Status: INCOMPLETE`, and the reason
goes to stderr. If the provider cannot be opened, only the error is printed.

## Provider and resource limits

- The `openssl` executable found on `PATH`: 3.5.0 or later for `kem`,
  `signature` and `proof`; 3.6.0 or later for `secure` (and so for `all`).
- 18 scenarios and a fixed sequence of provider calls, at most 200.
- Each provider call: the existing 10-second deadline and 262144-byte output
  limit.
- A 120-second run deadline, checked only **before** each engine operation or
  laboratory provider call. An operation that has already started is not
  interrupted at 120 seconds: it ends when its own provider calls end, each
  bounded by 10 seconds. The longest operation makes 7 provider calls (the
  provider version check plus six for `secure encrypt` and `secure decrypt`;
  `proof sign` also makes 7), so a run can last at most 120 + 7 x 10 = 190
  seconds plus scheduling overhead before it stops with a deadline error. The
  120 seconds is therefore a limit on starting work, not a hard cap on the run's
  duration. (Counted from the provider-call log of `--suite all`; the longest
  groups are the 7-call encryption, decryption and signing operations.)
- Report at most 8192 bytes.

## Workspace

Everything is written inside one new directory under `TMPDIR` (default `/tmp`),
created with mode 0700; files have mode 0600. `TMPDIR` must be an absolute path.
The directory is removed after success and after every handled failure; if it
cannot be removed, its path is printed and the exit status is 1. The invoking
directory is not touched and no network is used.

A process that is killed or interrupted leaves the directory behind, with its
throwaway private keys. Deletion is not secure erasure.

## Results on the development host

Real output of `resilience run --suite all`, release build of `main`, OpenSSL
4.0.4, Linux x86-64. All four single suites also completed with status 0.

```text
$ horizon-pq resilience run --suite all
HORIZON-PQ resilience report
Experimental local experiments on throwaway data; not cryptanalysis or a security certification.
Suite: all
Provider: OpenSSL 4.0.4 1 Dec 2026 (Library: OpenSSL 4.0.4 1 Dec 2026)

[kem] ML-KEM-768
  K1  valid round trip                          expected ACCEPTED  observed ACCEPTED  EXPECTED
  K2  ciphertext modified, same length          expected IMPLICIT_REJECTION  observed IMPLICIT_REJECTION  EXPECTED
  K3  different private key                     expected IMPLICIT_REJECTION  observed IMPLICIT_REJECTION  EXPECTED
  K4  ciphertext truncated by one byte          expected REJECTED_BY_LENGTH_CHECK  observed REJECTED_BY_LENGTH_CHECK  EXPECTED

[signature] ML-DSA-65
  S1  valid signature and message               expected ACCEPTED  observed ACCEPTED  EXPECTED
  S2  message modified                          expected REFUSED_BY_PROVIDER  observed REFUSED_BY_PROVIDER  EXPECTED
  S3  signature modified, same length           expected REFUSED_BY_PROVIDER  observed REFUSED_BY_PROVIDER  EXPECTED
  S4  different public key                      expected REFUSED_BY_PROVIDER  observed REFUSED_BY_PROVIDER  EXPECTED
  S5  signature truncated by one byte           expected REJECTED_BY_LENGTH_CHECK  observed REJECTED_BY_LENGTH_CHECK  EXPECTED

[secure] CMS AuthEnvelopedData, ML-KEM-768, AES-256-GCM
  C1  valid encryption and decryption           expected ACCEPTED  observed ACCEPTED  EXPECTED
  C2  encrypted content modified                expected REFUSED_BY_PROVIDER  observed REFUSED_BY_PROVIDER  EXPECTED
  C3  envelope truncated by one byte            expected REJECTED_BY_PROFILE_CHECK  observed REJECTED_BY_PROFILE_CHECK  EXPECTED
  C4  different recipient                       expected REFUSED_BY_PROVIDER  observed REFUSED_BY_PROVIDER  EXPECTED

[proof] ML-DSA-65 signed evidence bundle
  P1  signed bundle verifies                    expected ACCEPTED  observed ACCEPTED  EXPECTED
  P2  report modified, same size                expected REJECTED_BY_DIGEST_CHECK  observed REJECTED_BY_DIGEST_CHECK  EXPECTED
  P3  manifest modified, still well-formed      expected REFUSED_BY_PROVIDER  observed REFUSED_BY_PROVIDER  EXPECTED
  P4  signature modified, same length           expected REFUSED_BY_PROVIDER  observed REFUSED_BY_PROVIDER  EXPECTED
  P5  different public key                      expected REFUSED_BY_PROVIDER  observed REFUSED_BY_PROVIDER  EXPECTED

Scenarios completed: 18 of 18
Expected observations: 18
Unexpected observations: 0
Status: COMPLETE
Limitations:
  Bounded experiments on throwaway data with this provider only; not proof of
  security or of resistance to attacks, and not a certification.
  IMPLICIT_REJECTION is a different shared secret, not an error.
  REFUSED_BY_PROVIDER means the provider refused; it may include an internal
  provider error and alone does not prove tampering.
  REJECTED_BY_PROFILE_CHECK does not exercise authenticated decryption.
  Results vary with the provider; cryptographic artifacts are random.
  Temporary files are deleted, not securely erased.
```

The report contains no path, key, secret or artifact. Its structure and order
are deterministic; keys, signatures, ciphertexts and envelopes are random on
every run.

Measured for `--suite all` on that host: 1.3 s elapsed, about 8 MB peak
resident memory (the largest single process), 128 provider calls, nothing left
in `TMPDIR`. These are observations of one host, not performance claims.

## Reproduction

```bash
cargo build --locked --release
./target/release/horizon-pq resilience run --suite all
cargo test --locked --test resilience
```

The tests use the real provider for every scenario outcome. Shell scripts that
stand in for `openssl` are used only to inject failures and forced results; they
are not evidence of cryptographic behaviour.

## Limitations

- Bounded experiments, one change per scenario, one parameter set per algorithm
  (ML-KEM-768, ML-DSA-65). Other parameter sets are covered by the `kem` and
  `sig` tests, not by this laboratory.
- The expected results are not proof that ML-KEM, ML-DSA, AES-GCM, the provider
  or HORIZON-PQ is secure or resists attacks.
- No side-channel, fault, fuzzing or key-recovery experiments; no security score.
- The host, the `openssl` executable with its configuration, and `TMPDIR` are
  trusted.
- A valid evidence bundle does not prove that a migration is complete, that the
  source tree is unchanged or who the signer is.
