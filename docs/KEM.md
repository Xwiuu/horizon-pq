# KEM: ML-KEM key operations (HPQ-S07)

`horizon-pq kem` generates ML-KEM key pairs, encapsulates to a public key and
decapsulates a ciphertext. It is **experimental**: it performs ML-KEM
operations through the installed OpenSSL executable and provides no
production-qualified cryptographic protection. HORIZON-PQ implements no
ML-KEM mathematics, no random number generator and no key serialization;
OpenSSL does all of it. It is offline: it opens no sockets.

## References

- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*,
  final 2024-08-13 (<https://csrc.nist.gov/pubs/fips/203/final>). The
  published errata sheet lists editorial potential updates only.
- RFC 9935 (March 2026): ML-KEM key serialization in X.509 and PKCS#8, the
  default private-key encoding used by OpenSSL.
- OpenSSL 4.0.3 manual pages for `genpkey`, `pkey` and `pkeyutl`
  (`-encap`, `-decap`).
- ML-KEM is the FIPS 203 standard. It is **not** the same as the earlier
  Kyber submission: the algorithms are not interoperable.

The provider commands were verified against OpenSSL 4.0.3 (Fedora 45) on
2026-12-09, and behaviour was requalified on 4.0.4
(see [SECURITY_QUALIFICATION.md](SECURITY_QUALIFICATION.md)). A provider supports this command only from OpenSSL 3.5.0. Using
OpenSSL does not make HORIZON-PQ validated or certified: **no FIPS 140 module
validation is claimed.**

## Usage

```text
horizon-pq kem --help
horizon-pq kem keygen <ALGORITHM> --out-dir <DIRECTORY>
horizon-pq kem encaps --public-key <FILE> --out-dir <DIRECTORY>
horizon-pq kem decaps --private-key <FILE> --ciphertext <FILE> --out-dir <DIRECTORY>
```

ALGORITHM is `ML-KEM-512`, `ML-KEM-768` or `ML-KEM-1024` (ASCII
case-insensitive; reports show the canonical name). Each option takes the next
argument as its value, whatever it looks like. Unknown, duplicate, missing or
`--opt=value` arguments are usage errors (exit 2). Keys and secrets are never
accepted as arguments, only file paths. There is no force option.

## Sizes (FIPS 203)

| Set | Ciphertext | Shared secret |
|---|---|---|
| ML-KEM-512 | 768 bytes | 32 bytes |
| ML-KEM-768 | 1088 bytes | 32 bytes |
| ML-KEM-1024 | 1568 bytes | 32 bytes |

The raw encapsulation and decapsulation keys are 800/1632, 1184/2400 and
1568/3168 bytes, but the files here are the provider's PEM serializations
(for example a 1166-byte public PEM for ML-KEM-512), which are larger.

## Artifacts and key formats

Every output directory is new: `--out-dir` must not exist (a dangling symlink
counts as existing) and its parent must exist; parents are never created.
The directory is created with mode 0700 and every file inside with mode 0600.
Each file is created empty with mode 0600 **before** the provider writes into
it, so a secret never sits in a more permissive file; the process umask is
never changed.

| Operation | Files |
|---|---|
| keygen | `private.pem` (PKCS#8 `PRIVATE KEY` PEM, **unencrypted**), `public.pem` (SubjectPublicKeyInfo `PUBLIC KEY` PEM) |
| encaps | `ciphertext.bin` (raw), `shared-secret.bin` (raw, 32 bytes) |
| decaps | `shared-secret.bin` (raw, 32 bytes) |

The directory mode must be exactly 0700 when it is created and again after the
last provider call; otherwise the command fails with `output directory '<path>'
is not private` and cleans up. Reports print modes only after that check
passed. A file that cannot be pre-created fails with `cannot create output
file '<path>'`.

The directory appears when it is created; its contents are complete only when
the command exits 0. On any failure after creation, only the files this
operation created are removed, then the directory (never recursively). If
cleanup cannot finish, `error: incomplete output left at '<path>'` is added.
Secure erasure and crash-proof cleanup are not claimed.

## Validation

- Inputs: public key, private key and ciphertext must be regular files, not
  symbolic links (rejected), at most 16384 bytes, and readable.
- Public key files must start with `-----BEGIN PUBLIC KEY-----`; a private
  key PEM in the public slot is rejected. Rust reads at most 64 bytes of it.
- Key type is established by the provider (`pkey -text_pub`, first line
  `ML-KEM-512|768|1024 Public-Key:`), never from names or extensions. This
  check is mandatory because `pkeyutl -encap` also succeeds with X25519 and
  RSA keys. Rust never reads the private key file; encrypted, public-only or
  malformed private keys fail in the provider (`-passin pass:` makes
  encrypted keys fail instead of prompting).
- The ciphertext size must match the key's set; this is checked before the
  output directory is created.
- After the provider runs, each artifact must be a regular, non-empty file
  with mode 0600 and the expected size (public key type matches the request).
- The application does not validate key mathematics; the provider decides
  whether a key decodes.

## Implicit rejection

ML-KEM decapsulation never reports a modified ciphertext. A correctly sized
but altered ciphertext, or a ciphertext decapsulated with a different valid
private key, exits 0 and may yield a different shared secret (a 32-byte
file) without an error. A wrong-sized ciphertext is rejected by the application (exit 1).
Completion therefore does **not** prove ciphertext authenticity, recipient
identity or agreement with the sender; the decaps report says
`Agreement: NOT VERIFIED`.

## Randomness

HORIZON-PQ passes no `-pkeyopt`, `-rand`, seed or other randomness parameter
to the provider; all randomness comes from OpenSSL's default generator. Tests
check that repeated key generations and encapsulations differ, which is a
sanity check and not evidence of generator quality.

## What is validated by whom

| Check | Provider (OpenSSL) | HORIZON-PQ |
|---|---|---|
| Key decoding (PEM, PKCS#8, SPKI) | yes | no ASN.1 parsing |
| Key type and parameter set | reports it (`-text_pub` first line) | requires exactly an ML-KEM line; for keygen it must equal the request |
| PEM public key header | no (`-pubin` also accepts a private PEM) | yes, first 64 bytes |
| Encrypted private key | fails (`-passin pass:`, no prompt) | maps to `key type check` failure |
| Ciphertext size | rejects wrong sizes | checks 768/1088/1568 before creating anything |
| Shared-secret size | produces it | requires 32 bytes |
| Input file type, size, symlink | no | regular file, no symlink, at most 16384 bytes |
| Output file type, size, mode | no | regular, non-empty, expected size, mode 0600; directory 0700 |
| Key mathematics, randomness | yes | no |

## Provider and filesystem trust

- The `openssl` executable is the first one on the absolute directories of
  `PATH`. Every absolute `PATH` entry and the resolved `openssl` must be
  trusted and not writable by untrusted principals. A hijacked `PATH` would
  be handed the private-key file path (HORIZON-PQ never passes the contents)
  and would control all provider output, including the reported version.
  Resolution is not race-free.
- Input files and their directories are assumed trusted. The Rust checks
  (symlink, regular file, size, PEM header) are best effort against
  non-concurrent threats, because the provider re-opens the same path
  afterwards (a check-then-use window). Race-free confinement is not claimed.
- Only the frozen file names are created in the output directory. The size
  of each provider write is bounded only by the trusted-provider assumption;
  artifacts with an unexpected size are rejected and removed by cleanup.
- Each call runs with an empty environment, null stdin, a 10 second deadline
  and at most 262144 bytes of output (stdout and stderr together); on a
  violation HORIZON-PQ kills and reaps the provider process it started.
  Processes that the provider itself starts are not tracked and may outlive
  it; terminating all descendants is not claimed (it would need a process
  group kill, which the standard library cannot do without unsafe code). The
  provider is fully trusted (see below). At most four calls run per operation, one after another. Provider
  stderr and stdout are never printed. File arguments are absolute paths.
- The parent directory is assumed trusted: no concurrent hostile change by
  another process of the same user. Race-free confinement is not claimed.

## Exit status

0 completed; 1 provider missing or unsupported, provider failure, timeout,
output limit, filesystem failure or invalid artifact; 2 usage error.

## Limitations

- No authentication, key confirmation or authenticated key exchange.
- The private key is stored without password protection; file permissions
  alone are not comprehensive key protection. Files are not securely erased
  and memory is not zeroized by HORIZON-PQ.
- Interoperability tests against OpenSSL itself are wrapper-level checks, not
  independent validation of the primitive.
- Not qualified for production cryptographic protection; this does not
  provide complete post-quantum security.
