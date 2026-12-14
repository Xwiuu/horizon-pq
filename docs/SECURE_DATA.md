# Secure data: authenticated file encryption (HPQ-S10)

`horizon-pq secure` encrypts a file to one recipient certificate and decrypts
it with the matching private key. It is **experimental**: it drives the
installed OpenSSL executable and provides no production-qualified
cryptographic protection. HORIZON-PQ implements no cryptography, no ASN.1
encoder, no key wrap, no KDF and no file format of its own: OpenSSL builds and
opens a standard CMS message, and HORIZON-PQ orchestrates it, checks it and
protects the artifacts. It is offline: it opens no sockets.

## The profile (the only one)

| Element | Value |
|---|---|
| Content type | CMS AuthEnvelopedData (RFC 5083, RFC 5652) |
| Recipient | exactly one KEMRecipientInfo (`id-smime-ori-kem`, RFC 9629) |
| KEM | ML-KEM-768 (RFC 9936, FIPS 203) |
| KDF | `id-alg-hkdf-with-sha256`, no parameters, no `ukm` |
| `kekLength` | 32 |
| Key wrap | `id-aes256-wrap` |
| Content encryption | AES-256-GCM (RFC 5084), 12-byte nonce, 16-byte ICV |
| Content | embedded `id-data`; no `originatorInfo`, `authAttrs` or `unauthAttrs` |
| MAC | 16 bytes |
| Serialization | binary DER, definite lengths, no trailing bytes |

Nothing is configurable: there is no cipher, KEM, KDF, provider or format
option, no classical or CBC fallback, no unauthenticated mode, no password
mode and no second recipient.

## References

Verified on 2026-12-09 (status from the RFC index, errata from rfc-editor.org):

- RFC 9936, *Use of ML-KEM in CMS* (March 2026, Proposed Standard, no errata).
- RFC 9629, *Using Key Encapsulation Mechanism (KEM) Algorithms in CMS*
  (August 2024, Proposed Standard, no errata).
- RFC 9935, *ML-KEM in X.509* (March 2026, Proposed Standard; two errata, both
  rejected). Section 5: `keyEncipherment` must be the only key usage when the
  extension is present.
- RFC 5083 (AuthEnvelopedData), RFC 5084 (AES-GCM in CMS) and RFC 5652 (CMS,
  Internet Standard). No erratum changes the fields used here.
- NIST FIPS 203.
- OpenSSL 4.0.3 manual page `openssl-cms`.

The provider commands were verified against OpenSSL 4.0.3 (Fedora 45) on
2026-12-09. Using OpenSSL does not make HORIZON-PQ validated or certified:
**no FIPS 140 module validation is claimed.**

## Provider requirements

The first `openssl` on `PATH` (the same resolution as `kem` and `sig`), which
must be **OpenSSL 3.6.0 or later** (verified with 4.0.3, behaviour
requalified on 4.0.4). The CMS options this
command uses (`-recip_kdf`, KEMRecipientInfo) were added in OpenSSL 3.6, so
`secure` checks the version after the shared 3.5.0 gate and, on an older
provider, fails with `unsupported OpenSSL provider: OpenSSL 3.6.0 or later is
required for secure` before creating anything. `kem` and `sig` still accept
3.5.0. HORIZON-PQ does not validate the certificate signature or chain.

## Usage

```text
horizon-pq secure --help
horizon-pq secure encrypt --recipient <CERTIFICATE> --input <FILE> --out-dir <DIRECTORY>
horizon-pq secure decrypt --recipient <CERTIFICATE> --private-key <FILE> --input <FILE> --out-dir <DIRECTORY>
```

Options parse like `kem` and `sig`: each takes the next argument as its value,
must appear exactly once, and unknown, duplicate, missing or `--opt=value`
arguments are usage errors (exit 2). Keys are never accepted as arguments,
only file paths.

| Option | Meaning | Limit |
|---|---|---|
| `--recipient` | recipient X.509 certificate, PEM | 65536 bytes |
| `--private-key` | ML-KEM-768 private key, unencrypted PKCS#8 PEM | 16384 bytes |
| `--input` (encrypt) | file to encrypt; may be empty | 16777216 bytes (16 MiB) |
| `--input` (decrypt) | DER envelope | 17825792 bytes (17 MiB) |
| `--out-dir` | new directory, mode 0700; must not exist, parent must | none |

Inputs must be regular files, not symbolic links, and bounded as above.
Rust reads at most the first 64 bytes of the certificate (the PEM header); it
never reads the private key or the plaintext. It reads the envelope only to
copy it into the new directory (see below).

## Recipient certificate

Required: a PEM certificate whose key is ML-KEM-768 and whose key usage is
either absent or exactly `keyEncipherment` (RFC 9935 section 5). RSA, X25519,
ML-KEM-512/1024, ML-DSA, DER and garbage certificates are rejected, as are
certificates with `digitalSignature` or any other usage in addition.

What is checked, and what is not:

- Checked: key type and key usage (both operations), and **expiry** on
  encrypt (`x509 -checkend 0`).
- **Not checked**: the not-before date, the issuer signature, the chain, any
  trust anchor, revocation, name constraints or the subject. A successful
  encryption does not mean the certificate is trustworthy. Obtain and
  authenticate the recipient certificate independently.
- On decrypt the private key must correspond to the certificate: the public key
  derived from the key must be byte-identical to the one in the certificate,
  otherwise `private key does not match the recipient certificate`.

## Provider calls

Each operation makes at most 8 provider calls, each bounded by the shared
10-second deadline and 256 KiB output limit (80 seconds total), with an empty
environment, null stdin and no shell.

| Step | Call (after `openssl`) |
|---|---|
| version | `version` |
| public key | `x509 -in CERT -noout -pubkey` (stdout kept) |
| key type | `pkey -pubin -inform PEM -in D/.recipient-public.pem -text_pub -noout`; first line must be `ML-KEM-768 Public-Key:` |
| key usage | `x509 -in CERT -noout -ext keyUsage`; empty, or exactly `keyEncipherment` |
| expiry (encrypt) | `x509 -in CERT -noout -checkend 0` |
| key match (decrypt) | `pkey -inform PEM -passin pass: -in KEY -pubout` |
| encrypt | `cms -encrypt -binary -in INPUT -outform DER -out D/envelope.der -aes-256-gcm -recip CERT -wrap aes256-wrap -recip_kdf HKDF-SHA256` |
| inspect | `asn1parse -inform DER -in ENVELOPE -i` |
| decrypt | `cms -decrypt -binary -inform DER -in D/.envelope.der -recip CERT -inkey KEY -passin pass: -out D/.plaintext.staging` |

`-wrap` and `-recip_kdf` must follow `-recip`. No other options are passed.
The private key is a file path with an empty passphrase; no key, secret or
plaintext is in an argument or the environment. Encrypted private keys fail
without prompting.

## Profile validation

**The provider does not enforce the profile.** OpenSSL 4.0.3 decrypts CBC
EnvelopedData, ML-KEM-512, two-recipient and AES-128-GCM envelopes with exit
code 0, ignores trailing bytes, and encrypts to RSA, ML-KEM-512/1024,
signature-only and expired certificates. A zero exit code therefore proves
nothing about the algorithms, and HORIZON-PQ never reports the requested
profile as the verified one.

HORIZON-PQ validates the envelope before decryption (decrypt) and after
encryption (encrypt) with `openssl asn1parse -i`, through a fixed, strict
**inspection contract**. This is not a general ASN.1 parser: it matches the
provider's own structure dump against one fixed template.

1. The dump must end with a newline and every line must match
   `offset:d=DEPTH hl=H l=L (prim|cons): TAG[ :VALUE]`. Any other line, and
   an indefinite length (`l=inf`, i.e. BER from `-stream`), fails.
2. **Offset chaining.** The first line starts at 0 and every next line starts
   exactly where the previous header (constructed) or the whole previous
   element (primitive) ended. This defeats line injection: `asn1parse` prints
   printable string values on the line, so a crafted string could contain a
   newline and text that looks like a structure line, but such text cannot
   carry the offset the chain requires. The first line must span the whole
   file (no trailing data) and the last line must end at the file end.
3. **Fixed template**, matched position by position with exact depth,
   primitive/constructed, tag, value and, where the profile fixes it, length:
   `SEQUENCE`, `id-smime-ct-authEnvelopedData`, `cont [ 0 ]`, `SEQUENCE`,
   version `00`, `SET`, `cont [ 4 ]`, `id-smime-ori-kem`, the
   KEMRecipientInfo `SEQUENCE` with version `00`, the recipient identifier
   (skipped by offset, whatever it holds), `ML-KEM-768` (algorithm
   identifier of length 11, so no parameters), the 1088-byte ciphertext,
   `HKDF-SHA256` (length 13, no parameters), `kekLength` `20` (32),
   `id-aes256-wrap` (length 11), the 40-byte wrapped key, the encrypted
   content info with `pkcs7-data`, `aes-256-gcm` with a 12-byte nonce and ICV
   length `10` (16), the embedded content (`cont [ 0 ]`, primitive, at most
   16 MiB) and the 16-byte MAC, then nothing. OCTET STRING positions are
   checked by tag and length only. No prefix or substring matching is used.
4. Exactly one recipient: the recipient `SET` ends where the content-encryption
   `SEQUENCE` begins. The content wrapper and its `SEQUENCE` end at the file end.
5. On encrypt the content length must also equal the input size.

Any deviation is exit 1: `envelope does not match the required CMS profile`
(on encrypt: `provider produced an envelope that does not match the required
CMS profile`). The dump of the largest envelope is a few kilobytes because
`asn1parse` does not print the encrypted content; the 256 KiB output limit
covers the whole documented range and an overflow is an error, never a
truncated approval.

## Authenticated plaintext publication

OpenSSL 4.0.3 wrote no plaintext before an authentication failure in the
tests, but it creates or truncates the output file, and the behaviour of other
providers is not guaranteed. HORIZON-PQ therefore never relies on it:

1. `--out-dir` is created new with mode 0700. `.recipient-public.pem`,
   `.envelope.der` and `.plaintext.staging` are created empty with mode 0600
   before any provider call writes into them.
2. The envelope is **copied** into `.envelope.der` (reading at most the limit
   plus one byte; more is an error). The inspection and the decryption both use
   the copy, so there is no check-then-use gap on the file you supplied.
3. The provider decrypts into `.plaintext.staging`. Plaintext never goes to
   stdout or stderr.
4. Only if the provider exited 0 **and** the staging file is a regular 0600
   file whose size equals the content length from the verified envelope is it
   published, with `hard_link(".plaintext.staging", "plaintext.bin")`, which
   fails if the target exists and never overwrites. Then the staging file, the
   envelope copy and the public key copy are removed and the directory mode is
   verified again. The directory finally holds exactly `plaintext.bin`.
5. On any failure every file the operation created, and the directory, are
   removed; an incomplete cleanup is reported as `incomplete output left at`.
   `plaintext.bin` never exists unless authentication succeeded.

A failed decryption is reported conservatively
(`decryption failed: the envelope could not be authenticated or decrypted with
this key`): HORIZON-PQ cannot tell tampering from a wrong key or a damaged
file, and does not call it tampering.

Encrypt creates the directory with `.recipient-public.pem` and `envelope.der`,
checks the envelope (non-empty, regular, 0600, profile, content length),
removes `.recipient-public.pem` and leaves exactly `envelope.der`.

## Reports and exit codes

Reports go to stdout; they carry the operation, provider version and path,
the verified profile, sizes, output paths and the frozen Limitations block, and
never plaintext or key material. Paths are escaped. Exit codes: 0 completed;
1 runtime, provider, filesystem, profile, certificate, integrity, decryption,
timeout or publication failure (including a stdout write failure); 2 usage.

## What successful decryption proves

- **Envelope integrity under assumptions.** AEAD tag verification shows that
  the envelope was not modified since it was created for this recipient key.
  Confidentiality and integrity are intended properties of the approved
  construction under the documented cryptographic, recipient-key and provider
  assumptions; they are not guarantees of this tool.
- **Not proof of exclusive access.** Success does not prove that nobody else
  obtained the plaintext or the private key.
- **No sender authentication.** Authentication of the envelope is not sender
  identity: anyone holding the recipient certificate can create a valid
  envelope. Decryption is not a signature verification and does not identify
  the sender. `sig` is separate and is not integrated.
- **No recipient trust.** The certificate is not validated; see above.
- **No forward secrecy.** A later compromise of the private key exposes every
  envelope encrypted to that certificate.
- No claim of resistance to all future attacks, no FIPS 140 validation, and no
  production qualification.

## Trust assumptions and limitations

- The provider on `PATH`, the filesystem and the parent directory are trusted,
  as for `kem` and `sig`. A hostile provider can produce any output. A hostile
  process of the same user can read or replace the staging files.
- Descendant processes started by the provider are not tracked; the owned child
  is terminated and reaped on timeout or overflow.
- Private keys are unencrypted files protected only by permissions. Files are
  not securely erased. Abrupt termination (a signal, power loss) may leave
  private staging files in the new output directory.
- Input files are never modified or deleted; no names, paths or permissions
  are taken from the envelope.
- A 16 MiB plaintext is held by the provider in memory; there is no streaming.

## Not implemented

A standalone hybrid KEM (HPQ-S09) is **deferred and not implemented**; this
command uses ML-KEM-768 alone. No certificate authority, PKI management,
password-based mode, archive, recursive or in-place encryption, automatic
signing or sender identity protocol exists.
