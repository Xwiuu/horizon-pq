# Migration evidence bundles (`proof`)

`horizon-pq proof create|sign|verify` (HPQ-S12) produces and checks a small
offline **evidence bundle**: the discovery, migration and policy reports
generated from one scan, a strict manifest that binds the reports by SHA-256,
and optionally an ML-DSA signature over the exact manifest bytes.
**Experimental.** It is integrity evidence for generated reports. It is not a
security certificate, compliance evidence or proof that a migration happened.

HORIZON-PQ implements no hash or signature mathematics. SHA-256 (FIPS 180-4)
and ML-DSA (FIPS 204) are computed by the local OpenSSL executable (3.5.0 or
later; verified with 4.0.3, behaviour requalified on 4.0.4). Rust only hex-encodes digest bytes and parses
text. Nothing is claimed about FIPS 140 module validation.

## Evidence model

A bundle is a directory with fixed file names:

| File | Contents |
|---|---|
| `discovery.txt` | exactly the stdout of `scan DIRECTORY` |
| `migration.txt` | exactly the stdout of `migrate analyze DIRECTORY --usage USAGE [HNDL]` |
| `policy.txt` | exactly the stdout of `policy scan PROFILE DIRECTORY --usage USAGE` |
| `manifest.txt` | the manifest (below) |
| `manifest.sig` | signed bundle only: the raw ML-DSA signature |

An unsigned bundle holds exactly the first four files; a signed bundle exactly
the five. The three reports are rendered by the existing renderers from **one**
in-memory discovery result produced by **one** scan: there is no rescan, no new
traversal and no source snippet. The bundle binds the generated reports, not
the scanned source tree. Identical reports do not imply identical source
trees. Report rendering memory is bounded only by the inherited discovery
limits ([DISCOVERY.md](DISCOVERY.md)).

## Manifest v1: exact bytes

ASCII, LF only, exactly 10 lines, final LF, no CR, TAB, NUL or trailing space,
at most 4096 bytes:

```text
HORIZON-PQ proof manifest
format-version: 1
producer-version: <CARGO_PKG_VERSION>
policy: <compatibility|pq-transition|pq-preferred>
usage: <signature|key-establishment|encryption|hashing|unknown>
hndl: none
scan-status: COMPLETE
artifact: discovery.txt <size> <sha256>
artifact: migration.txt <size> <sha256>
artifact: policy.txt <size> <sha256>
```

With an HNDL scenario, line 6 is `hndl: confidentiality-years=<n>
migration-years=<n> horizon-years=<n> exposure=<possible|not-identified|unknown>`;
the values must pass the existing scenario validation. Integers are decimal with
no sign and no leading zero. `size` is 1 to 16777216. `sha256` is exactly 64
lowercase hex characters. `producer-version` is `<n>.<n>.<n>` and is a
**declared value, not authenticated provenance**.

The parser is the template, not a key-value reader. Line 1 must match exactly.
A different decimal on line 2 is reported as `unsupported manifest format
version`; any other deviation is `malformed manifest (line N)`. Duplicate,
missing, reordered and extra fields therefore cannot be accepted, and
`scan-status` accepts only `COMPLETE`. Artifact names are fixed constants: a
name, path or separator read from a manifest is never used to open a file.

No timestamp, random identifier or absolute path appears in any bundle file,
and the output directory name is not in the bundle. Identical findings and
declared context give byte-identical reports, manifest and digests. The
signature is randomized (hedged) and differs between runs.

## SHA-256 binding and ML-DSA semantics

Each report is digested with `openssl dgst -sha256 -binary <private copy>`
through the bounded provider runner (cleared environment, no shell, separate
arguments, no stdin, 10 s, 256 KiB output). Only exit status 0 with exactly 32
bytes is accepted; anything else is `provider operation failed: digest`.

The signature is pure ML-DSA (`pkeyutl -rawin`, empty context) over the exact
`manifest.txt` bytes, so it covers every manifest field and therefore every
digest and size. Supported sets are ML-DSA-44, -65 and -87. The bundle never
contains a key: verification needs an explicitly supplied public key, and an
included key would not be a trusted signer identity anyway.

## CLI contract

```text
horizon-pq proof --help
horizon-pq proof create DIRECTORY --policy PROFILE --usage USAGE --out-dir DIR
                        [--confidentiality-years N --migration-years N
                         --horizon-years N --exposure E]
horizon-pq proof sign BUNDLE --private-key FILE --out-dir DIR
horizon-pq proof verify BUNDLE --public-key FILE
```

`--policy` and `--usage` are required (`unknown` is allowed); there is no
implicit policy. HNDL is all four options or none (an incomplete scenario is a
usage error). The positional argument comes first. Missing, duplicate,
unknown and valueless options, extra arguments and unknown subcommands are
usage errors. There is no force, provider-argument or import option.

Exit status: **0** success; **1** runtime, provider or filesystem failure,
incomplete scan, invalid bundle, failed verification, output failure; **2**
usage error (also a missing or non-directory DIRECTORY, as for `scan`).

## Operations

**create** parses arguments, checks the output directory (new, mode 0700),
scans once, and stops with exit 1 and
`error: scan incomplete; no evidence bundle created` if the scan is
incomplete: the output directory is not created. A report over 16777216 bytes
is likewise an error, never truncated. Reports are written (0600), digested,
the manifest is written, and the directory mode is verified.

**sign** checks the unsigned bundle structurally, copies its four files into
the new output directory, parses the manifest from the copy, checks every size
and digest on the copies, signs the copied manifest, verifies the new
signature with the supplied private key (exact `Signature Verified
Successfully`), and only then succeeds. The output directory must not be
inside BUNDLE. The original bundle is opened read-only and never modified.

**verify** checks the signed bundle structurally, checks the public key (PEM
public key header, ML-DSA type), copies all five files into a new private
snapshot directory (`horizon-pq-proof-<pid>-<n>`, mode 0700, files 0600) under
the temporary directory, and runs, on the copies and in this order: signature
size, signature verification, strict manifest parse, report sizes, report
digests. The first failure stops with exit 1, empty stdout and
`error: verification failed: <reason>`. The snapshot is always removed (only
the files the operation created, then the directory); a cleanup that cannot
finish is reported. Success prints `Outcome: VERIFIED` and never prints it
if any check failed.

As for `sig verify`, a signature failure may include an internal provider
error and alone does not prove tampering. A provider reply other than the two
exact expected ones is a provider failure, never a success.

## Limits

| Item | Limit |
|---|---|
| Manifest | 4096 bytes |
| Each report | 16777216 bytes (rejected, never truncated) |
| Signature and keys | 16384 bytes |
| Bundle | exactly 4 or 5 files, at most 3 x 16777216 + 4096 + 16384 bytes |
| Directory entries read | at most 6 |
| Provider calls | create 4, sign 7, verify 6; each 10 s, 256 KiB output |
| Discovery | existing `Limits::DEFAULT` |

No threads or background tasks are started.

## Artifact safety

BUNDLE must be a real directory (not a symbolic link) holding exactly the
expected names (hidden and extra files are rejected), each a regular file
within its limit (symbolic links, FIFOs, sockets and directories are
rejected before opening). Files are opened read-only, copied with bounded
reads, and the copied size must equal the size seen when checking. Digest,
signature and verification run on those private copies, never on the
operator's files, so one set of bytes is checked and signed. Output
directories are new and 0700, files 0600, with no overwrite and no force
option; on failure only the files the operation created are removed, with no
recursive deletion. No secure erasure or crash-proof cleanup is claimed.
Private keys are never read by Rust beyond the size and file-type checks;
they reach only the provider, by path, and are never printed.

## Trust assumptions

- The `openssl` found on `PATH` and its libraries are trusted; a hostile
  provider can forge any result (see [THREAT_MODEL.md](THREAT_MODEL.md)).
- Trusted-directory and concurrent-mutation assumption: the bundle, the
  output parent and the temporary directory are not modified by another
  principal between the checks, the open and the copy. Snapshots narrow but do
  not remove this window; a hostile concurrent writer is out of scope.
- The temporary directory (`TMPDIR`, else `/tmp`) must allow creating a
  private directory; otherwise verification fails closed.
- Declared policy, usage and HNDL values are operator input and are not
  verified.

## What successful verification establishes

It establishes only that the three reports match the manifest digests, and
that the exact manifest bytes carry a valid ML-DSA signature for the
operator-supplied public key. It does **not** establish, and the report states:

- Signer identity: NOT ESTABLISHED.
- Source tree state: NOT REVERIFIED (discovery is not rerun).
- Migration completeness: NOT PROVEN.
- Truth of the declared context and of the textual findings: NOT PROVEN.

Zero findings does not prove the absence of cryptography. A valid signature
is not a security certificate or regulatory evidence.

## Status

Experimental. Not qualified for production use. See also
[SIGNATURE.md](SIGNATURE.md), [MIGRATION.md](MIGRATION.md) and
[POLICY.md](POLICY.md).
